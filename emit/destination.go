package emit

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Sink is where signed records land.
//
// WriteRecord reports whether the line reached the destination, which is
// the whole reason this interface exists: a sink that cannot fail cannot
// tell an emitter when to stop advancing its hash chain, and a chain that
// advances over a record nobody received leaves a gap indistinguishable
// from a deletion.
type Sink interface {
	// WriteRecord writes one complete JSON line. Implementations append
	// the newline themselves; line never contains one.
	WriteRecord(line []byte) error

	// Close releases the destination. Flushing whatever is buffered is
	// part of closing, so its error matters.
	Close() error
}

// FsyncPolicy says how hard a file sink works to get bytes onto the disk.
type FsyncPolicy struct {
	// EverySync fsyncs after every record. The safe default: an audit
	// record still in the page cache when the machine loses power is a
	// record that was never written, and the chain says otherwise.
	Every bool
	// Interval fsyncs no more often than this when Every is false.
	Interval time.Duration
}

// AuditCfg is the configuration shape every SIROS service shares, so Go
// and Rust deployments are configured identically.
//
//	[audit]
//	destination = "stderr"
//	fail_closed = false
type AuditCfg struct {
	Destination string `toml:"destination" yaml:"destination" json:"destination"`
	FailClosed  bool   `toml:"fail_closed" yaml:"fail_closed" json:"fail_closed"`
}

// FromConfig opens the destination named by cfg.
func FromConfig(cfg AuditCfg) (Sink, error) {
	dest := cfg.Destination
	if dest == "" {
		dest = "stderr"
	}
	return Open(dest)
}

// Open parses a destination and connects to it, so a deployment that
// named something unusable finds out at startup rather than at the first
// audited operation.
//
// Grammar:
//
//	stderr                                    (default)
//	stdout
//	file:///var/lib/siros/audit/set.log       ?fsync=always | ?fsync=interval:30s
//	unix:///run/siros-audit/set.sock
//	https://collector.siros.org/audit
func Open(dest string) (Sink, error) {
	switch dest {
	case "stderr":
		return newWriterSink(os.Stderr, false), nil
	case "stdout":
		return newWriterSink(os.Stdout, false), nil
	}

	u, err := url.Parse(dest)
	if err != nil {
		return nil, fmt.Errorf("emit: destination %q is not a URL: %w", dest, err)
	}

	switch u.Scheme {
	case "file":
		return openFile(u)
	case "unix":
		return openUnix(u)
	case "https":
		return openHTTPS(dest, u)
	case "http":
		return nil, fmt.Errorf(
			"emit: destination %q is plaintext http; audit records are signed but not confidential, and their routing is not authenticated - use https", dest)
	case "":
		return nil, fmt.Errorf(
			"emit: destination %q has no scheme; use stderr, stdout, file://, unix:// or https://", dest)
	default:
		return nil, fmt.Errorf(
			"emit: destination scheme %q is not one of stderr, stdout, file, unix, https", u.Scheme)
	}
}

// parseFsync reads ?fsync=always or ?fsync=interval:30s.
func parseFsync(q url.Values) (FsyncPolicy, error) {
	raw := q.Get("fsync")
	switch {
	case raw == "" || raw == "always":
		// Defaulting to always, not to speed. See FsyncPolicy.Every.
		return FsyncPolicy{Every: true}, nil
	case strings.HasPrefix(raw, "interval:"):
		d, err := time.ParseDuration(strings.TrimPrefix(raw, "interval:"))
		if err != nil {
			return FsyncPolicy{}, fmt.Errorf("emit: fsync interval %q is not a duration: %w", raw, err)
		}
		if d <= 0 {
			return FsyncPolicy{}, fmt.Errorf("emit: fsync interval %q must be positive", raw)
		}
		return FsyncPolicy{Interval: d}, nil
	default:
		return FsyncPolicy{}, fmt.Errorf(
			"emit: fsync=%q is not \"always\" or \"interval:<duration>\"", raw)
	}
}

func openFile(u *url.URL) (Sink, error) {
	// file:///abs/path -> Host empty, Path absolute. file://relative is a
	// host, not a path, and saying so beats opening something surprising.
	if u.Host != "" && u.Host != "localhost" {
		return nil, fmt.Errorf(
			"emit: file destination %q names host %q; use file:///absolute/path", u.String(), u.Host)
	}
	path := u.Path
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("emit: file destination %q is not an absolute path", u.String())
	}

	policy, err := parseFsync(u.Query())
	if err != nil {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("emit: cannot open audit destination %s: %w", path, err)
	}

	s := &fileSink{writerSink: writerSink{w: f}, file: f, policy: policy}
	if policy.Interval > 0 {
		s.ticker = time.NewTicker(policy.Interval)
		s.stop = make(chan struct{})
		s.wg.Add(1)
		go s.syncLoop()
	}
	return s, nil
}

func openUnix(u *url.URL) (Sink, error) {
	path := u.Path
	if path == "" {
		path = u.Opaque
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("emit: unix destination %q is not an absolute socket path", u.String())
	}

	conn, err := net.Dial("unix", path)
	if err != nil {
		return nil, fmt.Errorf("emit: cannot connect to audit socket %s: %w", path, err)
	}
	return &unixSink{writerSink: writerSink{w: conn}, conn: conn}, nil
}

func openHTTPS(dest string, u *url.URL) (Sink, error) {
	// https:///audit parses fine and has no host. Caught here, because
	// the point of validating at startup is that nothing reaches the
	// first audited operation before the destination is known good.
	if u.Host == "" {
		return nil, fmt.Errorf("emit: destination %q has no host; use https://collector.example.org/path", dest)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("emit: destination %q has a port but no host", dest)
	}

	return &httpSink{
		url: dest,
		// mTLS comes from the service's own TLS config via the default
		// transport; this sink does not invent its own trust decisions.
		client: &http.Client{Timeout: 10 * time.Second},
	}, nil
}

// writerSink is the common case: one line, one write, under a lock.
type writerSink struct {
	mu sync.Mutex
	w  interface{ Write([]byte) (int, error) }
	// closer is set when closing the underlying writer is ours to do.
	closer func() error
	// poisoned is set once a write leaves the destination in a state the
	// next write would corrupt. See writeLocked.
	poisoned error
}

func newWriterSink(w interface{ Write([]byte) (int, error) }, own bool) *writerSink {
	s := &writerSink{w: w}
	if own {
		if c, ok := w.(interface{ Close() error }); ok {
			s.closer = c.Close
		}
	}
	return s
}

func (s *writerSink) WriteRecord(line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeLocked(line)
}

func (s *writerSink) writeLocked(line []byte) error {
	if s.poisoned != nil {
		return s.poisoned
	}

	// One Write for line+newline: two writes can interleave with another
	// process appending to the same file, splitting a JSON line in half.
	buf := make([]byte, 0, len(line)+1)
	buf = append(buf, line...)
	buf = append(buf, '\n')

	n, err := s.w.Write(buf)
	switch {
	case err != nil && n == 0:
		// Nothing was written, so the destination is still at a line
		// boundary and the next record can be appended cleanly.
		return fmt.Errorf("emit: write: %w", err)
	case err != nil, n != len(buf):
		// Part of a line reached the destination. The emitter will not
		// advance its chain, which is right, but appending the next
		// record would splice it onto that fragment and produce one
		// permanently malformed line carrying two records.
		//
		// So the sink stops here rather than making it worse. A
		// corrupted audit stream that ends is auditable; one that
		// continues past a splice is not, and with fail_closed the
		// service stops issuing rather than stops recording.
		s.poisoned = fmt.Errorf(
			"emit: destination left mid-line after writing %d of %d bytes (%v); refusing further records to avoid splicing them onto the fragment",
			n, len(buf), err)
		return s.poisoned
	}
	return nil
}

func (s *writerSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closer != nil {
		return s.closer()
	}
	return nil
}

// fileSink adds the durability policy. stderr cannot promise anything
// about the disk; a file can, and an audit file should.
type fileSink struct {
	writerSink
	file   *os.File
	policy FsyncPolicy

	ticker *time.Ticker
	stop   chan struct{}
	wg     sync.WaitGroup

	dirtyMu sync.Mutex
	dirty   bool
	// syncErr is the last fsync failure, kept until someone is told. A
	// durability policy that has stopped working must not keep reporting
	// records as delivered.
	syncErr error
}

func (s *fileSink) WriteRecord(line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// A sync that failed since the last record is reported before this
	// one is accepted: the records it covered are not on the disk, and
	// saying so late is better than not saying so.
	if err := s.takeSyncErr(); err != nil {
		return err
	}

	if err := s.writeLocked(line); err != nil {
		return err
	}
	if s.policy.Every {
		if err := s.file.Sync(); err != nil {
			return fmt.Errorf("emit: fsync: %w", err)
		}
		return nil
	}

	s.dirtyMu.Lock()
	s.dirty = true
	s.dirtyMu.Unlock()
	return nil
}

// takeSyncErr returns and clears the pending background sync failure.
func (s *fileSink) takeSyncErr() error {
	s.dirtyMu.Lock()
	defer s.dirtyMu.Unlock()
	err := s.syncErr
	s.syncErr = nil
	if err != nil {
		return fmt.Errorf("emit: a previous fsync failed, so earlier records may not be on disk: %w", err)
	}
	return nil
}

func (s *fileSink) syncLoop() {
	defer s.wg.Done()
	for {
		select {
		case <-s.ticker.C:
			s.syncIfDirty()
		case <-s.stop:
			return
		}
	}
}

func (s *fileSink) syncIfDirty() {
	s.dirtyMu.Lock()
	dirty := s.dirty
	s.dirtyMu.Unlock()
	if !dirty {
		return
	}

	s.mu.Lock()
	err := s.file.Sync()
	s.mu.Unlock()

	s.dirtyMu.Lock()
	defer s.dirtyMu.Unlock()
	if err != nil {
		// Still dirty, and now remembered: the next write or Close says
		// so. Clearing the flag here would report these records as
		// durable when the policy that was meant to make them durable
		// had already stopped working.
		s.syncErr = err
		return
	}
	s.dirty = false
}

func (s *fileSink) Close() error {
	if s.ticker != nil {
		s.ticker.Stop()
		close(s.stop)
		s.wg.Wait()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Sync before close either way: an interval policy with records still
	// in the page cache at shutdown would lose exactly the records a
	// shutdown audit most wants.
	finalSync := s.file.Sync()
	closeErr := s.file.Close()

	s.dirtyMu.Lock()
	pending := s.syncErr
	s.syncErr = nil
	s.dirtyMu.Unlock()

	return errors.Join(pending, finalSync, closeErr)
}

// unixSink writes to a local collector socket.
type unixSink struct {
	writerSink
	conn net.Conn
}

func (s *unixSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn.Close()
}

// httpSink POSTs each record to a collector.
type httpSink struct {
	url    string
	client *http.Client
}

func (s *httpSink) WriteRecord(line []byte) error {
	// application/json, not application/secevent+jwt: the body is the
	// JSON envelope carrying the compact JWS in its "jws" field, not a
	// bare SET token. A collector routing on content type would reject
	// or misparse the envelope under the token's media type.
	resp, err := s.client.Post(s.url, "application/json", bytes.NewReader(line))
	if err != nil {
		return fmt.Errorf("emit: post to %s: %w", s.url, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("emit: collector %s answered %s", s.url, resp.Status)
	}
	return nil
}

func (s *httpSink) Close() error {
	s.client.CloseIdleConnections()
	return nil
}
