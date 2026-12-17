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
	"strconv"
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

// parseFsync reads ?fsync=always, ?fsync=interval:30 or ?fsync=interval:30s.
//
// Bare seconds is the portable spelling: the Rust siros-set crate parses
// this value with secs.parse::<u64>() and rejects a unit suffix. Go also
// accepts a Go duration here, which is the more readable form, but a
// configuration meant to work against both implementations should use
// the integer. Until the Rust parser takes durations too, "the same
// grammar" means the integer form.
func parseFsync(q url.Values) (FsyncPolicy, error) {
	raw := q.Get("fsync")
	switch {
	case raw == "" || raw == "always":
		// Defaulting to always, not to speed. See FsyncPolicy.Every.
		return FsyncPolicy{Every: true}, nil
	case strings.HasPrefix(raw, "interval:"):
		spec := strings.TrimPrefix(raw, "interval:")

		var d time.Duration
		if secs, err := strconv.ParseUint(spec, 10, 32); err == nil {
			d = time.Duration(secs) * time.Second
		} else {
			parsed, derr := time.ParseDuration(spec)
			if derr != nil {
				return FsyncPolicy{}, fmt.Errorf(
					"emit: fsync interval %q is neither a whole number of seconds nor a duration: %w", raw, derr)
			}
			d = parsed
		}
		if d <= 0 {
			return FsyncPolicy{}, fmt.Errorf("emit: fsync interval %q must be positive", raw)
		}
		return FsyncPolicy{Interval: d}, nil
	default:
		return FsyncPolicy{}, fmt.Errorf(
			"emit: fsync=%q is not \"always\" or \"interval:<seconds>\"", raw)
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

	// Whether this process creates the file decides if the directory
	// entry still has to be made durable; see syncParentDir.
	_, statErr := os.Stat(path)
	created := errors.Is(statErr, os.ErrNotExist)

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("emit: cannot open audit destination %s: %w", path, err)
	}

	// Take the writer lock before looking at the tail, so the check and
	// every append that follows are under the same lock. Two processes
	// can otherwise both see an intact tail, and when one leaves a
	// partial line the other appends onto the fragment and reports
	// success: its own poisoned flag knows nothing about the first.
	// O_APPEND orders writes, it does not make them exclusive.
	if err := lockExclusive(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("emit: cannot take the writer lock on audit destination %s: %w", path, err)
	}

	if err := checkWritableTarget(f, path); err != nil {
		_ = f.Close()
		return nil, err
	}

	// A process killed mid-write leaves a partial line. Appending to it
	// splices the next record onto the fragment, which is the corruption
	// writeLocked refuses to cause within one run - the same check has to
	// survive a restart, or a crash quietly launders it.
	if err := checkIntactTail(path); err != nil {
		_ = f.Close()
		return nil, err
	}

	if created {
		if err := syncParentDirFn(path); err != nil {
			_ = f.Close()
			return nil, err
		}
	}

	s := &fileSink{writerSink: writerSink{w: f}, file: f, policy: policy}
	s.syncFn = f.Sync
	if policy.Interval > 0 {
		s.ticker = time.NewTicker(policy.Interval)
		s.stop = make(chan struct{})
		s.wg.Add(1)
		go s.syncLoop()
	}
	return s, nil
}

// checkWritableTarget refuses anything that is not a regular file.
//
// file:///dev/null stats as an empty, intact destination and then fails
// its first fsync with EINVAL - and under an interval policy the writes
// report success while the records go nowhere at all. Devices, FIFOs and
// sockets cannot carry an audit log, so they are refused at startup
// rather than at the first record.
func checkWritableTarget(f *os.File, path string) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("emit: cannot stat audit destination %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf(
			"emit: audit destination %s is %s, not a regular file; an audit log cannot be kept on a device, "+
				"FIFO or socket", path, info.Mode().Type())
	}
	return nil
}

// syncParentDirFn is the durability call for a newly created file. It is
// a variable so a test can prove openFile makes it, and makes it only on
// creation.
var syncParentDirFn = syncParentDir

// syncParentDir makes a newly created audit file's directory entry
// durable. Syncing the file alone leaves the name itself in the
// directory's unflushed metadata, so a power loss can take away the file
// - and with it records the default fsync=always policy has already
// reported as safely on disk.
func syncParentDir(path string) error {
	dir := filepath.Dir(path)
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("emit: cannot open %s to make the audit file durable: %w", dir, err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("emit: cannot fsync %s, so the new audit file may not survive a power loss: %w", dir, err)
	}
	return nil
}

// checkIntactTail refuses a destination whose last line is unterminated.
// An empty or absent file is fine: both start at a line boundary.
func checkIntactTail(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("emit: cannot inspect audit destination %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("emit: cannot stat audit destination %s: %w", path, err)
	}
	if info.Size() == 0 {
		return nil
	}

	var last [1]byte
	if _, err := f.ReadAt(last[:], info.Size()-1); err != nil {
		return fmt.Errorf("emit: cannot read the tail of audit destination %s: %w", path, err)
	}
	if last[0] != '\n' {
		return fmt.Errorf(
			"emit: audit destination %s ends mid-line, so a previous run was interrupted while writing a record; "+
				"appending would splice the next record onto that fragment. Complete or remove the partial last "+
				"line (after archiving it) before starting", path)
	}
	return nil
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
	return &unixSink{writerSink: writerSink{w: conn}, conn: conn, timeout: unixWriteTimeout}, nil
}

// unixWriteTimeout bounds a single record write. A collector that stays
// connected but stops reading fills its socket buffer, and an unbounded
// write would then block forever holding the emitter's lock - so neither
// a fail-open nor a fail-closed caller could react, and Close would hang
// behind it too.
const unixWriteTimeout = 5 * time.Second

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
		client: &http.Client{
			Timeout: 10 * time.Second,
			// Refusing http:// at startup means nothing if a redirect
			// can take the payload there anyway: a 307/308 would resend
			// the record in plaintext, and a 301/302/303 would turn the
			// POST into a GET, so the record is never delivered while a
			// final 200 reports success.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return fmt.Errorf(
					"emit: collector %s redirected to %s; audit records are not followed across redirects",
					via[0].URL, req.URL)
			},
		},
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

	// syncFn is the durability call. It is a field so a test can fail
	// the fsync without also breaking the write that precedes it; those
	// are different paths and only one of them is under test here.
	syncFn func() error

	ticker *time.Ticker
	stop   chan struct{}
	wg     sync.WaitGroup

	closeOnce sync.Once
	closeErr  error

	dirtyMu sync.Mutex
	dirty   bool
	// syncErr is the fsync failure that ended this sink. It is terminal,
	// not advisory: the line it failed to flush is already in the file,
	// so accepting another record would put two records at the same
	// chain position if the first becomes durable later.
	syncErr error
}

func (s *fileSink) WriteRecord(line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// A background sync that failed has already ended this sink.
	if err := s.pendingSyncErr(); err != nil {
		return err
	}

	if err := s.writeLocked(line); err != nil {
		return err
	}
	if s.policy.Every {
		if err := s.sync(); err != nil {
			// The line is in the file but not on the disk. Taking
			// another record at the next chain position would leave two
			// records claiming one position if this one survives after
			// all, so the sink stops instead.
			return s.failSync(err)
		}
		return nil
	}

	s.dirtyMu.Lock()
	s.dirty = true
	s.dirtyMu.Unlock()
	return nil
}

// sync performs the durability call for this sink.
func (s *fileSink) sync() error {
	if s.syncFn != nil {
		return s.syncFn()
	}
	return s.file.Sync()
}

// pendingSyncErr reports the failure that ended this sink, if any.
func (s *fileSink) pendingSyncErr() error {
	s.dirtyMu.Lock()
	defer s.dirtyMu.Unlock()
	if s.syncErr == nil {
		return nil
	}
	return fmt.Errorf(
		"emit: an fsync failed, so records already written may not be on disk: %w; refusing further records", s.syncErr)
}

// failSync marks the sink terminally failed and returns the error.
func (s *fileSink) failSync(err error) error {
	s.dirtyMu.Lock()
	if s.syncErr == nil {
		s.syncErr = err
	}
	s.dirtyMu.Unlock()
	return s.pendingSyncErr()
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
	// s.mu is held across the sync and the flag update together. Dropping
	// it in between would let a WriteRecord land after the Sync and set
	// dirty, and clearing the flag afterwards would then mark that
	// unsynced record clean and skip every fsync until the next write.
	s.mu.Lock()
	defer s.mu.Unlock()

	s.dirtyMu.Lock()
	dirty, failed := s.dirty, s.syncErr != nil
	s.dirtyMu.Unlock()
	if !dirty || failed {
		return
	}

	err := s.sync()

	s.dirtyMu.Lock()
	defer s.dirtyMu.Unlock()
	if err != nil {
		// Terminal: the records this sync covered are in the file but
		// not on the disk, and the next record would be written at a
		// chain position that may already be taken.
		if s.syncErr == nil {
			s.syncErr = err
		}
		return
	}
	s.dirty = false
}

// Close is idempotent. An emitter that owns its sink closes it, and the
// caller that built the sink usually defers a Close too - so the second
// call is the normal case, not a misuse, and closing the stop channel
// twice would panic rather than report anything.
func (s *fileSink) Close() error {
	s.closeOnce.Do(func() { s.closeErr = s.shutdown() })
	return s.closeErr
}

func (s *fileSink) shutdown() error {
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
	finalSync := s.sync()
	closeErr := s.file.Close()

	s.dirtyMu.Lock()
	pending := s.syncErr
	s.dirtyMu.Unlock()

	return errors.Join(pending, finalSync, closeErr)
}

// unixSink writes to a local collector socket.
type unixSink struct {
	writerSink
	conn    net.Conn
	timeout time.Duration
}

func (s *unixSink) WriteRecord(line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.timeout > 0 {
		if err := s.conn.SetWriteDeadline(time.Now().Add(s.timeout)); err != nil {
			return fmt.Errorf("emit: cannot set a write deadline on the audit socket: %w", err)
		}
	}
	// A deadline that expires part-way through a line poisons the sink
	// via writeLocked, which is right: the collector has half a record.
	return s.writeLocked(line)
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

	mu       sync.Mutex
	poisoned error
}

func (s *httpSink) WriteRecord(line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.poisoned != nil {
		return s.poisoned
	}

	// application/json, not application/secevent+jwt: the body is the
	// JSON envelope carrying the compact JWS in its "jws" field, not a
	// bare SET token. A collector routing on content type would reject
	// or misparse the envelope under the token's media type.
	resp, err := s.client.Post(s.url, "application/json", bytes.NewReader(line))
	if err != nil {
		// The request may have been received and stored before the
		// connection broke. The emitter will not advance its chain, so
		// the next record would carry the same prev and bseq as this
		// one - and if the collector did store this one, the chain now
		// forks at that position. Unknown is not the same as failed.
		return s.poison(fmt.Errorf("emit: post to %s: %w", s.url, err))
	}
	defer func() { _ = resp.Body.Close() }()

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
		return nil
	case resp.StatusCode >= 400 && resp.StatusCode <= 499:
		// An explicit refusal: the collector decided not to take this
		// record, so the chain position is still free and the sink
		// stays usable.
		return fmt.Errorf("emit: collector %s refused the record: %s", s.url, resp.Status)
	default:
		// 5xx and anything else: the collector may have stored the
		// record before failing to say so.
		return s.poison(fmt.Errorf("emit: collector %s answered %s", s.url, resp.Status))
	}
}

// poison records that this sink can no longer be used without risking a
// second record at a chain position that may already be taken.
func (s *httpSink) poison(cause error) error {
	s.poisoned = fmt.Errorf(
		"%w; refusing further records because this one's fate is unknown and the next would reuse its chain position", cause)
	return s.poisoned
}

func (s *httpSink) Close() error {
	s.client.CloseIdleConnections()
	return nil
}
