package emit

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirosfoundation/go-siros-set/set"
)

func sinkTestSigner(t *testing.T) (*Emitter, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	signer, err := set.NewSigner(key, "ES256", "test-key")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return New("https://test.siros.org", signer), key
}

// failingSink is a destination that refuses, so the emitter's behaviour
// on a failed delivery can be observed at all.
type failingSink struct {
	mu     sync.Mutex
	fail   bool
	lines  [][]byte
	closed bool
}

func (s *failingSink) WriteRecord(line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("sink refused")
	}
	s.lines = append(s.lines, append([]byte(nil), line...))
	return nil
}

func (s *failingSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

// TestEmitReportsDeliveryFailure is finding 1 of #8.
//
// Emit used to call slog, which returns nothing, so a broken pipe or a
// full disk made records vanish while Emit answered nil.
func TestEmitReportsDeliveryFailure(t *testing.T) {
	sink := &failingSink{fail: true}
	e, _ := sinkTestSigner(t)
	WithSink(sink)(e)

	if err := e.Emit(set.EventCredentialIssued, nil); err == nil {
		t.Fatal("a sink that refused the record must not produce a nil error")
	}
}

// TestChainDoesNotAdvanceOverAnUndeliveredRecord is why finding 1 is a
// correctness gap rather than an ops annoyance.
//
// If the chain advances over a record nobody received, the stream has a
// hole: the next record points at a hash no verifier can find. That is
// indistinguishable from someone deleting a record, which is the single
// thing a tamper-evidence log must never manufacture on its own.
func TestChainDoesNotAdvanceOverAnUndeliveredRecord(t *testing.T) {
	sink := &failingSink{}
	e, _ := sinkTestSigner(t)
	WithSink(sink)(e)

	if err := e.Emit(set.EventCredentialIssued, nil); err != nil {
		t.Fatalf("first emit: %v", err)
	}
	afterFirst := e.prevHash
	if afterFirst == "" {
		t.Fatal("a delivered record must advance the chain")
	}

	// A record the destination refuses.
	sink.fail = true
	if err := e.Emit(set.EventCredentialFailed, nil); err == nil {
		t.Fatal("expected the refusal to surface")
	}
	if e.prevHash != afterFirst {
		t.Fatal("the chain advanced over a record that never landed, leaving a gap a verifier cannot tell from a deletion")
	}

	// The next delivered record takes the refused one's place, so the
	// stream a verifier reads is continuous.
	sink.fail = false
	if err := e.Emit(set.EventVPAccepted, nil); err != nil {
		t.Fatalf("third emit: %v", err)
	}

	var second struct {
		Prev string `json:"prev"`
		JWS  string `json:"jws"`
	}
	if err := json.Unmarshal(sink.lines[1], &second); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if second.Prev != afterFirst {
		t.Fatalf("the surviving record should chain to the last delivered one: got %q want %q", second.Prev, afterFirst)
	}
	if len(sink.lines) != 2 {
		t.Fatalf("only delivered records belong in the stream: got %d lines", len(sink.lines))
	}
}

// TestOpenRejectsWhatItCannotUse covers startup validation: a deployment
// that named an unusable destination finds out at boot, not at the first
// audited operation.
func TestOpenRejectsWhatItCannotUse(t *testing.T) {
	for name, dest := range map[string]string{
		"an unknown scheme":       "kafka://collector/audit",
		"no scheme at all":        "/var/log/audit.log",
		"plaintext http":          "http://collector.siros.org/audit",
		"a relative file path":    "file://relative/path.log",
		"an unparseable fsync":    "file:///tmp/x.log?fsync=sometimes",
		"a negative fsync window": "file:///tmp/x.log?fsync=interval:-5s",
		"a non-duration interval": "file:///tmp/x.log?fsync=interval:soon",
		"a unix path that is rel": "unix://sock",
	} {
		t.Run(name, func(t *testing.T) {
			s, err := Open(dest)
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open(%q) must refuse at startup", dest)
			}
		})
	}
}

// TestOpenNamesTheSchemesItAccepts: the refusal has to be actionable, so
// it lists what would have worked.
func TestOpenNamesTheSchemesItAccepts(t *testing.T) {
	_, err := Open("kafka://collector/audit")
	if err == nil {
		t.Fatal("expected a refusal")
	}
	for _, want := range []string{"stderr", "stdout", "file", "unix", "https"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal should name %q as an option: %s", want, err)
		}
	}
}

func TestOpenStdStreams(t *testing.T) {
	for _, dest := range []string{"stderr", "stdout", ""} {
		s, err := FromConfig(AuditCfg{Destination: dest})
		if err != nil {
			t.Fatalf("FromConfig(%q): %v", dest, err)
		}
		if err := s.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}
}

func TestFileSinkWritesAndSyncs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")

	s, err := Open("file://" + path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.WriteRecord([]byte(`{"type":"secevent","jws":"abc"}`)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(got) != `{"type":"secevent","jws":"abc"}`+"\n" {
		t.Fatalf("one JSON line with a trailing newline, got %q", got)
	}
}

// TestFileSinkAppends: an audit file is never truncated, because the
// records already in it are the point.
func TestFileSinkAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte("{\"existing\":true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := Open("file://" + path + "?fsync=interval:1h")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.WriteRecord([]byte(`{"type":"secevent"}`)); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Close syncs even on an interval policy, so nothing is lost at
	// shutdown - the records a shutdown audit most wants.
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	got, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(got), `{"existing":true}`) {
		t.Fatal("the file was truncated; audit records must survive a restart")
	}
	if !strings.Contains(string(got), `{"type":"secevent"}`) {
		t.Fatal("the new record was not appended")
	}
}

func TestFileSinkRefusesAnUnwritablePath(t *testing.T) {
	_, err := Open("file:///nonexistent-directory-abc123/audit.log")
	if err == nil {
		t.Fatal("a path that cannot be opened must be refused at startup")
	}
}

func TestUnixSinkWrites(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "audit.sock")

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	defer func() { _ = ln.Close() }()

	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		b := make([]byte, 256)
		n, _ := conn.Read(b)
		got <- string(b[:n])
	}()

	s, err := Open("unix://" + sock)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.WriteRecord([]byte(`{"type":"secevent"}`)); err != nil {
		t.Fatalf("write: %v", err)
	}

	select {
	case line := <-got:
		if line != `{"type":"secevent"}`+"\n" {
			t.Fatalf("collector saw %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("collector never received the record")
	}
	_ = s.Close()
}

func TestUnixSinkRefusesAMissingSocket(t *testing.T) {
	_, err := Open("unix://" + filepath.Join(t.TempDir(), "absent.sock"))
	if err == nil {
		t.Fatal("a socket nothing is listening on must be refused at startup")
	}
}

func TestHTTPSSinkReportsCollectorRefusal(t *testing.T) {
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 256)
		n, _ := r.Body.Read(b)
		gotBody = string(b[:n])
		if r.URL.Path == "/refuse" {
			w.WriteHeader(http.StatusInsufficientStorage)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	// httptest gives http://; exercise the sink directly so the transport
	// is the same code path the https scheme produces.
	ok := &httpSink{url: srv.URL + "/accept", client: srv.Client()}
	if err := ok.WriteRecord([]byte(`{"type":"secevent"}`)); err != nil {
		t.Fatalf("a 204 is success: %v", err)
	}
	if gotBody != `{"type":"secevent"}` {
		t.Fatalf("collector saw %q", gotBody)
	}

	bad := &httpSink{url: srv.URL + "/refuse", client: srv.Client()}
	err := bad.WriteRecord([]byte(`{"type":"secevent"}`))
	if err == nil {
		t.Fatal("a 507 from the collector must surface as an error")
	}
	if !strings.Contains(err.Error(), "507") {
		t.Errorf("the error should carry the status: %s", err)
	}
}

func TestFailClosedIsCarried(t *testing.T) {
	e, _ := sinkTestSigner(t)
	if e.FailClosed() {
		t.Error("default is fail-open, as the config default says")
	}
	WithFailClosed(true)(e)
	if !e.FailClosed() {
		t.Error("the flag must reach the call sites that honour it")
	}
}

// TestDefaultSinkOutputIsIngestible pins the wire contract with
// cmd/set-checkpoint and with the Rust port.
//
// The default destination changed from slog.Default() to a JSON-line
// sink on stderr. That is deliberate - slog's own default is a TEXT
// handler, so the previous default produced lines ExtractJWS could not
// parse at all, and a service only got ingestible output by installing a
// JSON handler itself. The destination is still stderr; the bytes are now
// the ones the checkpointer documents.
func TestDefaultSinkOutputIsIngestible(t *testing.T) {
	captured := &failingSink{}
	e, _ := sinkTestSigner(t)
	WithSink(captured)(e)

	if err := e.EmitWithSubject(set.EventCredentialIssued, "urn:uuid:cred-1", map[string]any{
		"status_list_entry": 42,
	}); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if err := e.Emit(set.EventStatusRevoked, nil); err != nil {
		t.Fatalf("emit: %v", err)
	}

	if len(captured.lines) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(captured.lines))
	}

	// What the checkpointer actually does with each line.
	for i, line := range captured.lines {
		jws, ok := ExtractJWS(line)
		if !ok {
			t.Fatalf("line %d is not recognised as a secevent: %s", i, line)
		}
		if jws == "" {
			t.Fatalf("line %d carried no JWS", i)
		}
	}

	// And the routing hints the doc comment promises.
	var first struct {
		Type  string `json:"type"`
		Event string `json:"event"`
		Iss   string `json:"iss"`
		Msg   string `json:"msg"`
		Prev  string `json:"prev"`
	}
	if err := json.Unmarshal(captured.lines[0], &first); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if first.Type != "secevent" || first.Msg != "secevent" {
		t.Errorf("type/msg markers: %+v", first)
	}
	if first.Event != string(set.EventCredentialIssued) {
		t.Errorf("event hint = %q", first.Event)
	}
	if first.Iss != "https://test.siros.org" {
		t.Errorf("iss = %q", first.Iss)
	}
	// prev is omitted at chain start, present afterwards.
	if first.Prev != "" {
		t.Errorf("the first record starts the chain, so prev must be absent: %q", first.Prev)
	}
	var second struct {
		Prev string `json:"prev"`
	}
	_ = json.Unmarshal(captured.lines[1], &second)
	if second.Prev == "" {
		t.Error("the second record must carry the chain hash")
	}
}

// TestWithLoggerStillWorks: the escape hatch keeps working for services
// that want records inline with their operational logs.
func TestWithLoggerStillWorks(t *testing.T) {
	var buf strings.Builder
	e, _ := sinkTestSigner(t)
	WithLogger(slogJSON(&buf))(e)

	if err := e.Emit(set.EventVPRejected, map[string]any{"reason": "audience"}); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if _, ok := ExtractJWS([]byte(strings.TrimSpace(buf.String()))); !ok {
		t.Fatalf("slog path should still produce an ingestible line: %s", buf.String())
	}
}

func slogJSON(w *strings.Builder) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, nil))
}

// TestOpenHTTPSBuildsASink covers the scheme wiring. The round trip
// itself is covered against a test server above; what is checked here is
// that https:// is accepted and produces a usable sink.
func TestOpenHTTPSBuildsASink(t *testing.T) {
	s, err := Open("https://collector.siros.org/audit")
	if err != nil {
		t.Fatalf("https must be accepted: %v", err)
	}
	if _, ok := s.(*httpSink); !ok {
		t.Fatalf("https:// should build an httpSink, got %T", s)
	}
	if err := s.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}

// TestIntervalFsyncSyncsInBackground covers the periodic policy: records
// reach the disk without an fsync on every write.
func TestIntervalFsyncSyncsInBackground(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	s, err := Open("file://" + path + "?fsync=interval:20ms")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = s.Close() }()

	if err := s.WriteRecord([]byte(`{"type":"secevent","jws":"a"}`)); err != nil {
		t.Fatalf("write: %v", err)
	}

	// The loop syncs what is dirty; the bytes are visible either way, so
	// what is asserted is that the loop runs and clears the flag rather
	// than wedging.
	fs, ok := s.(*fileSink)
	if !ok {
		t.Fatalf("expected a fileSink, got %T", s)
	}
	deadline := time.After(3 * time.Second)
	for {
		fs.dirtyMu.Lock()
		dirty := fs.dirty
		fs.dirtyMu.Unlock()
		if !dirty {
			break
		}
		select {
		case <-deadline:
			t.Fatal("the interval sync loop never cleared the dirty flag")
		case <-time.After(5 * time.Millisecond):
		}
	}

	got, _ := os.ReadFile(path)
	if !strings.Contains(string(got), `"jws":"a"`) {
		t.Fatalf("record not on disk: %q", got)
	}
}

// TestEmitterCloseReleasesTheSink: an Emitter that owns a sink closes it,
// so a file policy gets its final sync.
func TestEmitterCloseReleasesTheSink(t *testing.T) {
	sink := &failingSink{}
	e, _ := sinkTestSigner(t)
	WithSink(sink)(e)

	if err := e.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if !sink.closed {
		t.Fatal("Emitter.Close must release its sink")
	}
}

// TestPartialWritePoisonsTheSink is the corruption a short write would
// otherwise cause.
//
// Half a line reaches the destination. The emitter correctly does not
// advance its chain - but if the sink accepted the next record, it would
// be appended straight onto that fragment, producing one malformed line
// carrying two records. A stream that ends is auditable; one spliced
// mid-record is not.
func TestPartialWritePoisonsTheSink(t *testing.T) {
	w := &shortWriter{}
	s := &writerSink{w: w}

	err := s.WriteRecord([]byte(`{"type":"secevent","jws":"a"}`))
	if err == nil {
		t.Fatal("a short write must surface")
	}
	if !strings.Contains(err.Error(), "mid-line") {
		t.Errorf("the error should say the destination is mid-line: %s", err)
	}

	// The next record must not be spliced onto the fragment.
	w.writes = 0
	if err := s.WriteRecord([]byte(`{"type":"secevent","jws":"b"}`)); err == nil {
		t.Fatal("a poisoned sink must refuse later records")
	}
	if w.writes != 0 {
		t.Fatal("the sink wrote again after leaving the destination mid-line")
	}
}

// TestWriteErrorWithNothingWrittenDoesNotPoison: a destination that
// refused the whole line is still at a line boundary, so the sink stays
// usable and a transient refusal does not end the audit stream.
func TestWriteErrorWithNothingWrittenDoesNotPoison(t *testing.T) {
	w := &refusingWriter{}
	s := &writerSink{w: w}

	if err := s.WriteRecord([]byte(`{"a":1}`)); err == nil {
		t.Fatal("the refusal must surface")
	}
	w.fail = false
	if err := s.WriteRecord([]byte(`{"a":2}`)); err != nil {
		t.Fatalf("nothing was written, so the sink should still work: %v", err)
	}
}

type shortWriter struct{ writes int }

func (w *shortWriter) Write(p []byte) (int, error) {
	w.writes++
	return len(p) / 2, nil
}

type refusingWriter struct {
	fail  bool
	lines int
}

func (w *refusingWriter) Write(p []byte) (int, error) {
	if !w.fail && w.lines > 0 {
		return len(p), nil
	}
	if w.lines == 0 {
		w.lines++
		return 0, errors.New("destination refused")
	}
	return len(p), nil
}

// TestHTTPSRequiresAHost: https:///audit parses, has no host, and would
// only fail at the first record without this.
func TestHTTPSRequiresAHost(t *testing.T) {
	for _, dest := range []string{"https:///audit", "https://", "https://:8443/audit"} {
		if s, err := Open(dest); err == nil {
			_ = s.Close()
			t.Errorf("Open(%q) must be refused at startup", dest)
		}
	}
}

// TestHTTPSSinkSendsJSON pins the media type. The body is the JSON
// envelope carrying the JWS, not a bare SET token, and a collector
// routing on content type would misparse it under the token's type.
func TestHTTPSSinkSendsJSON(t *testing.T) {
	var gotType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotType = r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	s := &httpSink{url: srv.URL, client: srv.Client()}
	if err := s.WriteRecord([]byte(`{"type":"secevent","jws":"x"}`)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if gotType != "application/json" {
		t.Errorf("content type = %q, want application/json: the body is the envelope, not a bare JWT", gotType)
	}
}

// TestSyncFailureIsTerminal: the line is already in the file, so taking
// another record would put two records at one chain position if the
// first becomes durable after all.
func TestSyncFailureIsTerminal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	s, err := Open("file://" + path + "?fsync=interval:1h")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	fs := s.(*fileSink)

	if err := fs.WriteRecord([]byte(`{"a":1}`)); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Stand in for a disk that cannot sync.
	fs.dirtyMu.Lock()
	fs.syncErr = errors.New("no space left on device")
	fs.dirtyMu.Unlock()

	err = fs.WriteRecord([]byte(`{"a":2}`))
	if err == nil {
		t.Fatal("a failed sync must surface on the next record")
	}
	if !strings.Contains(err.Error(), "may not be on disk") {
		t.Errorf("the error should say what is at risk: %s", err)
	}

	// Terminal, not advisory: it must not clear itself.
	if err := fs.WriteRecord([]byte(`{"a":3}`)); err == nil {
		t.Fatal("the sink must stay failed rather than resume at a chain position that may be taken")
	}
	if cerr := fs.Close(); cerr == nil {
		t.Error("Close must also report the failure")
	}
}

// TestEveryFsyncFailureIsTerminal covers the same rule on the default
// durability policy, where the sync happens inside WriteRecord.
func TestEveryFsyncFailureIsTerminal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	s, err := Open("file://" + path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	fs := s.(*fileSink)

	// Fail only the fsync. The write must still succeed, or the test
	// would pass on the write error and never reach the path under test.
	fs.syncFn = func() error { return errors.New("no space left on device") }

	if err := fs.WriteRecord([]byte(`{"a":1}`)); err == nil {
		t.Fatal("a failed fsync must surface")
	}
	// The line did land in the file, which is the whole problem.
	if got, _ := os.ReadFile(path); !strings.Contains(string(got), `{"a":1}`) {
		t.Fatalf("the record should be in the file: %q", got)
	}
	if err := fs.WriteRecord([]byte(`{"a":2}`)); err == nil {
		t.Fatal("the sink must be terminal after a failed fsync")
	}
	if got, _ := os.ReadFile(path); strings.Contains(string(got), `{"a":2}`) {
		t.Error("a record was written at a chain position that may already be taken")
	}
}

// TestSyncFailureKeepsTheFileDirty: syncIfDirty must not clear the flag
// on a failed sync, or the records it covered are silently abandoned.
func TestSyncFailureKeepsTheFileDirty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	s, err := Open("file://" + path + "?fsync=interval:1h")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	fs := s.(*fileSink)

	if err := fs.WriteRecord([]byte(`{"a":1}`)); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Close the descriptor so Sync fails, then drive the loop body.
	_ = fs.file.Close()
	fs.syncIfDirty()

	fs.dirtyMu.Lock()
	dirty, serr := fs.dirty, fs.syncErr
	fs.dirtyMu.Unlock()

	if !dirty {
		t.Error("a failed sync must leave the file marked dirty")
	}
	if serr == nil {
		t.Error("a failed sync must be remembered")
	}
}

// TestTornTailIsRefused: a crash mid-write leaves an unterminated line.
// Appending to it splices the next record onto the fragment - the same
// corruption writeLocked refuses within a run, which a restart must not
// launder.
func TestTornTailIsRefused(t *testing.T) {
	dir := t.TempDir()
	torn := filepath.Join(dir, "torn.log")
	if err := os.WriteFile(torn, []byte(`{"type":"secevent","jw`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := Open("file://" + torn); err == nil {
		_ = s.Close()
		t.Fatal("a destination ending mid-line must be refused")
	} else if !strings.Contains(err.Error(), "mid-line") {
		t.Errorf("the error should say why: %s", err)
	}

	// A clean tail, an empty file and a missing file all start at a line
	// boundary and must be accepted.
	for name, data := range map[string]string{
		"clean.log": "{\"a\":1}\n",
		"empty.log": "",
	} {
		pth := filepath.Join(dir, name)
		if err := os.WriteFile(pth, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Open("file://" + pth)
		if err != nil {
			t.Errorf("Open(%s) should be accepted: %v", name, err)
			continue
		}
		_ = s.Close()
	}
	s, err := Open("file://" + filepath.Join(dir, "absent.log"))
	if err != nil {
		t.Errorf("a missing file should be created, not refused: %v", err)
	} else {
		_ = s.Close()
	}
}

// TestHTTPSRefusesRedirects: refusing http:// at startup means nothing
// if a redirect can carry the payload there anyway.
func TestHTTPSRefusesRedirects(t *testing.T) {
	var reached bool
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	defer plain.Close()

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()

	s, err := Open("https://collector.example.org/audit")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	hs := s.(*httpSink)
	hs.url = redir.URL
	hs.client.Transport = redir.Client().Transport

	err = hs.WriteRecord([]byte(`{"type":"secevent","jws":"x"}`))
	if err == nil {
		t.Fatal("a redirected record must be reported as a failure")
	}
	if reached {
		t.Error("the record was forwarded to the redirect target")
	}
}

// TestHTTPUncertainDeliveryIsTerminal: a collector can store the record
// and then fail to say so. Unknown is not the same as failed, and the
// next record would reuse this one's chain position.
func TestHTTPUncertainDeliveryIsTerminal(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	s := &httpSink{url: srv.URL, client: srv.Client()}
	if err := s.WriteRecord([]byte(`{"a":1}`)); err == nil {
		t.Fatal("a 5xx must surface")
	}
	if err := s.WriteRecord([]byte(`{"a":2}`)); err == nil {
		t.Fatal("the sink must be terminal after an uncertain delivery")
	}
	if hits != 1 {
		t.Errorf("the second record must not be sent; server saw %d", hits)
	}
}

// TestHTTPRefusalIsNotTerminal: a 4xx is the collector deciding not to
// take the record, so the chain position is still free.
func TestHTTPRefusalIsNotTerminal(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hits == 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	s := &httpSink{url: srv.URL, client: srv.Client()}
	if err := s.WriteRecord([]byte(`{"a":1}`)); err == nil {
		t.Fatal("a 4xx must surface")
	}
	if err := s.WriteRecord([]byte(`{"a":2}`)); err != nil {
		t.Fatalf("an explicit refusal must not end the sink: %v", err)
	}
}

// TestUnixWriteDeadline: a collector that stays connected but stops
// reading must not block the emitter for ever.
func TestUnixWriteDeadline(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "a.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	defer func() { _ = ln.Close() }()

	// Accept and never read.
	accepted := make(chan net.Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			accepted <- c
		}
	}()

	s, err := Open("unix://" + sock)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = s.Close() }()
	us := s.(*unixSink)
	us.timeout = 100 * time.Millisecond

	// Fill the socket buffer; one of these writes must time out rather
	// than block for ever.
	big := make([]byte, 1<<16)
	for i := range big {
		big[i] = 'x'
	}
	done := make(chan error, 1)
	go func() {
		var werr error
		for i := 0; i < 200; i++ {
			if werr = us.WriteRecord(big); werr != nil {
				break
			}
		}
		done <- werr
	}()

	select {
	case werr := <-done:
		if werr == nil {
			t.Fatal("expected a write to fail once the buffer filled")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("WriteRecord blocked indefinitely on an unread socket")
	}
	if c := <-accepted; c != nil {
		_ = c.Close()
	}
}

// TestFsyncIntervalGrammarMatchesRust: the Rust siros-set crate parses
// this value with secs.parse::<u64>(), so bare seconds is the portable
// spelling and must work here too.
func TestFsyncIntervalGrammarMatchesRust(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want time.Duration
	}{
		{"interval:30", 30 * time.Second},
		{"interval:30s", 30 * time.Second},
		{"interval:2m", 2 * time.Minute},
	} {
		q := url.Values{}
		q.Set("fsync", tc.raw)
		got, err := parseFsync(q)
		if err != nil {
			t.Errorf("parseFsync(%q): %v", tc.raw, err)
			continue
		}
		if got.Interval != tc.want {
			t.Errorf("parseFsync(%q) = %v, want %v", tc.raw, got.Interval, tc.want)
		}
	}
	for _, bad := range []string{"interval:0", "interval:-5", "interval:abc", "sometimes"} {
		q := url.Values{}
		q.Set("fsync", bad)
		if _, err := parseFsync(q); err == nil {
			t.Errorf("parseFsync(%q) should be refused", bad)
		}
	}
}

// TestOneWriterPerDestination: two processes can both see an intact tail
// at startup, and when one leaves a partial line the other appends onto
// the fragment while its own poisoned flag knows nothing about it.
// O_APPEND orders writes; it does not make them exclusive.
func TestOneWriterPerDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")

	first, err := Open("file://" + path)
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	defer func() { _ = first.Close() }()

	second, err := Open("file://" + path)
	if err == nil {
		_ = second.Close()
		t.Fatal("a second writer on the same audit destination must be refused")
	}
	if !strings.Contains(err.Error(), "already writing") {
		t.Errorf("the error should say why: %s", err)
	}

	// The lock goes with the descriptor, so closing frees it - otherwise
	// a restart after a crash could never reopen its own audit file.
	if cerr := first.Close(); cerr != nil {
		t.Fatalf("close: %v", cerr)
	}
	again, err := Open("file://" + path)
	if err != nil {
		t.Fatalf("after the first writer closed, reopening must work: %v", err)
	}
	_ = again.Close()
}

// TestNonRegularTargetsRefused: /dev/null stats as an empty, intact
// destination and then fails its first fsync with EINVAL - and under an
// interval policy the writes report success while records go nowhere.
func TestNonRegularTargetsRefused(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err != nil {
		t.Skip("no /dev/null here")
	}
	if s, err := Open("file:///dev/null"); err == nil {
		_ = s.Close()
		t.Fatal("a character device must be refused at startup")
	} else if !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("the error should say why: %s", err)
	}

	dir := t.TempDir()
	fifo := filepath.Join(dir, "p.fifo")
	if err := makeFifo(fifo); err != nil {
		t.Skipf("cannot make a FIFO here: %v", err)
	}
	// Hold the read end so opening for write does not block.
	go func() { f, _ := os.OpenFile(fifo, os.O_RDONLY, 0); _ = f }()
	done := make(chan error, 1)
	go func() {
		s, err := Open("file://" + fifo)
		if err == nil {
			_ = s.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO must be refused at startup")
		}
	case <-time.After(5 * time.Second):
		t.Skip("opening the FIFO blocked; the device case already covers the rule")
	}
}

// TestCloseIsIdempotent: an emitter that owns its sink closes it, and the
// caller that built the sink usually defers a Close too, so the second
// call is the normal case rather than a misuse.
func TestCloseIsIdempotent(t *testing.T) {
	for _, dest := range []string{
		"file://" + filepath.Join(t.TempDir(), "a.log"),
		"file://" + filepath.Join(t.TempDir(), "b.log") + "?fsync=interval:1h",
	} {
		s, err := Open(dest)
		if err != nil {
			t.Fatalf("open %s: %v", dest, err)
		}
		if err := s.WriteRecord([]byte(`{"a":1}`)); err != nil {
			t.Fatalf("write: %v", err)
		}
		first := s.Close()
		if first != nil {
			t.Errorf("first close of %s: %v", dest, first)
		}
		// Must not panic on the closed stop channel.
		if second := s.Close(); second != first {
			t.Errorf("second close of %s returned %v, want the first result %v", dest, second, first)
		}
	}
}

// TestNewFileIsDurablyCreated: syncing the file alone leaves its name in
// the directory's unflushed metadata, so the records the default policy
// already called durable could vanish with the directory entry. The
// directory is synced on creation, and only on creation.
func TestNewFileIsDurablyCreated(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fresh.log")

	var synced []string
	orig := syncParentDirFn
	syncParentDirFn = func(p string) error { synced = append(synced, p); return orig(p) }
	defer func() { syncParentDirFn = orig }()

	s, err := Open("file://" + path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if len(synced) != 1 || synced[0] != path {
		t.Fatalf("creating the audit file must sync its directory; got %v", synced)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Reopening an existing file has nothing new to make durable.
	again, err := Open("file://" + path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = again.Close() }()
	if len(synced) != 1 {
		t.Errorf("reopening an existing file should not resync the directory; got %v", synced)
	}

	// A failure must be reported, not ignored.
	if err := syncParentDir(filepath.Join(dir, "nope", "x.log")); err == nil {
		t.Error("an unopenable parent directory must be reported")
	}
}

// TestCredentialIssuedReachesTheSink is the end-to-end shape a revocation
// consumer reads: the record must carry the status list entry and the
// matched identity through signing, the chain and the wire line.
func TestCredentialIssuedReachesTheSink(t *testing.T) {
	e, _ := sinkTestSigner(t)
	var buf bytes.Buffer
	WithSink(newWriterSink(&buf, false))(e)

	err := e.EmitCredentialIssued("subject-42", set.CredentialIssued{
		CredentialID: "urn:uuid:9f1",
		Type:         "urn:eudi:pid:1",
		Format:       "dc+sd-jwt",
		Status: &set.CredentialStatus{
			StatusList: set.StatusListEntry{URI: "https://status.siros.org/lists/3", Index: 412},
		},
		Identity: &set.MatchedIdentity{
			Source:    "se.skatteverket.navet",
			MatchedOn: []string{"personal_administrative_number"},
		},
	}, map[string]any{"personal_administrative_number": "19700101-1234"}, set.ClaimPolicy{})
	if err != nil {
		t.Fatalf("emit: %v", err)
	}

	line := strings.TrimSpace(buf.String())
	jws, ok := ExtractJWS([]byte(line))
	if !ok {
		t.Fatalf("the checkpointer must be able to read this line: %q", line)
	}

	// Decode the signed payload the way a consumer would.
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", jws)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("payload: %v", err)
	}
	var payload struct {
		Subject string `json:"sub"`
		Events  map[string]struct {
			CredentialID string `json:"credential_id"`
			Status       struct {
				StatusList struct {
					URI string `json:"uri"`
					Idx int    `json:"idx"`
				} `json:"status_list"`
			} `json:"status"`
			Identity struct {
				Source    string         `json:"source"`
				MatchedOn []string       `json:"matched_on"`
				Claims    map[string]any `json:"claims"`
			} `json:"identity"`
		} `json:"events"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}

	ev, found := payload.Events[string(set.EventCredentialIssued)]
	if !found {
		t.Fatalf("no credential:issued event in %s", raw)
	}
	if ev.Status.StatusList.URI != "https://status.siros.org/lists/3" || ev.Status.StatusList.Idx != 412 {
		t.Errorf("a consumer cannot revoke without the status entry: %s", raw)
	}
	if ev.Identity.Claims["personal_administrative_number"] != "19700101-1234" {
		t.Errorf("the matched identity did not survive: %s", raw)
	}
	if ev.Identity.Source != "se.skatteverket.navet" {
		t.Errorf("the source did not survive: %s", raw)
	}
	if payload.Subject != "subject-42" {
		t.Errorf("subject = %q, want subject-42", payload.Subject)
	}
	if ev.CredentialID != "urn:uuid:9f1" {
		t.Errorf("credential id did not survive: %s", raw)
	}
}

// TestExactNumbersSurviveSigningAndParsing closes the loop the writer
// fix alone leaves open: a consumer reads records back through
// set.Parse, and a plain decode there would hand it a different id than
// the signature covers.
func TestExactNumbersSurviveSigningAndParsing(t *testing.T) {
	e, key := sinkTestSigner(t)
	var buf bytes.Buffer
	WithSink(newWriterSink(&buf, false))(e)

	const exact = int64(9007199254740993)
	err := e.EmitCredentialIssued("subject-1", set.CredentialIssued{
		Status: &set.CredentialStatus{
			StatusList: set.StatusListEntry{URI: "https://status.siros.org/lists/3", Index: 7},
		},
	}, map[string]any{"id": exact}, set.ClaimPolicy{})
	if err != nil {
		t.Fatalf("emit: %v", err)
	}

	jws, ok := ExtractJWS([]byte(strings.TrimSpace(buf.String())))
	if !ok {
		t.Fatal("no JWS on the wire")
	}
	rec, err := set.Parse(jws, &key.PublicKey)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	data := rec.Events[set.EventCredentialIssued]
	identity, _ := data["identity"].(map[string]any)
	claims, _ := identity["claims"].(map[string]any)
	got := claims["id"]

	num, ok := got.(json.Number)
	if !ok {
		t.Fatalf("a consumer got %T (%v), not an exact number", got, got)
	}
	if num.String() != "9007199254740993" {
		t.Errorf("the id came back as %s, not %d", num.String(), exact)
	}
}
