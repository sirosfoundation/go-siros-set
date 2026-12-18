// Package emit provides a lightweight SET record emitter that writes signed
// audit records through Go's standard log/slog package.
//
// # Hash Chain
//
// Each record carries prev=SHA-256(previous JWS) and a block sequence number.
// A new Emitter starts with prev="" (empty), marking a chain boundary.
// Each process creates its own chain segment — there is no attempt to recover
// the previous chain head on restart. The checkpointer (Level 2) stitches
// chain segments together via the Merkle tree, so chain boundaries are
// auditable but not a gap in tamper evidence.
//
// # Log Output
//
// SET records are emitted as structured slog entries with type="secevent",
// mixed into the service's normal log stream. Any log pipeline can filter
// on the "type" field to extract SET records for aggregation.
//
// Example slog/JSON output:
//
//	{"time":"...","level":"INFO","msg":"secevent","type":"secevent","jws":"eyJ...","event":"urn:siros:audit:key:sign","iss":"https://r2ps.siros.org","bseq":0}
//
// The "jws" field is self-contained: a compact JWS that can be independently
// verified with the emitter's public key. The outer fields are hints for
// log routing — they are NOT trusted for verification.
//
// Extraction in common pipelines:
//
//	jq:       select(.type == "secevent") | .jws
//	fluentd:  <filter> @type grep regexp1 type secevent </filter>
//	Loki:     {app="r2ps"} | json | type="secevent"
//	grep:     grep '"type":"secevent"'
package emit

import (
	"crypto/sha256"
	"encoding/hex"

	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/sirosfoundation/go-siros-set/internal/jsonx"

	"github.com/go-jose/go-jose/v4"

	"github.com/sirosfoundation/go-siros-set/set"
)

// DefaultBlockSize is the number of records per block in the hash chain.
// After this many records the block sequence number resets to zero,
// marking a block boundary for the Level-2 Merkle tree.
const DefaultBlockSize uint64 = 100

// Emitter signs SET records and writes them as structured slog entries.
// It maintains a SHA-256 hash chain: each record carries the hash of
// the previous compact JWS, providing per-node tamper evidence without
// any external coordination.
type Emitter struct {
	// sink is where records land. Exactly one of sink and logger is used;
	// logger is the compatibility path and cannot report write failures.
	sink       Sink
	logger     *slog.Logger
	signer     jose.Signer
	issuer     string
	blockSize  uint64
	failClosed bool

	// Hash chain state (protected by mu)
	mu       sync.Mutex
	prevHash string // hex SHA-256 of previous compact JWS; "" at chain start
	blockSeq uint64 // 0-based position within current block
}

// Option configures an Emitter.
type Option func(*Emitter)

// WithLogger mixes records into an existing slog stream.
//
// The escape hatch, kept for services that want audit records inline with
// their operational logs. It cannot report delivery failures - slog's
// methods return nothing - so an Emitter built this way advances its hash
// chain over records it cannot confirm. Prefer WithSink or FromConfig
// where tamper evidence is the point.
func WithLogger(l *slog.Logger) Option {
	return func(e *Emitter) {
		e.logger = l
		e.sink = nil
	}
}

// WithSink sends records to a destination that reports write failures.
func WithSink(s Sink) Option {
	return func(e *Emitter) {
		e.sink = s
		e.logger = nil
	}
}

// WithFailClosed records whether the caller should refuse an operation it
// could not audit.
//
// The Emitter does not enforce this - it has no idea what operation was
// being audited - but it carries the flag so one configuration setting
// reaches the call sites that must honour it. See Emitter.FailClosed.
func WithFailClosed(b bool) Option {
	return func(e *Emitter) {
		e.failClosed = b
	}
}

// WithBlockSize sets the number of records per block. The block
// sequence number resets to zero after this many records, creating a
// block boundary. Set to 0 to disable block boundaries.
func WithBlockSize(n uint64) Option {
	return func(e *Emitter) {
		e.blockSize = n
	}
}

// New creates an Emitter that signs records and logs them via slog.
// The hash chain starts with prev="" and block sequence 0.
func New(issuer string, signer jose.Signer, opts ...Option) *Emitter {
	e := &Emitter{
		signer:    signer,
		issuer:    issuer,
		blockSize: DefaultBlockSize,
	}
	for _, opt := range opts {
		opt(e)
	}
	if e.sink == nil && e.logger == nil {
		// stderr, as before, but as a sink: the default path can now say
		// when a record did not land.
		e.sink = newWriterSink(os.Stderr, false)
	}
	return e
}

// FailClosed reports whether a caller that could not emit should refuse
// the operation it was auditing.
func (e *Emitter) FailClosed() bool {
	return e.failClosed
}

// Close releases the sink, if this Emitter owns one.
func (e *Emitter) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sink == nil {
		return nil
	}
	return e.sink.Close()
}

// Emit creates, signs, and logs a SET record.
// eventData may be nil for events with no additional data.
func (e *Emitter) Emit(eventURI set.EventURI, eventData map[string]any) error {
	rec := set.NewRecord(e.issuer, eventURI, eventData)
	return e.EmitRecord(rec)
}

// EmitWithSubject creates, signs, and logs a SET record with a subject.
func (e *Emitter) EmitWithSubject(eventURI set.EventURI, subject string, eventData map[string]any) error {
	rec := set.NewRecord(e.issuer, eventURI, eventData).WithSubject(subject)
	return e.EmitRecord(rec)
}

// EmitCredentialIssued records an issuance a revocation backend can act
// on: the credential's status list entry plus the identity the issuer
// matched, with claims filtered and optionally hashed by policy.
//
// subject is the identifier for the credential's subject; pass "" when
// there is none to record.
func (e *Emitter) EmitCredentialIssued(subject string, c set.CredentialIssued, claims map[string]any, policy set.ClaimPolicy) error {
	data, err := set.NewCredentialIssued(c, claims, policy)
	if err != nil {
		return err
	}
	if subject != "" {
		return e.EmitWithSubject(set.EventCredentialIssued, subject, data)
	}
	return e.Emit(set.EventCredentialIssued, data)
}

// EmitRecord signs and logs a pre-built SET record.
// The record's Prev and BlockSeq fields are set by the emitter to
// maintain the hash chain — callers should not set them.
func (e *Emitter) EmitRecord(rec *set.Record) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Stamp chain fields before signing
	rec.Prev = e.prevHash
	rec.BlockSeq = e.blockSeq

	compact, err := rec.Sign(e.signer)
	if err != nil {
		return fmt.Errorf("emit: sign: %w", err)
	}

	// Extract the first event URI for the log line hint
	var eventHint string
	for uri := range rec.Events {
		eventHint = string(uri)
		break
	}

	if err := e.deliver(rec, compact, eventHint); err != nil {
		// The chain does NOT advance. This record never reached the
		// destination, so the next one takes its place in the chain and
		// the stream stays continuous. Advancing here would leave a gap,
		// and a gap is indistinguishable from a deletion - which is the
		// one thing a tamper-evidence log must never produce by itself.
		return err
	}

	h := sha256.Sum256([]byte(compact))
	e.prevHash = hex.EncodeToString(h[:])
	e.blockSeq++
	if e.blockSize > 0 && e.blockSeq >= e.blockSize {
		e.blockSeq = 0
	}
	return nil
}

// deliver writes one record, through whichever path this Emitter was
// built with.
func (e *Emitter) deliver(rec *set.Record, compact, eventHint string) error {
	if e.logger != nil {
		attrs := []any{
			"type", "secevent",
			"jws", compact,
			"event", eventHint,
			"iss", rec.Issuer,
			"bseq", rec.BlockSeq,
		}
		if rec.Prev != "" {
			attrs = append(attrs, "prev", rec.Prev)
		}
		e.logger.Info("secevent", attrs...)
		// slog reports nothing, so neither can we. Documented on
		// WithLogger rather than papered over here.
		return nil
	}

	line := logLine{
		Time:     time.Now().UTC().Format(time.RFC3339Nano),
		Level:    "INFO",
		Msg:      "secevent",
		Type:     "secevent",
		JWS:      compact,
		Event:    eventHint,
		Issuer:   rec.Issuer,
		BlockSeq: rec.BlockSeq,
		Prev:     rec.Prev,
	}
	// Same no-HTML-escaping rule as the payload inside it: the line is
	// machine-read by a collector, never embedded in a page.
	encoded, err := jsonx.Marshal(line)
	if err != nil {
		return fmt.Errorf("emit: encode log line: %w", err)
	}
	return e.sink.WriteRecord(encoded)
}

// logLine is the JSON shape the checkpointer filters on. The field names
// and the type="secevent" marker are the wire contract with
// cmd/set-checkpoint and with the Rust port; time/level/msg are there so
// the line reads like the slog output it replaces.
type logLine struct {
	Time     string `json:"time"`
	Level    string `json:"level"`
	Msg      string `json:"msg"`
	Type     string `json:"type"`
	JWS      string `json:"jws"`
	Event    string `json:"event"`
	Issuer   string `json:"iss"`
	BlockSeq uint64 `json:"bseq"`
	Prev     string `json:"prev,omitempty"`
}
