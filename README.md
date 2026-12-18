# go-siros-set

[![CI](https://github.com/sirosfoundation/go-siros-set/actions/workflows/ci.yml/badge.svg)](https://github.com/sirosfoundation/go-siros-set/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/sirosfoundation/go-siros-set)](https://goreportcard.com/report/github.com/sirosfoundation/go-siros-set)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sirosfoundation/go-siros-set/badge)](https://scorecard.dev/viewer/?uri=github.com/sirosfoundation/go-siros-set)
[![License: BSD-2-Clause](https://img.shields.io/badge/License-BSD--2--Clause-blue.svg)](LICENSE)

Go library for tamper-evident audit logging using Security Event Tokens
(RFC 8417) with hash-chain linking and Merkle tree completeness proofs.

Implements the FAU_STG_EXT (WSCA-FAU-02) Common Criteria requirement
for the SIROS ID ecosystem.

## Architecture

```
┌─ Service nodes (r2ps, etc.) ──────────────────────────────┐
│  emit.New(issuer, signer)                                 │
│  emit.Emit(eventURI, data) → sign → slog JSON line       │
│  Each record carries prev=SHA-256(previous JWS) + bseq    │
│  ─── Level 1: hash chain (local, per-node) ───            │
└───────────────────────────────────────────────────────────┘
                         │  stdout / journald
                         ▼
┌─ set-checkpoint (single writer) ──────────────────────────┐
│  stdin → extract JWS → store.Append()                     │
│  Every N records: merkle.Tree.AddLeaf() → Sign(TreeHead)  │
│  Signing via PEM key file or HSM (PKCS#11 / pkcs11pool)   │
│  ─── Level 2: Merkle tree (global, checkpointer) ───      │
└───────────────────────────────────────────────────────────┘
```

## Packages

| Package | Description |
|---------|-------------|
| `set` | SET (RFC 8417) record types with hash-chain fields (`prev`, `bseq`), JWS signing/verification |
| `emit` | Slog-based emitter with hash-chain state and configurable block boundaries |
| `store` | Append-only storage interface + file-backed and in-memory implementations |
| `merkle` | Merkle tree, inclusion/consistency proofs, signed tree heads, checkpointer |
| `cmd/set-checkpoint` | CLI tool: reads log streams, extracts SETs, builds Merkle tree, signs tree heads |

## Usage

### Emitting audit records (service side)

```go
import (
    "github.com/sirosfoundation/go-siros-set/emit"
    "github.com/sirosfoundation/go-siros-set/set"
)

// Create an emitter (hash chain starts automatically)
signer, _ := set.NewSigner(key, jose.ES256, "audit-key-1")
e := emit.New("https://r2ps.siros.org", signer)

// Emit audit records — each carries prev=SHA-256(previous JWS)
e.Emit(set.EventKeySign, map[string]any{"key_id": "k-1234"})
e.EmitWithSubject(set.EventWKAIssued, "client:alice", map[string]any{"wka_id": "w-1"})
```

Output (one JSON line per record, on stderr by default):

```json
{"time":"...","level":"INFO","msg":"secevent","type":"secevent","jws":"eyJ...","event":"urn:siros:audit:key:sign","iss":"https://r2ps.siros.org","bseq":0}
{"time":"...","level":"INFO","msg":"secevent","type":"secevent","jws":"eyJ...","event":"urn:siros:audit:wka:issued","iss":"https://r2ps.siros.org","bseq":1,"prev":"a1b2c3..."}
```

### Choosing a destination

The destination is configuration, not code, and the same grammar is used
by every SIROS service in both the Go and Rust implementations:

```toml
[audit]
destination = "stderr"                     # default
# "stdout"
# "file:///var/lib/siros/audit/set.log"    # + ?fsync=always (default) | ?fsync=interval:30
# "unix:///run/siros-audit/set.sock"
# "https://collector.siros.org/audit"
fail_closed = false
```

```go
sink, err := emit.FromConfig(emit.AuditCfg{Destination: cfg.Audit.Destination, FailClosed: cfg.Audit.FailClosed})
if err != nil {
    return err // an unusable destination is a boot failure, not a surprise at the first audited operation
}
defer sink.Close()

e := emit.New(issuer, signer, emit.WithSink(sink), emit.WithFailClosed(cfg.Audit.FailClosed))
```

`Emit` returns an error when the record did not reach the destination,
and the hash chain does **not** advance over it — the next record takes
its place, so the stream a verifier reads stays continuous. Callers that
set `fail_closed` should check `e.FailClosed()` and refuse the operation
they could not audit:

```go
if err := e.Emit(set.EventCredentialIssued, data); err != nil && e.FailClosed() {
    return fmt.Errorf("refusing to issue what cannot be audited: %w", err)
}
```

A file destination takes an exclusive advisory lock, so one audit file
has one writer: two processes appending to it would each police only
their own partial lines. The lock goes with the descriptor, so a crashed
process frees it and its successor can reopen the file. The destination
must be a regular file - a device or FIFO silently discards records
under an interval policy.

The fsync interval is a whole number of seconds, which is the spelling
the Rust `siros-set` crate parses. Go also accepts a Go duration
(`interval:30s`, `interval:2m`), but configuration meant to work against
both implementations should use the integer.

Delivery stops at the first record whose fate is unknown. A partial
write, a failed fsync after the line was appended, or a collector that
never answered all leave a chain position that may or may not be taken,
and a second record written there forks the chain - which is exactly the
damage tamper evidence exists to detect. The sink refuses further
records instead, so the failure reaches the operator while the stream is
still readable.

`emit.WithLogger` remains for services that want records inline with
their operational logs. It cannot report delivery failures, because
slog's methods return none — prefer a sink where tamper evidence matters.

### Credential issuance, for a revocation consumer

Most records say what happened and name the identifiers involved.
`credential:issued` is deliberately different: a consumer is expected to
drive a revocation backend from it, which needs the credential's status
list entry and the identity the issuer matched.

```go
err := e.EmitCredentialIssued(subjectID, set.CredentialIssued{
    CredentialID: credID,
    Type:         "urn:eudi:pid:1",
    Format:       "dc+sd-jwt",
    Status: &set.CredentialStatus{
        StatusList: set.StatusListEntry{URI: statusListURI, Index: idx},
    },
    Identity: &set.MatchedIdentity{
        Source:    "se.skatteverket.navet",
        MatchedOn: []string{"personal_administrative_number"},
    },
}, matchedClaims, cfg.Audit.ClaimPolicy)
```

The `status` object is the credential's own status claim, field names and
all, so a consumer joins on the value it already holds:

```json
{"credential_id":"urn:uuid:9f1","type":"urn:eudi:pid:1","format":"dc+sd-jwt",
 "status":{"status_list":{"uri":"https://status.siros.org/lists/3","idx":412}},
 "identity":{"source":"se.skatteverket.navet",
             "matched_on":["personal_administrative_number"],
             "claims":{"personal_administrative_number":"19700101-1234"}}}
```

An issuance without a resolvable status list entry is refused - no entry,
a relative URI, or one without an http/https host. A record a revocation
backend cannot act on is the one shape this event exists to prevent, and
the record is signed and permanent, so the check belongs before it is
built rather than when someone tries to revoke.

**These records are signed and hash-chained, so a claim value written
here cannot be redacted afterwards** - removing it breaks the chain that
proves nothing was removed. `set.ClaimPolicy` is how a deployment decides
what they hold:

```go
set.ClaimPolicy{
    Include: []string{"personal_administrative_number"}, // allowlist; empty = all
    Hash:    true,                                       // record digests, not values
    Salt:    cfg.Audit.ClaimSalt,                        // keep digests unguessable
}
```

Values are reduced to a canonical form before hashing - object keys
sorted, numbers as their exact literal - so the same address hashes alike
whether it was built as a Go struct or decoded into a map. Non-integer
numbers are refused rather than guessed at: two runtimes need not print a
float the same way, and a digest that silently differs between the issuer
and the backend matching against it is worse than a value this package
declines to take.

Hashing keeps the record useful for the job it exists to do: the same
identity hashes to the same digest, so a backend can still match a
subject it already knows without the log holding the value in the clear.
Salt it - a personal number is a small search space, and an unsalted
digest of one is barely a secret. Records built this way carry
`"claims_hashed": true`, so a consumer never mistakes a digest for a
value.

### Checkpointing (aggregator side)

```bash
# PEM key
kubectl logs -f deploy/r2ps | set-checkpoint \
  -key sth-key.pem -store /var/lib/set/r2ps.log -batch 100

# HSM via PKCS#11
journalctl -u r2ps -f -o json | set-checkpoint \
  -hsm-module /usr/lib/softhsm/libsofthsm2.so \
  -hsm-token siros-sth -hsm-pin "$PIN" -hsm-key sth-signing \
  -store /var/lib/set/r2ps.log
```

### Verifying records

```go
import "github.com/sirosfoundation/go-siros-set/set"

rec, err := set.Parse(compactJWS, &publicKey)
// rec.Prev  = SHA-256 hex of previous JWS (empty string at chain start)
// rec.BlockSeq = position within current block (resets every N records)
```

## License

BSD-2-Clause — see [LICENSE](LICENSE).
