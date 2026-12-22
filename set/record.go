package set

import (
	"bytes"
	"crypto"
	"encoding/json"

	"fmt"
	"time"

	"github.com/sirosfoundation/go-siros-set/internal/jsonx"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

// EventURI identifies the type of audit event.
type EventURI string

// Standard SIROS audit event URIs.
const (
	EventKeyGenerate      EventURI = "urn:siros:audit:key:generate"
	EventKeySign          EventURI = "urn:siros:audit:key:sign"
	EventKeyAgree         EventURI = "urn:siros:audit:key:agree"
	EventKeyDelete        EventURI = "urn:siros:audit:key:delete"
	EventWKAIssued        EventURI = "urn:siros:audit:wka:issued"
	EventWIAIssued        EventURI = "urn:siros:audit:wia:issued"
	EventWIRevoked        EventURI = "urn:siros:audit:wi:revoked"
	EventWISuspended      EventURI = "urn:siros:audit:wi:suspended"
	Event2FARegistered    EventURI = "urn:siros:audit:2fa:registered"
	Event2FAAuthenticated EventURI = "urn:siros:audit:2fa:authenticated"
	Event2FAChanged       EventURI = "urn:siros:audit:2fa:changed"
	Event2FAFailed        EventURI = "urn:siros:audit:2fa:failed"
	EventWICreated        EventURI = "urn:siros:audit:wi:created"
	EventWIDeactivated    EventURI = "urn:siros:audit:wi:deactivated"
	EventAdminAccess      EventURI = "urn:siros:audit:admin:access"
	EventConfigChange     EventURI = "urn:siros:audit:config:change"
	EventTenantCreated    EventURI = "urn:siros:audit:tenant:created"
	EventTenantUpdated    EventURI = "urn:siros:audit:tenant:updated"
	EventTenantDeleted    EventURI = "urn:siros:audit:tenant:deleted"
	EventUserAdded        EventURI = "urn:siros:audit:user:added"
	EventUserRemoved      EventURI = "urn:siros:audit:user:removed"
	EventUserSuspended    EventURI = "urn:siros:audit:user:suspended"
	EventUserDeleted      EventURI = "urn:siros:audit:user:deleted"
	EventIssuerCreated    EventURI = "urn:siros:audit:issuer:created"
	EventIssuerUpdated    EventURI = "urn:siros:audit:issuer:updated"
	EventIssuerDeleted    EventURI = "urn:siros:audit:issuer:deleted"
	EventVerifierCreated  EventURI = "urn:siros:audit:verifier:created"
	EventVerifierUpdated  EventURI = "urn:siros:audit:verifier:updated"
	EventVerifierDeleted  EventURI = "urn:siros:audit:verifier:deleted"
	EventInviteCreated    EventURI = "urn:siros:audit:invite:created"
	EventInviteUpdated    EventURI = "urn:siros:audit:invite:updated"
	EventInviteDeleted    EventURI = "urn:siros:audit:invite:deleted"
	EventR2PSStatusChange EventURI = "urn:siros:audit:r2ps:status:change"
	EventStartup          EventURI = "urn:siros:audit:system:startup"
	EventShutdown         EventURI = "urn:siros:audit:system:shutdown"
)

// Credential transaction events.
//
// The domains the issuing and verifying services audit, as distinct from
// the wallet-backend lifecycle above. Named on the same pattern so one
// collector sorts every SIROS service's stream by prefix, and mirrored by
// the Rust siros-set crate so the two emit the same URIs.
//
// What belongs in the event data is identifiers - credential id, status
// list entry, transaction id - and never claim values. An audit record is
// signed, long-lived, and shipped off the host; a PII payload in one is a
// PII payload everywhere it is copied.
const (
	// EventCredentialIssued records that a credential was issued. The
	// data ties it to the authentication that authorised it and to the
	// status list entry that can later revoke it.
	EventCredentialIssued EventURI = "urn:siros:audit:credential:issued"
	// EventCredentialFailed records an issuance that was refused or
	// errored, so a gap in issued credentials has an explanation.
	EventCredentialFailed EventURI = "urn:siros:audit:credential:failed"

	// EventVPAccepted records a presentation this verifier accepted.
	EventVPAccepted EventURI = "urn:siros:audit:vp:accepted"
	// EventVPRejected records one it refused, and why.
	EventVPRejected EventURI = "urn:siros:audit:vp:rejected"

	// EventReceiptIssued records a transaction receipt handed to a holder.
	EventReceiptIssued EventURI = "urn:siros:audit:receipt:issued"

	// EventStatusAllocated records a status list entry being assigned to a
	// credential - the other half of EventCredentialIssued.
	EventStatusAllocated EventURI = "urn:siros:audit:status:allocated"
	// EventStatusRevoked records a status list entry being set to revoked.
	EventStatusRevoked EventURI = "urn:siros:audit:status:revoked"

	// EventFlowTransitioned records a flow moving between states, so a
	// transaction can be reconstructed from the audit stream alone.
	EventFlowTransitioned EventURI = "urn:siros:audit:flow:transitioned"
)

// Record is a Security Event Token (RFC 8417) payload.
type Record struct {
	// Standard JWT claims
	Issuer   string `json:"iss"`
	IssuedAt int64  `json:"iat"`
	JTI      string `json:"jti"`

	// SET-specific claims
	Subject       string `json:"sub,omitempty"`
	TransactionID string `json:"txn,omitempty"`
	TimeOfEvent   int64  `json:"toe,omitempty"`

	// Hash chain claims
	Prev     string `json:"prev,omitempty"` // SHA-256(previous JWS), hex; empty = chain start
	BlockSeq uint64 `json:"bseq,omitempty"` // 0-based position within current block

	// Events map: event URI → event-specific data
	Events map[EventURI]map[string]any `json:"events"`
}

// NewRecord creates a new SET audit record.
func NewRecord(issuer string, eventURI EventURI, eventData map[string]any) *Record {
	now := time.Now().UTC()
	return &Record{
		Issuer:      issuer,
		IssuedAt:    now.Unix(),
		JTI:         uuid.New().String(),
		TimeOfEvent: now.Unix(),
		Events: map[EventURI]map[string]any{
			eventURI: eventData,
		},
	}
}

// WithSubject sets the subject claim.
func (r *Record) WithSubject(sub string) *Record {
	r.Subject = sub
	return r
}

// WithTransaction sets the transaction ID claim.
func (r *Record) WithTransaction(txn string) *Record {
	r.TransactionID = txn
	return r
}

// Sign serializes the record as a compact JWS (typ: secevent+jwt).
func (r *Record) Sign(signer jose.Signer) (string, error) {
	payload, err := jsonx.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("set: marshal record: %w", err)
	}

	jws, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("set: sign record: %w", err)
	}

	compact, err := jws.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("set: compact serialize: %w", err)
	}

	return compact, nil
}

// Parse verifies and parses a compact JWS SET record.
func Parse(compact string, key crypto.PublicKey) (*Record, error) {
	jws, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{
		jose.ES256,
		jose.ES384,
		jose.PS256,
		jose.EdDSA,
	})
	if err != nil {
		return nil, fmt.Errorf("set: parse JWS: %w", err)
	}

	payload, err := jws.Verify(key)
	if err != nil {
		return nil, fmt.Errorf("set: verify signature: %w", err)
	}

	// UseNumber, so event data keeps the numbers it was signed over.
	// A plain decode turns every JSON number into a float64, and an
	// identity claim carrying a long numeric id would come back as a
	// different id than the signature covers - the writer taking care
	// over this is no use if the reader undoes it.
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var rec Record
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("set: unmarshal payload: %w", err)
	}
	// Decode reads one value and stops, where json.Unmarshal refuses a
	// payload with anything after it. Keep refusing: a payload holding
	// two claims objects is one a reader could disagree with another
	// reader about, and both would hold a valid signature over it.
	if dec.More() {
		return nil, fmt.Errorf("set: payload has trailing data after the claims object")
	}

	return &rec, nil
}

// signerOptions are the JOSE header options every SET record carries.
//
// RFC 8417 §2.2 requires typ "secevent+jwt", and a verifier that resolves
// keys by kid needs the kid. Both constructors below go through here so a
// record cannot acquire one spelling from one entry point and another from
// the other - a divergence no test of a single constructor would catch.
func signerOptions(keyID string) *jose.SignerOptions {
	return (&jose.SignerOptions{}).
		WithType("secevent+jwt").
		WithHeader(jose.HeaderKey("kid"), keyID)
}

// NewSigner creates a jose.Signer for SET records using the given key.
//
// The key must be one go-jose accepts directly: *ecdsa.PrivateKey,
// *rsa.PrivateKey, ed25519.PrivateKey. A crypto.Signer that is not one of
// those - an HSM or KMS handle, say - is refused by go-jose with
// "unsupported key type", because it cannot reach the private scalar.
// Use NewOpaqueSigner for those.
func NewSigner(key crypto.Signer, alg jose.SignatureAlgorithm, keyID string) (jose.Signer, error) {
	return jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, signerOptions(keyID))
}

// NewOpaqueSigner creates a jose.Signer for SET records from a key whose
// private half never leaves its holder: a PKCS#11 token, a cloud KMS, a
// remote signing service.
//
// jose.OpaqueSigner is the interface for that case - go-jose hands it the
// payload and takes back a signature, rather than reaching for key
// material it cannot have. The implementation is responsible for the
// hashing its algorithm calls for, and for returning the signature in the
// form JWS wants: IEEE P1363 (fixed-width R||S) for ECDSA, not ASN.1 DER.
//
// This exists because the obvious alternative does not work: wrapping an
// HSM in crypto.Signer and passing it to NewSigner fails at construction,
// so a deployment would discover its audit log cannot be signed only once
// it tried. It also keeps the header options above in one place, where a
// change to them reaches every record rather than only those made through
// one constructor.
func NewOpaqueSigner(key jose.OpaqueSigner, alg jose.SignatureAlgorithm, keyID string) (jose.Signer, error) {
	if key == nil {
		return nil, fmt.Errorf("set: an opaque signer is required")
	}
	return jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, signerOptions(keyID))
}
