package set

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"fmt"
	"net/url"
	"sort"
	"strconv"

	"github.com/sirosfoundation/go-siros-set/internal/jsonx"
)

// This file carries the payload for EventCredentialIssued.
//
// The rest of the registry records that something happened and names the
// identifiers involved. This event is deliberately different: a consumer
// is expected to drive a revocation backend straight from it, which needs
// two things that nothing else in the chain carries - the status list
// entry the credential points at, and the identity the issuer matched.
//
// That makes it the one event that can hold claim values, so it carries
// its own policy for them. See ClaimPolicy, and the warning there: these
// records are signed and hash-chained, so whatever is written here cannot
// be redacted afterwards without breaking the chain that proves nothing
// was removed.

// StatusListEntry is one entry in a Token Status List.
//
// The field names are the ones the credential's own status claim uses, so
// a consumer joins on the value it already holds rather than translating
// between two spellings of the same thing.
type StatusListEntry struct {
	// URI is the status list the credential points at.
	URI string `json:"uri"`
	// Index is the credential's position in that list.
	Index int `json:"idx"`
}

// Validate reports whether this entry can address a credential.
//
// The URI has to be one a consumer can actually fetch. A record whose
// revocation handle does not resolve is signed, permanent, and useless
// for the one job this event exists to make possible, so the check
// happens before the record is built rather than when someone tries to
// revoke.
func (s StatusListEntry) Validate() error {
	if s.URI == "" {
		return fmt.Errorf("set: status list entry has no uri")
	}
	u, err := url.Parse(s.URI)
	if err != nil {
		return fmt.Errorf("set: status list uri %q is not a URI: %w", s.URI, err)
	}
	if !u.IsAbs() {
		return fmt.Errorf(
			"set: status list uri %q is not absolute; a consumer has no base to resolve it against", s.URI)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf(
			"set: status list uri %q has scheme %q; a status list is fetched over http or https", s.URI, u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("set: status list uri %q has no host", s.URI)
	}
	if s.Index < 0 {
		return fmt.Errorf("set: status list index %d is negative", s.Index)
	}
	return nil
}

// CredentialStatus mirrors the credential's `status` claim.
type CredentialStatus struct {
	StatusList StatusListEntry `json:"status_list"`
}

// MatchedIdentity is the identity the issuer matched before issuing.
//
// A revocation backend needs this to decide that a later event - a death
// notice, a revoked entitlement, a corrected record - applies to this
// credential. Without it the status list entry is a handle to something
// nobody can recognise.
type MatchedIdentity struct {
	// Source names the register or authority the claims were matched
	// against, so a consumer knows whose change of state is relevant.
	Source string `json:"source,omitempty"`
	// MatchedOn lists the claim names that established the match, as
	// opposed to those merely carried along.
	MatchedOn []string `json:"matched_on,omitempty"`
	// Claims are the matched identity claims, after ClaimPolicy.
	Claims map[string]any `json:"claims,omitempty"`
	// ClaimsHashed records that Claims holds digests rather than values,
	// so a consumer never mistakes one for the other.
	ClaimsHashed bool `json:"claims_hashed,omitempty"`
}

// CredentialIssued is the event data for EventCredentialIssued.
type CredentialIssued struct {
	// CredentialID identifies the issued credential.
	CredentialID string `json:"credential_id,omitempty"`
	// Type is the credential type: a vct for SD-JWT VC, a doctype for
	// mdoc.
	Type string `json:"type,omitempty"`
	// Format is the credential format, e.g. dc+sd-jwt or mso_mdoc.
	Format string `json:"format,omitempty"`
	// Status is the credential's status claim. A consumer drives
	// revocation from this.
	Status *CredentialStatus `json:"status,omitempty"`
	// Identity is the identity the issuer matched.
	Identity *MatchedIdentity `json:"identity,omitempty"`
}

// ClaimPolicy decides how matched claims enter the audit record.
//
// These records are signed and hash-chained. A claim value written here
// stays readable for as long as the chain does, and cannot be removed
// afterwards without destroying the evidence that nothing was removed -
// so the choice belongs to the deployment, not to the call site.
//
// Hashing keeps the record useful for the job it exists to do: the same
// identity hashes to the same digest, so a revocation backend can still
// match a subject it already knows without the log holding the values in
// the clear. Set Salt to keep those digests from being guessable by
// anyone who can enumerate plausible identities - a personal number is a
// small search space, and an unsalted digest of one is barely a secret.
type ClaimPolicy struct {
	// Include is an allowlist of claim names. Empty means every claim
	// the caller supplied.
	Include []string
	// Hash emits the SHA-256 digest of each value in place of the value.
	Hash bool
	// Salt is mixed into those digests. Strongly recommended with Hash.
	Salt string
}

// Apply returns the claims as this policy allows them to be recorded.
func (p ClaimPolicy) Apply(claims map[string]any) (map[string]any, error) {
	if len(claims) == 0 {
		return nil, nil
	}

	allowed := claims
	if len(p.Include) > 0 {
		allowed = make(map[string]any, len(p.Include))
		for _, name := range p.Include {
			if v, ok := claims[name]; ok {
				allowed[name] = v
			}
		}
	}
	if !p.Hash {
		out := make(map[string]any, len(allowed))
		for k, v := range allowed {
			out[k] = v
		}
		return out, nil
	}

	out := make(map[string]any, len(allowed))
	for name, v := range allowed {
		d, err := hashClaim(p.Salt, name, v)
		if err != nil {
			return nil, fmt.Errorf("set: cannot hash claim %q: %w", name, err)
		}
		out[name] = d
	}
	return out, nil
}

// hashClaim digests one claim value.
//
// The claim name and the salt are inside the digest, so the same value
// under two names does not collide and a digest cannot be carried from
// one deployment to another.
//
// The value is reduced to a canonical form first. json.Marshal is not
// enough on its own: it sorts map keys but writes struct fields in
// declaration order, so an address as a Go struct and the same address
// decoded into a map produce different bytes and therefore different
// digests - and a backend reconstructing the claim would fail to match
// an issuance it should have matched.
func hashClaim(salt, name string, v any) (string, error) {
	canonical, err := canonicalJSON(v)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	// Length-prefixed, so ("ab","c") and ("a","bc") cannot collide.
	for _, part := range [][]byte{[]byte(salt), []byte(name), canonical} {
		_, _ = fmt.Fprintf(h, "%d:", len(part))
		_, _ = h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// canonicalJSON renders a value so that anything meaning the same thing
// renders the same way: object keys sorted, numbers as their exact
// literal, and no insignificant whitespace.
//
// Floating-point values are refused rather than guessed at. Two runtimes
// rarely agree on how to print one, and a digest that silently differs
// between the issuer and the backend matching against it is worse than a
// value this package would not accept in the first place.
func canonicalJSON(v any) ([]byte, error) {
	decoded, err := decodeWithExactNumbers(v)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, decoded); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decodeWithExactNumbers rounds a value through JSON, keeping numbers as
// their literal text. Structs become maps on the way, which is what makes
// field order stop mattering.
func decodeWithExactNumbers(v any) (any, error) {
	encoded, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(encoded))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		encoded, err := jsonx.Marshal(t)
		if err != nil {
			return err
		}
		buf.Write(encoded)
		return nil
	case json.Number:
		// Write the value, not the literal. "-0" and "0" are the same
		// integer but different text, and a consumer reconstructing the
		// claim as an integer would never match a digest taken over the
		// spelling it happened to arrive in.
		if i, err := t.Int64(); err == nil {
			buf.WriteString(strconv.FormatInt(i, 10))
			return nil
		}
		if u, err := strconv.ParseUint(t.String(), 10, 64); err == nil {
			buf.WriteString(strconv.FormatUint(u, 10))
			return nil
		}
		return fmt.Errorf(
			"set: cannot hash the non-integer number %s: two runtimes need not print it alike, "+
				"so the digest would not match the one a consumer computes", t.String())
	case []any:
		buf.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			encoded, err := jsonx.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(encoded)
			buf.WriteByte(':')
			if err := writeCanonical(buf, t[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("set: cannot hash a value of type %T", v)
	}
}

// NewCredentialIssued builds the event data for a credential issuance.
//
// The status list entry is required: an issuance record a revocation
// backend cannot act on is the one shape this event exists to prevent.
// Claims pass through policy before they are recorded.
func NewCredentialIssued(c CredentialIssued, claims map[string]any, policy ClaimPolicy) (map[string]any, error) {
	if c.Status == nil {
		return nil, fmt.Errorf(
			"set: a credential issuance record needs the status list entry; without it a consumer cannot revoke the credential it describes")
	}
	if err := c.Status.StatusList.Validate(); err != nil {
		return nil, err
	}

	recorded, err := policy.Apply(claims)
	if err != nil {
		return nil, err
	}

	// c arrives by value, but Identity is a pointer and MatchedOn is a
	// slice, so writing through them would reach into the caller's own
	// struct - and two goroutines issuing against one shared identity
	// would then race, which is how a credential ends up recorded
	// against someone else's claims. Everything below works on a copy.
	if c.Identity != nil || len(recorded) > 0 {
		identity := MatchedIdentity{}
		if c.Identity != nil {
			identity = *c.Identity
			if c.Identity.MatchedOn != nil {
				identity.MatchedOn = append([]string(nil), c.Identity.MatchedOn...)
			}
		}
		// Claims come from the policy or not at all. Leaving a caller's
		// prepopulated map in place would publish values the policy was
		// told to filter out or hash, and could attach a previous
		// subject's claims to this credential.
		identity.Claims = recorded
		identity.ClaimsHashed = policy.Hash && len(recorded) > 0

		// Stable order: these records are compared across runs.
		sort.Strings(identity.MatchedOn)
		c.Identity = &identity
	}

	return toEventData(c)
}

// toEventData renders a payload as the map the record carries.
//
// Numbers are decoded as json.Number, not float64. A plain decode would
// round int64(9007199254740993) to 9007199254740992 on the way in, and
// the record would then be signed over a number nobody supplied - so an
// identity claim carrying a long numeric id would identify someone else.
func toEventData(v any) (map[string]any, error) {
	encoded, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("set: cannot encode event data: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(encoded))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("set: cannot encode event data: %w", err)
	}
	return out, nil
}
