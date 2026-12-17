package set

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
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
func (s StatusListEntry) Validate() error {
	if s.URI == "" {
		return fmt.Errorf("set: status list entry has no uri")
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
// one deployment to another. The value goes in as canonical JSON, so a
// number and the string of that number stay distinct - a consumer
// matching on a personal number must not match a different type that
// prints the same.
func hashClaim(salt, name string, v any) (string, error) {
	encoded, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	// Length-prefixed, so ("ab","c") and ("a","bc") cannot collide.
	for _, part := range [][]byte{[]byte(salt), []byte(name), encoded} {
		_, _ = fmt.Fprintf(h, "%d:", len(part))
		_, _ = h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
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
	if len(recorded) > 0 {
		if c.Identity == nil {
			c.Identity = &MatchedIdentity{}
		}
		c.Identity.Claims = recorded
		c.Identity.ClaimsHashed = policy.Hash
	}
	if c.Identity != nil && len(c.Identity.MatchedOn) > 0 {
		// Stable order: these records are compared across runs.
		sort.Strings(c.Identity.MatchedOn)
	}

	return toEventData(c)
}

// toEventData renders a payload as the map the record carries.
func toEventData(v any) (map[string]any, error) {
	encoded, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("set: cannot encode event data: %w", err)
	}
	var out map[string]any
	if err := json.Unmarshal(encoded, &out); err != nil {
		return nil, fmt.Errorf("set: cannot encode event data: %w", err)
	}
	return out, nil
}
