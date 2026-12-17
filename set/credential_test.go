package set

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestIssuanceWithoutAStatusEntryIsRefused: an issuance record a
// revocation backend cannot act on is the shape this event exists to
// prevent.
func TestIssuanceWithoutAStatusEntryIsRefused(t *testing.T) {
	for name, c := range map[string]CredentialIssued{
		"no status at all": {CredentialID: "c-1"},
		"no uri":           {Status: &CredentialStatus{StatusList: StatusListEntry{Index: 4}}},
		"negative index":   {Status: &CredentialStatus{StatusList: StatusListEntry{URI: "https://s/1", Index: -1}}},
	} {
		if _, err := NewCredentialIssued(c, nil, ClaimPolicy{}); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
}

// TestStatusEntryUsesTheCredentialsOwnSpelling pins the wire shape. A
// consumer joins on the value the credential already carries, so these
// field names are the contract, not an internal detail.
func TestStatusEntryUsesTheCredentialsOwnSpelling(t *testing.T) {
	data, err := NewCredentialIssued(CredentialIssued{
		CredentialID: "urn:uuid:9f1",
		Type:         "urn:eudi:pid:1",
		Format:       "dc+sd-jwt",
		Status: &CredentialStatus{
			StatusList: StatusListEntry{URI: "https://status.siros.org/lists/3", Index: 412},
		},
	}, nil, ClaimPolicy{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	encoded, _ := json.Marshal(data)
	var got struct {
		CredentialID string `json:"credential_id"`
		Type         string `json:"type"`
		Format       string `json:"format"`
		Status       struct {
			StatusList struct {
				URI string `json:"uri"`
				Idx int    `json:"idx"`
			} `json:"status_list"`
		} `json:"status"`
	}
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Status.StatusList.URI != "https://status.siros.org/lists/3" || got.Status.StatusList.Idx != 412 {
		t.Errorf("status entry did not survive: %s", encoded)
	}
	if got.CredentialID != "urn:uuid:9f1" || got.Type != "urn:eudi:pid:1" || got.Format != "dc+sd-jwt" {
		t.Errorf("credential identity did not survive: %s", encoded)
	}
}

// TestMatchedClaimsAreRecorded covers the default: the claims go in as
// given, which is what a consumer needs to recognise a subject.
func TestMatchedClaimsAreRecorded(t *testing.T) {
	data, err := NewCredentialIssued(CredentialIssued{
		Status:   &CredentialStatus{StatusList: StatusListEntry{URI: "https://s/1", Index: 1}},
		Identity: &MatchedIdentity{Source: "se.skatteverket.navet", MatchedOn: []string{"personal_administrative_number"}},
	}, map[string]any{
		"given_name":                     "Ada",
		"personal_administrative_number": "19700101-1234",
	}, ClaimPolicy{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	encoded, _ := json.Marshal(data)
	if !strings.Contains(string(encoded), "19700101-1234") {
		t.Errorf("the matched claim should be recorded verbatim by default: %s", encoded)
	}
	if !strings.Contains(string(encoded), "se.skatteverket.navet") {
		t.Errorf("the source should be recorded: %s", encoded)
	}
	if strings.Contains(string(encoded), "claims_hashed") {
		t.Errorf("claims_hashed must not be set when values are verbatim: %s", encoded)
	}
}

// TestPolicyCanNarrowAndHashClaims: these records cannot be redacted
// later, so a deployment must be able to decide what they hold.
func TestPolicyCanNarrowAndHashClaims(t *testing.T) {
	claims := map[string]any{
		"given_name":                     "Ada",
		"family_name":                    "Lovelace",
		"personal_administrative_number": "19700101-1234",
	}
	policy := ClaimPolicy{Include: []string{"personal_administrative_number"}, Hash: true, Salt: "deployment-salt"}

	data, err := NewCredentialIssued(CredentialIssued{
		Status: &CredentialStatus{StatusList: StatusListEntry{URI: "https://s/1", Index: 1}},
	}, claims, policy)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	encoded, _ := json.Marshal(data)

	for _, secret := range []string{"19700101-1234", "Ada", "Lovelace"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("%q must not appear under a hashing policy: %s", secret, encoded)
		}
	}
	if !strings.Contains(string(encoded), `"claims_hashed":true`) {
		t.Errorf("a consumer must be told the values are digests: %s", encoded)
	}
	if strings.Contains(string(encoded), "given_name") {
		t.Errorf("a claim outside the allowlist must not be recorded: %s", encoded)
	}
}

// TestHashedClaimsStayJoinable is the property that makes hashing usable:
// the same identity must hash to the same digest, or a revocation backend
// cannot match a subject it already knows.
func TestHashedClaimsStayJoinable(t *testing.T) {
	policy := ClaimPolicy{Hash: true, Salt: "s"}
	a, err := policy.Apply(map[string]any{"pan": "19700101-1234"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := policy.Apply(map[string]any{"pan": "19700101-1234"})
	if err != nil {
		t.Fatal(err)
	}
	if a["pan"] != b["pan"] {
		t.Fatal("the same claim must hash to the same digest, or nothing can be joined on it")
	}

	other, _ := policy.Apply(map[string]any{"pan": "19700101-9999"})
	if a["pan"] == other["pan"] {
		t.Fatal("different claims must not collide")
	}

	// A different deployment must not be able to reuse these digests.
	salted, _ := ClaimPolicy{Hash: true, Salt: "t"}.Apply(map[string]any{"pan": "19700101-1234"})
	if a["pan"] == salted["pan"] {
		t.Error("the salt must change the digest")
	}

	// The claim name is inside the digest, so one value under two names
	// does not look like the same fact.
	underOtherName, _ := policy.Apply(map[string]any{"other": "19700101-1234"})
	if a["pan"] == underOtherName["other"] {
		t.Error("the claim name must be bound into the digest")
	}
}

// TestHashDistinguishesTypes: a consumer matching on a personal number
// must not match a different JSON type that prints the same.
func TestHashDistinguishesTypes(t *testing.T) {
	policy := ClaimPolicy{Hash: true}
	asString, _ := policy.Apply(map[string]any{"n": "1234"})
	asNumber, _ := policy.Apply(map[string]any{"n": 1234})
	if asString["n"] == asNumber["n"] {
		t.Error(`"1234" and 1234 must not hash alike`)
	}
}

// TestMatchedOnIsStable: these records are compared across runs, and Go
// map iteration order is not stable.
func TestMatchedOnIsStable(t *testing.T) {
	build := func() string {
		data, err := NewCredentialIssued(CredentialIssued{
			Status:   &CredentialStatus{StatusList: StatusListEntry{URI: "https://s/1", Index: 1}},
			Identity: &MatchedIdentity{MatchedOn: []string{"pan", "birth_date", "family_name"}},
		}, nil, ClaimPolicy{})
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(data["identity"])
		return string(encoded)
	}
	if first, second := build(), build(); first != second {
		t.Errorf("matched_on must be stable:\n  %s\n  %s", first, second)
	}
	if !strings.Contains(build(), `["birth_date","family_name","pan"]`) {
		t.Errorf("matched_on should be sorted: %s", build())
	}
}
