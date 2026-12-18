package set

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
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

// TestCallersIdentityIsNotMutated: Identity is a pointer and MatchedOn a
// slice, so writing through them would reach into the caller's struct -
// and two goroutines issuing against one shared identity would race,
// which is how a credential gets recorded against someone else's claims.
func TestCallersIdentityIsNotMutated(t *testing.T) {
	shared := &MatchedIdentity{Source: "navet", MatchedOn: []string{"pan", "birth_date"}}
	c := CredentialIssued{
		Status:   &CredentialStatus{StatusList: StatusListEntry{URI: "https://s/1", Index: 1}},
		Identity: shared,
	}

	if _, err := NewCredentialIssued(c, map[string]any{"pan": "A"}, ClaimPolicy{}); err != nil {
		t.Fatal(err)
	}
	if shared.Claims != nil {
		t.Error("the caller's identity must not acquire claims")
	}
	if got := strings.Join(shared.MatchedOn, ","); got != "pan,birth_date" {
		t.Errorf("the caller's MatchedOn was reordered in place: %s", got)
	}
}

// TestConcurrentIssuanceKeepsClaimsWithTheirCredential is the race the
// aliasing caused: one shared identity, two subjects, and each record
// must carry its own.
func TestConcurrentIssuanceKeepsClaimsWithTheirCredential(t *testing.T) {
	shared := &MatchedIdentity{Source: "navet", MatchedOn: []string{"pan"}}

	const n = 64
	results := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			want := fmt.Sprintf("pan-%d", i)
			data, err := NewCredentialIssued(CredentialIssued{
				Status:   &CredentialStatus{StatusList: StatusListEntry{URI: "https://s/1", Index: i}},
				Identity: shared,
			}, map[string]any{"pan": want}, ClaimPolicy{})
			if err != nil {
				results[i] = "error: " + err.Error()
				return
			}
			encoded, _ := json.Marshal(data["identity"])
			if !strings.Contains(string(encoded), want) {
				results[i] = fmt.Sprintf("record %d carries %s, not %s", i, encoded, want)
			}
		}(i)
	}
	wg.Wait()
	for _, r := range results {
		if r != "" {
			t.Error(r)
		}
	}
}

// TestFilteredClaimsDoNotLeavePlaintext: when the allowlist removes every
// claim, a caller's prepopulated map must not survive into the record.
func TestFilteredClaimsDoNotLeavePlaintext(t *testing.T) {
	c := CredentialIssued{
		Status: &CredentialStatus{StatusList: StatusListEntry{URI: "https://s/1", Index: 1}},
		Identity: &MatchedIdentity{
			Claims: map[string]any{"personal_administrative_number": "19700101-1234"},
		},
	}
	data, err := NewCredentialIssued(c, map[string]any{"given_name": "Ada"},
		ClaimPolicy{Include: []string{"nothing_matches"}, Hash: true, Salt: "s"})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(data)
	if strings.Contains(string(encoded), "19700101-1234") {
		t.Errorf("a prepopulated claim survived a filtering policy: %s", encoded)
	}
	if strings.Contains(string(encoded), "Ada") {
		t.Errorf("a claim outside the allowlist was recorded: %s", encoded)
	}
	if strings.Contains(string(encoded), `"claims_hashed":true`) {
		t.Errorf("claims_hashed must not be set when no claims were recorded: %s", encoded)
	}
}

// TestStructAndMapHashAlike: json.Marshal writes struct fields in
// declaration order and map keys sorted, so the same address as a struct
// and as a map would otherwise produce different digests - and a backend
// reconstructing the claim would fail to match an issuance it should.
func TestStructAndMapHashAlike(t *testing.T) {
	type address struct {
		Zip  string `json:"zip"`
		City string `json:"city"`
	}
	policy := ClaimPolicy{Hash: true, Salt: "s"}

	asStruct, err := policy.Apply(map[string]any{"address": address{Zip: "11122", City: "Stockholm"}})
	if err != nil {
		t.Fatal(err)
	}
	asMap, err := policy.Apply(map[string]any{"address": map[string]any{
		"city": "Stockholm", "zip": "11122",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if asStruct["address"] != asMap["address"] {
		t.Error("the same address must hash alike however it was built")
	}
}

// TestNonIntegerNumbersAreRefused: two runtimes need not print a float
// alike, and a digest that silently differs between issuer and consumer
// is worse than a value this package declines to take.
func TestNonIntegerNumbersAreRefused(t *testing.T) {
	policy := ClaimPolicy{Hash: true}
	if _, err := policy.Apply(map[string]any{"score": 1.5}); err == nil {
		t.Error("a non-integer number must be refused rather than guessed at")
	}
	if _, err := policy.Apply(map[string]any{"count": 42}); err != nil {
		t.Errorf("integers must still hash: %v", err)
	}
	// Large integers keep their exact value.
	big, err := policy.Apply(map[string]any{"id": int64(9007199254740993)})
	if err != nil {
		t.Fatal(err)
	}
	other, _ := policy.Apply(map[string]any{"id": int64(9007199254740992)})
	if big["id"] == other["id"] {
		t.Error("two different int64 ids must not hash alike")
	}
}

// TestLargeIntegerClaimsSurviveIntoTheRecord: a plain decode would round
// this to 9007199254740992, and the record would be signed over a number
// nobody supplied.
func TestLargeIntegerClaimsSurviveIntoTheRecord(t *testing.T) {
	data, err := NewCredentialIssued(CredentialIssued{
		Status: &CredentialStatus{StatusList: StatusListEntry{URI: "https://s/1", Index: 1}},
	}, map[string]any{"id": int64(9007199254740993)}, ClaimPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(data)
	if !strings.Contains(string(encoded), "9007199254740993") {
		t.Errorf("the exact id must reach the record: %s", encoded)
	}
}

// TestStatusListURIMustBeResolvable: a signed, permanent record whose
// revocation handle does not resolve is useless for the one job this
// event exists to make possible.
func TestStatusListURIMustBeResolvable(t *testing.T) {
	for name, uri := range map[string]string{
		"not a uri":     "not a uri",
		"relative path": "/statuslists/3",
		"scheme only":   "https://",
		"no host":       "https:///statuslists/3",
		"wrong scheme":  "file:///tmp/list",
		"empty":         "",
	} {
		c := CredentialIssued{Status: &CredentialStatus{
			StatusList: StatusListEntry{URI: uri, Index: 4},
		}}
		if _, err := NewCredentialIssued(c, nil, ClaimPolicy{}); err == nil {
			t.Errorf("%s (%q): must be refused", name, uri)
		}
	}
	for _, uri := range []string{
		"https://status.siros.org/lists/3",
		"http://localhost:8080/lists/3",
		"https://status.siros.org/lists/3?v=2",
	} {
		c := CredentialIssued{Status: &CredentialStatus{
			StatusList: StatusListEntry{URI: uri, Index: 4},
		}}
		if _, err := NewCredentialIssued(c, nil, ClaimPolicy{}); err != nil {
			t.Errorf("%q should be accepted: %v", uri, err)
		}
	}
}

// TestNegativeZeroHashesAsZero: "-0" and "0" are the same integer but
// different text, and a consumer reconstructing the claim as an integer
// would never match a digest taken over the spelling it arrived in.
func TestNegativeZeroHashesAsZero(t *testing.T) {
	policy := ClaimPolicy{Hash: true, Salt: "s"}
	negZero, err := policy.Apply(map[string]any{"n": json.Number("-0")})
	if err != nil {
		t.Fatal(err)
	}
	zero, err := policy.Apply(map[string]any{"n": 0})
	if err != nil {
		t.Fatal(err)
	}
	if negZero["n"] != zero["n"] {
		t.Error(`json.Number("-0") must hash as the integer 0`)
	}

	// And the sign still matters where it means something.
	negOne, _ := policy.Apply(map[string]any{"n": -1})
	one, _ := policy.Apply(map[string]any{"n": 1})
	if negOne["n"] == one["n"] {
		t.Error("-1 and 1 must not hash alike")
	}
}

// TestCanonicalFormCoversEveryJSONShape pins the bytes the digest is
// taken over. These are the digest's contract: a consumer reconstructing
// a claim has to reach the same bytes from its own copy, so the shapes
// are spelled out rather than left to whatever the encoder does today.
func TestCanonicalFormCoversEveryJSONShape(t *testing.T) {
	for name, tc := range map[string]struct {
		in   any
		want string
	}{
		"null":          {nil, "null"},
		"true":          {true, "true"},
		"false":         {false, "false"},
		"string":        {"Ada", `"Ada"`},
		"string escape": {"a\"b\n", `"a\"b\n"`},
		"unicode":       {"Löwe", `"Löwe"`},
		"integer":       {42, "42"},
		"negative":      {-42, "-42"},
		"negative zero": {json.Number("-0"), "0"},
		"big uint":      {uint64(18446744073709551615), "18446744073709551615"},
		"empty array":   {[]any{}, "[]"},
		"array":         {[]any{1, "a", true, nil}, `[1,"a",true,null]`},
		"empty object":  {map[string]any{}, "{}"},
		"sorted keys":   {map[string]any{"b": 1, "a": 2}, `{"a":2,"b":1}`},
		"nested": {
			map[string]any{"z": []any{map[string]any{"y": 1, "x": 2}}},
			`{"z":[{"x":2,"y":1}]}`,
		},
	} {
		got, err := canonicalJSON(tc.in)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if string(got) != tc.want {
			t.Errorf("%s: canonical form = %s, want %s", name, got, tc.want)
		}
	}
}

// TestCanonicalFormRefusesWhatItCannotRender: a value that cannot be
// turned into JSON at all must surface as an error, not a digest over
// something else.
func TestCanonicalFormRefusesWhatItCannotRender(t *testing.T) {
	if _, err := canonicalJSON(make(chan int)); err == nil {
		t.Error("a channel has no JSON form and must be refused")
	}
	if _, err := canonicalJSON(map[string]any{"f": func() {}}); err == nil {
		t.Error("a func has no JSON form and must be refused")
	}
	policy := ClaimPolicy{Hash: true}
	if _, err := policy.Apply(map[string]any{"bad": make(chan int)}); err == nil {
		t.Error("the policy must surface the failure rather than skip the claim")
	}
}

// TestArraysAndObjectsHashStably: order inside an array is meaningful and
// must be kept; order of object keys is not and must not be.
func TestArraysAndObjectsHashStably(t *testing.T) {
	policy := ClaimPolicy{Hash: true, Salt: "s"}
	a, _ := policy.Apply(map[string]any{"v": []any{"x", "y"}})
	b, _ := policy.Apply(map[string]any{"v": []any{"y", "x"}})
	if a["v"] == b["v"] {
		t.Error("array order is meaningful and must change the digest")
	}

	c, _ := policy.Apply(map[string]any{"v": map[string]any{"p": 1, "q": 2}})
	d, _ := policy.Apply(map[string]any{"v": map[string]any{"q": 2, "p": 1}})
	if c["v"] != d["v"] {
		t.Error("object key order is not meaningful and must not change the digest")
	}
}

// TestCanonicalStringsFollowJCSNotGosHTMLEscaping pins the digest to a
// form another language can reach.
//
// encoding/json escapes <, > and & by default so its output is safe to
// drop into a <script> block. Nothing here goes near HTML, and the
// escaping made "Smith & Co" hash differently in Go than the same
// string canonicalised anywhere else - so a revocation backend written
// against another implementation would silently fail to match exactly
// the values real names and addresses contain.
//
// The expected digests are computed independently of this package, from
// RFC 8785's string rules (escape only ", \ and the control
// characters), so the test cannot agree with a bug by sharing it.
func TestCanonicalStringsFollowJCSNotGosHTMLEscaping(t *testing.T) {
	policy := ClaimPolicy{Hash: true, Salt: "s"}
	for value, want := range map[string]string{
		"Smith & Co": "6797fd703d30958c686700f7818796a90d31aae2e2c59ff196257abe5c9fbacd",
		"a<b>c":      "d5a9216d832d7e21b86a597e313b6dd79eed36dd537d780a762a664a788fac41",
		"plain":      "178d62d028bcf44214d58ad4f32ca1837faeccff8ce0a3687ad958802886b760",
		"Löwe":       "58909c566613b5e6405927fdfca6718461c9a9d3b633819f49377f551e6a548b",
		"tab\there":  "c95b0f83298018b763b65b6eb89d67a291af276a53b2e2c6eb89610d536dd430",
	} {
		got, err := policy.Apply(map[string]any{"n": value})
		if err != nil {
			t.Fatalf("%q: %v", value, err)
		}
		if got["n"] != want {
			t.Errorf("%q hashed to %v, want %s", value, got["n"], want)
		}
	}
}

// TestCanonicalFormCarriesNoHTMLEscapes covers the bytes directly, keys
// included - an escaped key would diverge just as an escaped value does.
func TestCanonicalFormCarriesNoHTMLEscapes(t *testing.T) {
	got, err := canonicalJSON(map[string]any{
		"a&b":  "x<y>z",
		"<k>":  []any{"p&q"},
		"nest": map[string]any{"&": "&"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, escape := range []string{"\\u0026", "\\u003c", "\\u003e"} {
		if bytes.Contains(got, []byte(escape)) {
			t.Errorf("canonical form carries the HTML escape %s: %s", escape, got)
		}
	}
	const want = `{"<k>":["p&q"],"a&b":"x<y>z","nest":{"&":"&"}}`
	if string(got) != want {
		t.Errorf("canonical form = %s, want %s", got, want)
	}
}

// TestRoundTripPathsDoNotReintroduceEscaping: decodeWithExactNumbers and
// toEventData marshal and decode again, which is only safe because the
// two cancel. If one side stopped escaping and the other did not, a
// value would change on the way through.
func TestRoundTripPathsDoNotReintroduceEscaping(t *testing.T) {
	const value = "Smith & Co <ops>"
	rec, err := NewCredentialIssued(CredentialIssued{
		Status: &CredentialStatus{
			StatusList: StatusListEntry{URI: "https://status.siros.org/l/1", Index: 1},
		},
	}, map[string]any{"who": value}, ClaimPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	identity := rec["identity"].(map[string]any)
	claims := identity["claims"].(map[string]any)
	if claims["who"] != value {
		t.Errorf("the value changed on the way through: %q", claims["who"])
	}
}
