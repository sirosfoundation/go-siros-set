package set_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/sirosfoundation/go-siros-set/set"
)

// hsmLike stands in for a PKCS#11 token: it signs a payload it is handed
// and returns IEEE P1363, exactly as siros-vc's pki.Signer does. Its
// private half is reachable here only because this is a test.
type hsmLike struct {
	k      *ecdsa.PrivateKey
	calls  int
	lastIn []byte
}

func (h *hsmLike) Public() *jose.JSONWebKey {
	return &jose.JSONWebKey{Key: &h.k.PublicKey, KeyID: "hsm-1", Algorithm: "ES256"}
}

func (h *hsmLike) Algs() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{jose.ES256}
}

func (h *hsmLike) SignPayload(payload []byte, _ jose.SignatureAlgorithm) ([]byte, error) {
	h.calls++
	h.lastIn = append([]byte(nil), payload...)
	sum := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, h.k, sum[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

// cryptoOnly is a crypto.Signer that is not one of go-jose's concrete key
// types - the shape an HSM wrapper would have.
type cryptoOnly struct{ k *ecdsa.PrivateKey }

func (c *cryptoOnly) Public() crypto.PublicKey { return &c.k.PublicKey }
func (c *cryptoOnly) Sign(r io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	return ecdsa.SignASN1(r, c.k, digest)
}

// TestAnOpaqueKeyCanSignAndTheRecordVerifies is the whole point: a signer
// that never exposes its private key produces a record any holder of the
// public key can check.
func TestAnOpaqueKeyCanSignAndTheRecordVerifies(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := &hsmLike{k: k}

	signer, err := set.NewOpaqueSigner(h, jose.ES256, "hsm-1")
	if err != nil {
		t.Fatalf("NewOpaqueSigner: %v", err)
	}
	rec := set.NewRecord("https://issuer.example", set.EventURI("urn:siros:audit:key:sign"),
		map[string]any{"subject": "s-1"})
	compact, err := rec.Sign(signer)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if h.calls != 1 {
		t.Errorf("the opaque signer was called %d times, want 1", h.calls)
	}
	got, err := set.Parse(compact, &k.PublicKey)
	if err != nil {
		t.Fatalf("a record signed by the opaque key does not verify: %v", err)
	}
	if got.Issuer != "https://issuer.example" {
		t.Errorf("issuer = %q", got.Issuer)
	}
}

// TestOpaqueRecordsCarryTheSameHeadersAsOrdinaryOnes: the two constructors
// must not disagree about what a SET record looks like. RFC 8417 requires
// typ "secevent+jwt", and a verifier resolving keys by kid needs the kid.
func TestOpaqueRecordsCarryTheSameHeadersAsOrdinaryOnes(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	plain, err := set.NewSigner(k, jose.ES256, "same-kid")
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := set.NewOpaqueSigner(&hsmLike{k: k}, jose.ES256, "same-kid")
	if err != nil {
		t.Fatal(err)
	}

	header := func(s jose.Signer) map[string]any {
		rec := set.NewRecord("https://issuer.example", set.EventURI("urn:siros:audit:key:sign"), map[string]any{})
		compact, err := rec.Sign(s)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		raw, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		var hdr map[string]any
		b, _ := json.Marshal(raw.Signatures[0].Header)
		_ = json.Unmarshal(b, &hdr)
		// ExtraHeaders carries typ; normalise both into one map.
		out := map[string]any{"kid": raw.Signatures[0].Header.KeyID}
		for kk, vv := range raw.Signatures[0].Header.ExtraHeaders {
			out[string(kk)] = vv
		}
		return out
	}

	a, b := header(plain), header(opaque)
	for _, key := range []string{"kid", "typ"} {
		if a[key] != b[key] {
			t.Errorf("header %q differs: NewSigner=%v NewOpaqueSigner=%v", key, a[key], b[key])
		}
	}
	if a["typ"] != "secevent+jwt" {
		t.Errorf("typ = %v, want secevent+jwt (RFC 8417 2.2)", a["typ"])
	}
	if a["kid"] != "same-kid" {
		t.Errorf("kid = %v, want same-kid", a["kid"])
	}
}

// TestAnHSMShapedCryptoSignerIsStillRefused documents why NewOpaqueSigner
// has to exist. Wrapping a token in crypto.Signer and calling NewSigner
// fails at construction - go-jose cannot reach the private scalar - so
// without this constructor a deployment would find out that its audit log
// cannot be signed only when it first tried to sign one.
func TestAnHSMShapedCryptoSignerIsStillRefused(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := set.NewSigner(&cryptoOnly{k}, jose.ES256, "kid"); err == nil {
		t.Fatal("NewSigner accepted an opaque crypto.Signer; NewOpaqueSigner would be unnecessary")
	} else if !strings.Contains(err.Error(), "unsupported key type") {
		t.Logf("refused with: %v", err)
	}
}

// TestNoSignerIsRefusedAndSaysSo checks the message, not just the error.
//
// go-jose refuses a nil key on its own, so the explicit check earns its
// place only by what it says. Left to go-jose, a deployment that wired no
// signer at all is told:
//
//	unsupported key type, format, curve, or RSA modulus size
//
// which sends whoever reads it hunting through key types and curves for a
// problem that is not there.
func TestNoSignerIsRefusedAndSaysSo(t *testing.T) {
	_, err := set.NewOpaqueSigner(nil, jose.ES256, "kid")
	if err == nil {
		t.Fatal("a nil opaque signer must be refused")
	}
	msg := err.Error()
	if !strings.Contains(msg, "opaque signer") {
		t.Errorf("the error must name the missing signer, got: %s", msg)
	}
	if strings.Contains(msg, "curve") || strings.Contains(msg, "modulus") {
		t.Errorf("a missing signer is not a key-type problem, but the error reads as one: %s", msg)
	}
}
