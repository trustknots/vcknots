package fedchain

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/key"
)

// JWK entries key.ParsePublicKey refuses; the off-curve point pairs two valid keys' coordinates.
const (
	pointlessEntry = `{"kty":"EC","crv":"P-256","kid":"pointless-key"}`
	offCurveEntry  = `{"kty":"EC","crv":"P-256","kid":"off-curve-key","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`
	x25519Entry    = `{"kty":"OKP","crv":"X25519","kid":"x25519-key","x":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"}`
)

// weakRSAKey returns a public RSA JWK whose modulus is below key.MinRSABits.
func weakRSAKey(t testing.TB) jose.JSONWebKey {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	return jose.JSONWebKey{Key: &private.PublicKey, KeyID: "weak-key"}
}

// entry returns v as a decoded JWK Set entry, the form a jwks claim takes.
func entry(t testing.TB, v any) any {
	t.Helper()
	raw, ok := v.(string)
	if !ok {
		encoded, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		raw = string(encoded)
	}
	var decoded any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestStatementAlgorithms(t *testing.T) {
	type signer struct {
		alg     jose.SignatureAlgorithm
		private crypto.Signer
	}
	var signers []signer
	for _, alg := range key.Algorithms() {
		signers = append(signers, signer{jose.SignatureAlgorithm(alg), newPrivateKey(t, alg)})
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, key.MinRSABits)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512} {
		signers = append(signers, signer{alg, rsaKey})
	}
	for _, s := range signers {
		t.Run(string(s.alg), func(t *testing.T) {
			k := newSigningKey("anchor-key", s.alg, s.private)
			raw := sign(t, statement{iss: anchorID, sub: anchorID, jwks: k.jwks, iat: testIssuedAt, exp: testIssuedAt + 900}, k, header{})
			if _, err := verifyTrustChain([]string{raw}, anchorID, []TrustAnchor{k.anchor(t, anchorID)}, testNow, 0); err != nil {
				t.Fatalf("a statement signed with %s: %v", s.alg, err)
			}
		})
	}
}

// newPrivateKey generates a key for alg, failing for an algorithm key defines that this test cannot generate.
func newPrivateKey(t *testing.T, alg key.Algorithm) crypto.Signer {
	t.Helper()
	var private crypto.Signer
	var err error
	switch {
	case alg.Curve() != nil:
		private, err = ecdsa.GenerateKey(alg.Curve(), rand.Reader)
	case alg == key.AlgorithmEdDSA:
		_, private, err = ed25519.GenerateKey(rand.Reader)
	default:
		t.Fatalf("no test key generator for %s", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return private
}

func TestStatementJWKS(t *testing.T) {
	signer, other := newKey(t, "anchor-key"), newKey(t, "other-key")
	signed := func(t *testing.T, entries ...any) string {
		return sign(t, statement{iss: anchorID, sub: anchorID, jwks: map[string]any{"keys": entries}, iat: testIssuedAt, exp: testIssuedAt + 900}, signer, header{})
	}
	for _, tc := range []struct {
		name  string
		entry any
	}{
		{"X25519 key", x25519Entry},
		{"private members", jose.JSONWebKey{Key: other.private, KeyID: other.kid}},
		{"point off the curve", offCurveEntry},
		{"RSA modulus below MinRSABits", weakRSAKey(t)},
	} {
		t.Run(tc.name+" is left out", func(t *testing.T) {
			raw := signed(t, entry(t, signer.jwks.Keys[0]), entry(t, tc.entry))
			chain, err := verifyTrustChain([]string{raw}, anchorID, []TrustAnchor{signer.anchor(t, anchorID)}, testNow, 0)
			if err != nil {
				t.Fatal(err)
			}
			if keys := chain.Statements[0].JWKS.Keys; len(keys) != 1 || keys[0].KeyID != signer.kid {
				t.Fatalf("JWKS = %+v, want only %s", keys, signer.kid)
			}
		})
	}

	t.Run("published private signing key verifies nothing", func(t *testing.T) {
		raw := signed(t, entry(t, jose.JSONWebKey{Key: signer.private, KeyID: signer.kid}))
		_, err := verifyTrustChain([]string{raw}, anchorID, []TrustAnchor{signer.anchor(t, anchorID)}, testNow, 0)
		requireErr(t, err, ErrInvalidChain, `kid "anchor-key" names a JWKS entry that was left out`, `private member "d"`)
	})
}

func TestStatementFractionalDates(t *testing.T) {
	k := newKey(t, "anchor")
	issued := testNow.Add(-time.Nanosecond)
	expiry := testNow.Add(time.Nanosecond)
	raw := sign(t, statement{iss: anchorID, sub: anchorID, jwks: k.jwks, extra: map[string]any{
		"iat": json.RawMessage(fmt.Sprintf("%d.%09d", issued.Unix(), issued.Nanosecond())),
		"exp": json.RawMessage(fmt.Sprintf("%d.%09d", expiry.Unix(), expiry.Nanosecond())),
	}}, k, header{})
	chain, err := verifyTrustChain([]string{raw}, anchorID, []TrustAnchor{k.anchor(t, anchorID)}, testNow, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !chain.Statements[0].IssuedAt.Equal(issued) || !chain.Statements[0].ExpiresAt.Equal(expiry) || !chain.ExpiresAt.Equal(expiry) {
		t.Fatalf("fractional dates lost: %+v", chain)
	}
}
