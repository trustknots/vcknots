package federation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fedchain"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/presentation"
)

type fuzzTransport func(*http.Request) (*http.Response, error)

func (f fuzzTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func FuzzSignedJWKS(f *testing.F) {
	f.Add([]byte(`{"iss":"https://entity.example","sub":"https://entity.example","exp":1767326645,"keys":[]}`))
	f.Add([]byte(`{"iss":"https://entity.example","sub":"https://other.example"}`))
	f.Add([]byte(`null`))
	private := fixture.As[ed25519.PrivateKey](fixture.Key(f, jose.EdDSA))
	chain := &fedchain.TrustChain{SubjectEntityID: "https://entity.example", Statements: []fedchain.EntityStatement{{JWKS: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: private.Public(), KeyID: "entity"}}}}}}
	f.Fuzz(func(t *testing.T, raw []byte) {
		compact, err := jws.Sign(jose.EdDSA, map[string]any{"typ": "jwk-set+jwt", "kid": "entity"}, raw, func(input []byte) ([]byte, error) { return ed25519.Sign(private, input), nil })
		if err != nil {
			t.Fatal(err)
		}
		a := &Authenticator{options: Options{Client: &http.Client{Timeout: time.Second, Transport: fuzzTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/jwk-set+jwt"}}, Body: io.NopCloser(bytes.NewBufferString(compact))}, nil
		})}}}
		payload, err := a.fetchSignedJWKS(t.Context(), "https://entity.example/keys", chain, credential.VerificationTime{Now: fixture.Now})
		if err != nil {
			if !errors.Is(err, presentation.ErrRefused) && !errors.Is(err, presentation.ErrMalformed) && !errors.Is(err, presentation.ErrUnauthenticated) {
				t.Fatalf("unclassified signed JWKS error: %v", err)
			}
			return
		}
		var claims struct {
			Issuer  string `json:"iss"`
			Subject string `json:"sub"`
		}
		if err := json.Unmarshal(payload, &claims); err != nil || !bytes.Equal(payload, raw) || claims.Issuer == "" || claims.Subject != chain.SubjectEntityID {
			t.Fatalf("accepted wrong signed JWKS payload: %v", err)
		}
	})
}

func FuzzVerifierJWKS(f *testing.F) {
	private := fixture.As[ed25519.PrivateKey](fixture.Key(f, jose.EdDSA))
	seed, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: private.Public(), KeyID: "key", Use: "sig"}}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`null`))
	compact, err := jws.Sign(jose.EdDSA, map[string]any{"kid": "key"}, []byte(`{"nonce":"n"}`), func(input []byte) ([]byte, error) { return ed25519.Sign(private, input), nil })
	if err != nil {
		f.Fatal(err)
	}
	message, err := jws.Parse(compact, jws.Algorithms())
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		payload, err := verifySignature(message, raw)
		if err != nil {
			if !errors.Is(err, presentation.ErrRefused) {
				t.Fatalf("unclassified Verifier JWKS error: %v", err)
			}
			return
		}
		if !bytes.Equal(payload, []byte(`{"nonce":"n"}`)) {
			t.Fatal("JWKS verification changed signed payload")
		}
	})
}
