package jwtvcissuer

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
)

type fuzzTransport func(*http.Request) (*http.Response, error)

func (f fuzzTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func FuzzIssuerJWKS(f *testing.F) {
	f.Add([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"key","use":"sig","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`), "key")
	f.Add([]byte(`{"keys":[{"kty":"oct","k":"AA"}]}`), "")
	f.Add([]byte(`null`), "")
	f.Fuzz(func(t *testing.T, raw []byte, kid string) {
		keys, err := signingKeys(raw, kid)
		if err != nil {
			if !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("unclassified JWKS error: %v", err)
			}
			return
		}
		if len(keys) == 0 {
			t.Fatal("empty signing keys accepted")
		}
		for _, key := range keys {
			if _, err := key.Thumbprint(); err != nil {
				t.Fatalf("invalid signing key accepted: %v", err)
			}
		}
	})
}

func FuzzIssuerDocument(f *testing.F) {
	f.Add([]byte(`{"issuer":"https://issuer.example","jwks":{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}}`))
	f.Add([]byte(`{"issuer":"https://other.example","jwks_uri":"https://issuer.example/jwks"}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := New(Options{Client: &http.Client{Timeout: time.Second, Transport: fuzzTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})}})
		if err != nil {
			t.Fatal(err)
		}
		resolved, err := r.Resolve(t.Context(), credential.ResolveRequest{ClaimedIssuer: "https://issuer.example"})
		if err != nil {
			if !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("unclassified issuer document error: %v", err)
			}
			return
		}
		if resolved.Identity.Value != "https://issuer.example" || len(resolved.Candidates) == 0 {
			t.Fatal("wrong issuer or empty key set accepted")
		}
	})
}
