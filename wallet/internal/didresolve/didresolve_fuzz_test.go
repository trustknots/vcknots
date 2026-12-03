package didresolve

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func FuzzDID(f *testing.F) {
	jwk := `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`
	f.Add("did:jwk:" + base64.RawURLEncoding.EncodeToString([]byte(jwk)))
	f.Add("did:key:z6Mkh2UK9EtWouUdr3A2R7pkZUgaJ1xWqd44N8KbFsyT6wKj")
	f.Add("did:key:zAA")
	f.Add("did:unknown:id")
	f.Add("")
	r := Resolver{Methods: []string{"jwk", "key"}}
	f.Fuzz(func(t *testing.T, raw string) {
		methods, err := r.Resolve(t.Context(), raw, RelationshipAssertionMethod)
		if err != nil {
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrMethodNotAllowed) && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrRelationship) && !errors.Is(err, ErrVerificationMaterial) {
				t.Fatalf("unclassified DID error: %v", err)
			}
			return
		}
		if len(methods) == 0 {
			t.Fatal("DID accepted without verification methods")
		}
		did, _, _ := strings.Cut(raw, "#")
		for _, method := range methods {
			if !strings.HasPrefix(method.ID, did+"#") {
				t.Fatal("verification method escaped DID")
			}
			if _, err := method.Public.Thumbprint(); err != nil {
				t.Fatalf("accepted invalid DID key: %v", err)
			}
		}
	})
}

type fuzzTransport func(*http.Request) (*http.Response, error)

func (f fuzzTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func FuzzDIDWebDocument(f *testing.F) {
	f.Add([]byte(`{"id":"did:web:issuer.example","verificationMethod":[{"id":"#key","type":"JsonWebKey","controller":"did:web:issuer.example","publicKeyJwk":{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}],"assertionMethod":["#key"]}`))
	f.Add([]byte(`{"id":"did:web:other.example"}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r := Resolver{Methods: []string{"web"}, Client: &http.Client{Timeout: time.Second, Transport: fuzzTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/did+json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})}}
		methods, err := r.Resolve(t.Context(), "did:web:issuer.example", RelationshipAssertionMethod)
		if err != nil {
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrRelationship) && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrVerificationMaterial) && !errors.Is(err, ErrDocumentRefused) {
				t.Fatalf("unclassified DID document error: %v", err)
			}
			return
		}
		if len(methods) == 0 {
			t.Fatal("DID document accepted without signing methods")
		}
		for _, method := range methods {
			if !strings.HasPrefix(method.ID, "did:web:issuer.example#") {
				t.Fatal("DID document returned foreign method")
			}
			if _, err := method.Public.Thumbprint(); err != nil {
				t.Fatalf("DID document returned invalid key: %v", err)
			}
		}
	})
}
