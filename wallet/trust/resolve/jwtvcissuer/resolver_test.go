package jwtvcissuer_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/trust/resolve/jwtvcissuer"
)

func jwk(t *testing.T, kid string, alg jose.SignatureAlgorithm, extra map[string]any) map[string]any {
	t.Helper()
	raw, err := (jose.JSONWebKey{Key: fixture.Key(t, alg).Public(), KeyID: kid}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func jsonResponse(t *testing.T, w http.ResponseWriter, body any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(body); err != nil {
		t.Error(err)
	}
}

func newResolver(t *testing.T, client *http.Client) *jwtvcissuer.Resolver {
	t.Helper()
	r, err := jwtvcissuer.New(jwtvcissuer.Options{Client: client})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func resolve(t *testing.T, client *http.Client, issuer, kid string) (credential.ResolvedKeys, error) {
	t.Helper()
	return newResolver(t, client).Resolve(t.Context(), credential.ResolveRequest{Subject: credential.KeySubjectCredentialIssuer, ClaimedIssuer: issuer, Locator: credential.KeyLocator{KeyID: kid}})
}

func TestResolveSigningKeys(t *testing.T) {
	sig := jwk(t, "sig", jose.ES256, map[string]any{"use": "sig", "key_ops": []string{"verify"}})
	ed := jwk(t, "ed", jose.EdDSA, nil)
	enc := jwk(t, "enc", jose.ES256, map[string]any{"use": "enc"})
	signOnly := jwk(t, "sign", jose.ES256, map[string]any{"key_ops": []string{"sign"}})
	emptyOps := jwk(t, "empty", jose.ES256, map[string]any{"key_ops": []string{}})
	bad := map[string]any{"kty": "EC", "crv": "P-256", "x": "bad", "kid": "bad"}
	private := jwk(t, "private", jose.ES256, map[string]any{"d": "secret"})
	for _, tt := range []struct {
		name, kid string
		keys      []any
		want      []string
	}{
		{"all signing algorithms", "", []any{sig, enc, ed, signOnly, emptyOps}, []string{"sig", "ed"}},
		{"matching kid only", "ed", []any{sig, ed}, []string{"ed"}},
		{"unknown kid", "unknown", []any{sig, ed}, nil},
		{"encryption kid", "enc", []any{sig, enc}, nil},
		{"sign only", "", []any{signOnly}, nil},
		{"empty key ops", "", []any{emptyOps}, nil},
		{"null use", "", []any{jwk(t, "null", jose.ES256, map[string]any{"use": nil})}, nil},
		{"empty use", "", []any{jwk(t, "empty", jose.ES256, map[string]any{"use": ""})}, nil},
		{"null key ops", "", []any{jwk(t, "null", jose.ES256, map[string]any{"key_ops": nil})}, nil},
		{"malformed key ops", "", []any{jwk(t, "bad", jose.ES256, map[string]any{"key_ops": "verify"})}, nil},
		{"skip malformed and private", "", []any{bad, private, sig}, []string{"sig"}},
		{"zero usable", "", []any{bad, private, enc}, nil},
		{"empty set", "", nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var issuer string
			server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path != "/.well-known/jwt-vc-issuer/tenant" {
					t.Errorf("path = %s", req.URL.EscapedPath())
					http.NotFound(w, req)
					return
				}
				jsonResponse(t, w, map[string]any{"issuer": issuer, "jwks": map[string]any{"keys": tt.keys}, "extension": true})
			}))
			client.Timeout = time.Second
			issuer = server.URL + "/tenant"
			got, err := resolve(t, client, issuer, tt.kid)
			if tt.want == nil {
				if !errors.Is(err, credential.ErrRefused) || errors.Is(err, wallet.ErrConfig) || errors.Is(err, wallet.ErrUnavailable) {
					t.Fatalf("error = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.KeyResolution != credential.KeyResolutionJWTVCIssuer || got.Identity.Kind != credential.KeyIdentityKindURL || got.Identity.Value != issuer {
				t.Fatalf("identity = %+v", got)
			}
			var ids []string
			for _, public := range got.Candidates {
				var probe struct {
					KeyID string `json:"kid"`
				}
				if err := json.Unmarshal(public.JWK(), &probe); err != nil {
					t.Fatal(err)
				}
				ids = append(ids, probe.KeyID)
			}
			if !reflect.DeepEqual(ids, tt.want) {
				t.Fatalf("keys = %v, want %v", ids, tt.want)
			}
		})
	}
}

func TestResolveIssuerPaths(t *testing.T) {
	set := map[string]any{"keys": []any{jwk(t, "sig", jose.ES256, nil)}}
	for _, tt := range []struct{ suffix, path string }{
		{"/tenant/", "/.well-known/jwt-vc-issuer/tenant"},
		{"/tenant%2Fescaped/", "/.well-known/jwt-vc-issuer/tenant%2Fescaped"},
	} {
		t.Run(tt.suffix, func(t *testing.T) {
			var issuer string
			server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.EscapedPath() != tt.path {
					t.Errorf("path = %q, want %q", req.URL.EscapedPath(), tt.path)
					http.NotFound(w, req)
					return
				}
				jsonResponse(t, w, map[string]any{"issuer": issuer, "jwks": set})
			}))
			client.Timeout = time.Second
			issuer = server.URL + tt.suffix
			if got, err := resolve(t, client, issuer, "sig"); err != nil || len(got.Candidates) != 1 {
				t.Fatalf("Resolve = %+v, %v", got, err)
			}
		})
	}
}

func TestIssuerMetadataIssuerMismatchRefused(t *testing.T) {
	var issuer string
	var keysFetched atomic.Int32
	set := map[string]any{"keys": []any{jwk(t, "sig", jose.ES256, nil)}}
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/jwks" {
			keysFetched.Add(1)
			jsonResponse(t, w, set)
			return
		}
		jsonResponse(t, w, map[string]any{"issuer": issuer + "/", "jwks_uri": issuer + "/jwks"})
	}))
	client.Timeout = time.Second
	issuer = server.URL
	if _, err := resolve(t, client, issuer, "sig"); !errors.Is(err, credential.ErrRefused) {
		t.Fatalf("error = %v", err)
	}
	if keysFetched.Load() != 0 {
		t.Fatal("mismatched metadata was used to fetch keys")
	}
}

func TestResolveMetadataRefusals(t *testing.T) {
	set := map[string]any{"keys": []any{jwk(t, "sig", jose.ES256, nil)}}
	for _, name := range []string{"both sources", "no source", "null source", "wrong media", "duplicate issuer", "invalid JSON", "wrong JWKS shape", "http jwks_uri", "redirect", "server error", "request timeout", "rate limited", "not found"} {
		t.Run(name, func(t *testing.T) {
			var issuer string
			var target atomic.Int32
			server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/target" {
					target.Add(1)
					jsonResponse(t, w, set)
					return
				}
				doc := map[string]any{"issuer": issuer, "jwks": set}
				switch name {
				case "both sources":
					doc["jwks_uri"] = issuer + "/target"
				case "no source":
					delete(doc, "jwks")
				case "null source":
					doc["jwks"] = nil
				case "wrong JWKS shape":
					doc["jwks"] = []any{set}
				case "http jwks_uri":
					delete(doc, "jwks")
					doc["jwks_uri"] = "http://example.com/keys"
				case "wrong media":
					w.Header().Set("Content-Type", "application/jsonx")
					if _, err := w.Write([]byte(`{}`)); err != nil {
						t.Error(err)
					}
					return
				case "duplicate issuer":
					w.Header().Set("Content-Type", "application/json")
					if _, err := w.Write([]byte(`{"issuer":"bad","issuer":"` + issuer + `","jwks":{"keys":[]}}`)); err != nil {
						t.Error(err)
					}
					return
				case "invalid JSON":
					w.Header().Set("Content-Type", "application/json")
					if _, err := w.Write([]byte(`{`)); err != nil {
						t.Error(err)
					}
					return
				case "redirect":
					http.Redirect(w, req, issuer+"/target", http.StatusFound)
					return
				case "server error":
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				case "request timeout":
					w.WriteHeader(http.StatusRequestTimeout)
					return
				case "rate limited":
					w.WriteHeader(http.StatusTooManyRequests)
					return
				case "not found":
					http.NotFound(w, req)
					return
				}
				jsonResponse(t, w, doc)
			}))
			client.Timeout = time.Second
			issuer = server.URL
			_, err := resolve(t, client, issuer, "sig")
			want := credential.ErrRefused
			other := wallet.ErrUnavailable
			if name == "server error" || name == "request timeout" || name == "rate limited" {
				want, other = other, want
			}
			if !errors.Is(err, want) || errors.Is(err, other) || errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("error = %v, want %v", err, want)
			}
			if target.Load() != 0 {
				t.Fatal("refused metadata was followed")
			}
		})
	}
}

func TestResolveRemoteJWKS(t *testing.T) {
	set := map[string]any{"keys": []any{jwk(t, "sig", jose.ES256, nil)}}
	for _, media := range []string{"application/json", "application/jwk-set+json"} {
		t.Run(media, func(t *testing.T) {
			var issuer string
			var fetched atomic.Int32
			server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/jwks" {
					if !strings.Contains(req.Header.Get("Accept"), media) {
						w.WriteHeader(http.StatusNotAcceptable)
						return
					}
					if req.URL.RawQuery != "v=1" {
						t.Errorf("JWKS query = %q", req.URL.RawQuery)
					}
					fetched.Add(1)
					w.Header().Set("Content-Type", media)
					if err := json.NewEncoder(w).Encode(set); err != nil {
						t.Error(err)
					}
					return
				}
				jsonResponse(t, w, map[string]any{"issuer": issuer, "jwks_uri": issuer + "/jwks?v=1"})
			}))
			client.Timeout = time.Second
			issuer = server.URL
			if got, err := resolve(t, client, issuer, "sig"); err != nil || len(got.Candidates) != 1 {
				t.Fatalf("Resolve = %+v, %v", got, err)
			}
			if fetched.Load() != 1 {
				t.Fatalf("JWKS fetches = %d", fetched.Load())
			}
		})
	}
}

func TestRemoteJWKSBounds(t *testing.T) {
	for _, name := range []string{"body limit", "client timeout", "context deadline"} {
		t.Run(name, func(t *testing.T) {
			var issuer string
			entered := make(chan struct{}, 1)
			server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path != "/jwks" {
					jsonResponse(t, w, map[string]any{"issuer": issuer, "jwks_uri": issuer + "/jwks"})
					return
				}
				entered <- struct{}{}
				if name == "body limit" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(strings.Repeat(" ", int(httpfetch.DefaultLimit)+1))) //nolint:errcheck // The client may close the response on reaching its body limit.
					return
				}
				<-req.Context().Done()
			}))
			issuer = server.URL
			client.Timeout = time.Second
			ctx := t.Context()
			if name == "client timeout" {
				client.Timeout = 100 * time.Millisecond
			}
			if name == "context deadline" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
				client.Timeout = 0
			}
			started := time.Now()
			_, err := newResolver(t, client).Resolve(ctx, credential.ResolveRequest{Subject: credential.KeySubjectCredentialIssuer, ClaimedIssuer: issuer})
			if elapsed := time.Since(started); elapsed > time.Second {
				t.Fatalf("bounded JWKS fetch took %s", elapsed)
			}
			select {
			case <-entered:
			default:
				t.Fatalf("JWKS fetch was never reached: %v", err)
			}
			if name == "body limit" {
				if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, httpfetch.ErrBodyTooLarge) {
					t.Fatalf("error = %v", err)
				}
			} else if !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestConfigurationAndIssuerURL(t *testing.T) {
	if _, err := jwtvcissuer.New(jwtvcissuer.Options{}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("New = %v", err)
	}
	client := &http.Client{Timeout: time.Second}
	for _, issuer := range []string{"", "http://issuer.example", "https://user@issuer.example", "https://issuer.example#fragment", "https://issuer.example?query", "https://%"} {
		if _, err := resolve(t, client, issuer, ""); !errors.Is(err, credential.ErrRefused) || errors.Is(err, wallet.ErrConfig) {
			t.Errorf("%q: error = %v", issuer, err)
		}
	}
	if _, err := resolve(t, &http.Client{}, "bad URL", ""); !errors.Is(err, wallet.ErrConfig) || errors.Is(err, credential.ErrRefused) {
		t.Fatalf("unbounded client with bad input = %v", err)
	}
	var zero jwtvcissuer.Resolver
	if _, err := zero.Resolve(t.Context(), credential.ResolveRequest{}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("zero resolver = %v", err)
	}
}

func TestHTTPRefused(t *testing.T) {
	set := map[string]any{"keys": []any{jwk(t, "sig", jose.ES256, nil)}}
	for _, remote := range []bool{false, true} {
		t.Run(map[bool]string{false: "issuer", true: "jwks_uri"}[remote], func(t *testing.T) {
			var issuer string
			var cleartext atomic.Int32
			plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				cleartext.Add(1)
				if remote {
					jsonResponse(t, w, set)
				} else {
					jsonResponse(t, w, map[string]any{"issuer": issuer, "jwks": set})
				}
			}))
			t.Cleanup(plain.Close)
			issuer = plain.URL
			client := plain.Client()
			if remote {
				tls, tlsClient := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					jsonResponse(t, w, map[string]any{"issuer": issuer, "jwks_uri": plain.URL})
				}))
				issuer, client = tls.URL, tlsClient
			}
			client.Timeout = time.Second
			_, err := resolve(t, client, issuer, "sig")
			if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, httpfetch.ErrScheme) {
				t.Fatalf("error = %v", err)
			}
			if cleartext.Load() != 0 {
				t.Fatal("cleartext endpoint was contacted")
			}
		})
	}
}
