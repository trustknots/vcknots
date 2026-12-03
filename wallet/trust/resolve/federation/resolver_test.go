package federation_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fedchain"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/trust/resolve/federation"
)

type rootsFunc func(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error)

func (f rootsFunc) Roots(ctx context.Context, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	return f(ctx, purpose)
}

type federationFixture struct {
	issuer, anchor string
	client         *http.Client
	root           credential.RootOfTrust
	metadata       map[string]any
	overlay        map[string]any
	anchorStatus   int
	hints          []string
	fetches        atomic.Int64
	signingKey     jose.JSONWebKey
}

func newFederation(t *testing.T) *federationFixture {
	t.Helper()
	f := &federationFixture{signingKey: publicJWK(t, jose.ES384, "signing")}
	f.metadata = map[string]any{"jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{f.signingKey}}}
	entityKey := publicJWK(t, jose.EdDSA, "entity")
	anchorKey := publicJWK(t, jose.ES256, "anchor")
	entityKeys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{entityKey}}
	anchorKeys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{anchorKey}}
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.fetches.Add(1)
		w.Header().Set("Content-Type", "application/entity-statement+jwt")
		var claims map[string]any
		alg, kid := jose.EdDSA, "entity"
		anchor := f.anchor
		if strings.HasPrefix(r.URL.Path, "/other-anchor/") {
			anchor = strings.TrimSuffix(f.issuer, "/issuer") + "/other-anchor"
		}
		switch r.URL.Path {
		case "/issuer/.well-known/openid-federation":
			hints := f.hints
			if hints == nil {
				hints = []string{f.anchor}
			}
			claims = map[string]any{"iss": f.issuer, "sub": f.issuer, "jwks": entityKeys, "authority_hints": hints, "metadata": map[string]any{"openid_credential_issuer": f.metadata}}
		case "/anchor/.well-known/openid-federation", "/other-anchor/.well-known/openid-federation":
			if f.anchorStatus != 0 {
				w.WriteHeader(f.anchorStatus)
				return
			}
			alg, kid = jose.ES256, "anchor"
			claims = map[string]any{"iss": anchor, "sub": anchor, "jwks": anchorKeys, "metadata": map[string]any{"federation_entity": map[string]any{"federation_fetch_endpoint": anchor + "/fetch"}}}
		case "/anchor/fetch", "/other-anchor/fetch":
			if r.URL.Query().Get("sub") != f.issuer {
				t.Errorf("sub = %q, want %q", r.URL.Query().Get("sub"), f.issuer)
			}
			alg, kid = jose.ES256, "anchor"
			claims = map[string]any{"iss": anchor, "sub": f.issuer, "jwks": entityKeys}
			if f.overlay != nil {
				claims["metadata"] = map[string]any{"openid_credential_issuer": f.overlay}
			}
		default:
			http.NotFound(w, r)
			return
		}
		claims["iat"], claims["exp"] = fixture.Now.Add(-time.Minute).Unix(), fixture.Now.Add(time.Hour).Unix()
		if _, err := fmt.Fprint(w, sign(t, claims, alg, kid)); err != nil {
			t.Error(err)
		}
	}))
	f.issuer, f.anchor, f.client = server.URL+"/issuer", server.URL+"/anchor", client
	f.root = credential.RootOfTrust{Federation: &credential.FederationTrustAnchor{EntityID: f.anchor, JWKS: encoded(t, anchorKeys)}}
	return f
}

func (f *federationFixture) options() federation.Options {
	return federation.Options{
		Roots: rootsFunc(func(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error) {
			return []credential.RootOfTrust{f.root}, nil
		}),
		Client: f.client,
		AllowHost: func(host string) bool {
			u, err := url.Parse(f.issuer)
			return err == nil && host == u.Hostname()
		},
	}
}

func (f *federationFixture) request() credential.ResolveRequest {
	return credential.ResolveRequest{Time: credential.VerificationTime{Now: fixture.Now}, Subject: credential.KeySubjectCredentialIssuer, ClaimedIssuer: f.issuer, Locator: credential.KeyLocator{KeyID: "signing"}}
}

func publicJWK(t *testing.T, alg jose.SignatureAlgorithm, kid string) jose.JSONWebKey {
	t.Helper()
	return jose.JSONWebKey{Key: fixture.Key(t, alg).Public(), KeyID: kid, Algorithm: string(alg), Use: "sig"}
}

func encoded(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sign(t *testing.T, claims map[string]any, alg jose.SignatureAlgorithm, kid string) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: fixture.Key(t, alg), KeyID: kid}}, (&jose.SignerOptions{}).WithType("entity-statement+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(encoded(t, claims))
	if err != nil {
		t.Fatal(err)
	}
	compact, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

func resolve(t *testing.T, options federation.Options, request credential.ResolveRequest) (credential.IssuerKey, error) {
	t.Helper()
	r, err := federation.New(options)
	if err != nil {
		t.Fatal(err)
	}
	return r.Resolve(t.Context(), request)
}

func TestResolveFederation(t *testing.T) {
	f := newFederation(t)
	r, err := federation.New(f.options())
	if err != nil {
		t.Fatal(err)
	}
	if r.KeyResolution() != credential.KeyResolutionFederation {
		t.Fatal("wrong mechanism")
	}
	got, err := r.Resolve(t.Context(), f.request())
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyResolution != credential.KeyResolutionFederation || got.Issuer.Kind != credential.IssuerKindURL || got.Issuer.Value != f.issuer || got.Root != f.anchor || !reflect.DeepEqual(got.Authorities, map[string][]string{"openid_federation": {f.anchor}}) {
		t.Fatalf("identity = %+v", got)
	}
	if len(got.Candidates) != 1 {
		t.Fatalf("candidates = %d", len(got.Candidates))
	}
	want, err := key.ParsePublicKey(encoded(t, f.signingKey))
	if err != nil {
		t.Fatal(err)
	}
	thumbprint, err := got.Candidates[0].Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	wantThumbprint, err := want.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	if thumbprint != wantThumbprint {
		t.Fatal("returned federation Entity Key instead of credential signing key")
	}
	token := sign(t, map[string]any{"iss": f.issuer}, jose.ES384, "signing")
	signed, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES384})
	if err != nil {
		t.Fatal(err)
	}
	var jwk jose.JSONWebKey
	if err := json.Unmarshal(got.Candidates[0].JWK(), &jwk); err != nil {
		t.Fatal(err)
	}
	if _, err := signed.Verify(jwk.Key); err != nil {
		t.Fatalf("returned key cannot verify credential: %v", err)
	}
}

func TestResolveRootsPerSubject(t *testing.T) {
	f := newFederation(t)
	o := f.options()
	available := credential.TrustPurposeIssuerKeys
	o.Roots = rootsFunc(func(_ context.Context, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error) {
		if purpose == available {
			return []credential.RootOfTrust{f.root}, nil
		}
		return nil, nil
	})
	r, err := federation.New(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []credential.TrustPurpose{credential.TrustPurposeIssuerKeys, credential.TrustPurposeStatusLists} {
		available = purpose
		for _, subject := range []credential.KeySubject{credential.KeySubjectCredentialIssuer, credential.KeySubjectStatusIssuer} {
			request := f.request()
			request.Subject = subject
			_, err := r.Resolve(t.Context(), request)
			matches := subject == credential.KeySubjectCredentialIssuer && purpose == credential.TrustPurposeIssuerKeys || subject == credential.KeySubjectStatusIssuer && purpose == credential.TrustPurposeStatusLists
			if matches && err != nil || !matches && !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("subject %v roots %v: %v", subject, purpose, err)
			}
		}
	}
}

func TestResolveAllTrustAnchors(t *testing.T) {
	f := newFederation(t)
	other := credential.RootOfTrust{Federation: &credential.FederationTrustAnchor{
		EntityID: strings.TrimSuffix(f.issuer, "/issuer") + "/other-anchor",
		JWKS:     f.root.Federation.JWKS,
	}}
	f.hints = []string{f.anchor, other.Federation.EntityID, f.anchor}
	o := f.options()
	o.Roots = rootsFunc(func(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error) {
		return []credential.RootOfTrust{f.root, other}, nil
	})
	got, err := resolve(t, o, f.request())
	if err != nil {
		t.Fatal(err)
	}
	if got.Root != f.anchor || !reflect.DeepEqual(got.Authorities["openid_federation"], []string{f.anchor, other.Federation.EntityID}) {
		t.Fatalf("root = %q, authorities = %v", got.Root, got.Authorities)
	}
}

func TestResolveUntrustedAnchor(t *testing.T) {
	f := newFederation(t)
	f.root.Federation.JWKS = encoded(t, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{publicJWK(t, jose.ES512, "anchor")}})
	_, err := resolve(t, f.options(), f.request())
	if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, fedchain.ErrInvalidChain) || errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("untrusted anchor = %v", err)
	}
}

func TestResolveInvalidRootNeverFetched(t *testing.T) {
	for _, name := range []string{"empty", "mixed kinds", "attester"} {
		t.Run(name, func(t *testing.T) {
			f := newFederation(t)
			var invalid credential.RootOfTrust
			switch name {
			case "mixed kinds":
				invalid = f.root
				invalid.Certificate = []byte("certificate")
			case "attester":
				invalid.Attester = &credential.VerifierAttester{Issuer: f.anchor, JWKS: f.root.Federation.JWKS}
			}
			o := f.options()
			o.Roots = rootsFunc(func(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error) {
				return []credential.RootOfTrust{f.root, invalid}, nil
			})
			for _, subject := range []credential.KeySubject{credential.KeySubjectCredentialIssuer, credential.KeySubjectStatusIssuer} {
				request := f.request()
				request.Subject = subject
				_, err := resolve(t, o, request)
				if !errors.Is(err, wallet.ErrConfig) || f.fetches.Load() != 0 {
					t.Fatalf("subject %d: invalid root = %v, fetches = %d", subject, err, f.fetches.Load())
				}
				if name == "mixed kinds" && !strings.Contains(err.Error(), "federation: root 1:") {
					t.Fatalf("invalid root index missing: %v", err)
				}
			}
		})
	}
}

func TestResolveRefusedHostNeverFetched(t *testing.T) {
	for _, hint := range []bool{false, true} {
		t.Run(fmt.Sprint("hint=", hint), func(t *testing.T) {
			f := newFederation(t)
			o := f.options()
			if hint {
				f.hints = []string{"https://localhost/forbidden"}
			} else {
				o.AllowHost = func(string) bool { return false }
			}
			var attempts atomic.Int64
			transport := o.Client.Transport
			o.Client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts.Add(1)
				if r.URL.Hostname() == "localhost" {
					t.Error("refused host reached transport")
					return nil, errors.New("refused host reached transport")
				}
				return transport.RoundTrip(r)
			})
			_, err := resolve(t, o, f.request())
			want := int64(0)
			if hint {
				want = 1
			}
			if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, fedchain.ErrStatementRefused) || errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, fedchain.ErrFetch) || attempts.Load() != want || f.fetches.Load() != want {
				t.Fatalf("refused host: err=%v attempts=%d fetches=%d", err, attempts.Load(), f.fetches.Load())
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestResolveAnchorConfigurationFailures(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   error
		cause  error
	}{
		{http.StatusNotFound, credential.ErrRefused, fedchain.ErrStatementRefused},
		{http.StatusRequestTimeout, wallet.ErrUnavailable, fedchain.ErrFetch},
		{http.StatusTooManyRequests, wallet.ErrUnavailable, fedchain.ErrFetch},
		{http.StatusServiceUnavailable, wallet.ErrUnavailable, fedchain.ErrFetch},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			f := newFederation(t)
			f.anchorStatus = tc.status
			_, err := resolve(t, f.options(), f.request())
			if !errors.Is(err, tc.want) || !errors.Is(err, tc.cause) || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", tc.status)) {
				t.Fatalf("anchor configuration = %v, want %v and %v", err, tc.want, tc.cause)
			}
			if errors.Is(err, credential.ErrRefused) == errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, fedchain.ErrStatementRefused) == errors.Is(err, fedchain.ErrFetch) {
				t.Fatalf("conflicting anchor failure classes: %v", err)
			}
		})
	}
}

func TestResolveMetadataKeys(t *testing.T) {
	for _, name := range []string{"wrong kid", "no kid", "unsupported alongside valid", "selected unsupported", "only unsupported", "no jwks", "empty jwks", "bad jwks", "encryption key", "private key", "private key without kid", "jwks_uri", "signed_jwks_uri", "superior metadata"} {
		t.Run(name, func(t *testing.T) {
			f := newFederation(t)
			request := f.request()
			accept := false
			switch name {
			case "wrong kid":
				request.Locator.KeyID = "other"
			case "no kid":
				request.Locator.KeyID, accept = "", true
			case "unsupported alongside valid", "selected unsupported", "only unsupported":
				unsupported := map[string]any{"kty": "future", "kid": "unsupported"}
				f.metadata["jwks"] = map[string]any{"keys": []any{unsupported, f.signingKey}}
				request.Locator.KeyID = ""
				accept = name == "unsupported alongside valid"
				if name == "selected unsupported" {
					request.Locator.KeyID = "unsupported"
				} else if name == "only unsupported" {
					f.metadata["jwks"] = map[string]any{"keys": []any{unsupported}}
				}
			case "no jwks":
				delete(f.metadata, "jwks")
			case "empty jwks":
				f.metadata["jwks"] = map[string]any{"keys": []any{}}
			case "bad jwks":
				f.metadata["jwks"] = "bad"
			case "encryption key":
				f.signingKey.Use = "enc"
				f.metadata["jwks"] = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{f.signingKey}}
			case "private key", "private key without kid":
				f.signingKey.Key = fixture.Key(t, jose.ES384)
				f.metadata["jwks"] = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{f.signingKey}}
				if name == "private key without kid" {
					request.Locator.KeyID = ""
					f.metadata["jwks"] = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{f.signingKey, publicJWK(t, jose.ES384, "valid")}}
				}
			case "jwks_uri", "signed_jwks_uri":
				f.metadata[name] = f.issuer + "/keys"
			case "superior metadata":
				f.overlay = map[string]any{"jwks": f.metadata["jwks"]}
				f.metadata["jwks"] = "ignored"
				accept = true
			}
			got, err := resolve(t, f.options(), request)
			if accept {
				if err != nil || len(got.Candidates) != 1 {
					t.Fatalf("keys = %+v: %v", got, err)
				}
			} else if !errors.Is(err, credential.ErrRefused) || errors.Is(err, wallet.ErrUnavailable) {
				t.Fatalf("metadata refusal = %v", err)
			}
			if (name == "selected unsupported" || name == "only unsupported") && !errors.Is(err, key.ErrKeyType) {
				t.Fatalf("unsupported key cause lost: %v", err)
			}
		})
	}
}

func TestResolveFailures(t *testing.T) {
	f := newFederation(t)
	cause := errors.New("root source down")
	for _, name := range []string{"missing roots", "missing client", "zero resolver", "empty issuer", "unknown subject", "root source", "root config", "no federation roots", "bad anchor"} {
		t.Run(name, func(t *testing.T) {
			o, request := f.options(), f.request()
			want := wallet.ErrConfig
			switch name {
			case "missing roots":
				o.Roots = nil
			case "missing client":
				o.Client = nil
			case "empty issuer":
				request.ClaimedIssuer = ""
				want = credential.ErrRefused
			case "unknown subject":
				request.Subject = 0
				want = credential.ErrRefused
			case "root source", "root config":
				sourceErr := cause
				want = wallet.ErrUnavailable
				if name == "root config" {
					sourceErr = fmt.Errorf("%w: %w", wallet.ErrConfig, cause)
					want = wallet.ErrConfig
				}
				o.Roots = rootsFunc(func(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error) {
					return nil, sourceErr
				})
			case "no federation roots":
				o.Roots = rootsFunc(func(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error) {
					return []credential.RootOfTrust{{Certificate: []byte("not a federation root")}}, nil
				})
			case "bad anchor":
				o.Roots = rootsFunc(func(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error) {
					return []credential.RootOfTrust{{Federation: &credential.FederationTrustAnchor{EntityID: f.anchor, JWKS: []byte("bad")}}}, nil
				})
			}
			r, err := federation.New(o)
			if err == nil {
				if name == "zero resolver" {
					r = &federation.Resolver{}
				}
				_, err = r.Resolve(t.Context(), request)
			}
			if !errors.Is(err, want) || (name == "root source" || name == "root config") && !errors.Is(err, cause) {
				t.Fatalf("error = %v, want %v and its cause", err, want)
			}
		})
	}
}

func TestResolveTimeBounds(t *testing.T) {
	f := newFederation(t)
	for _, tc := range []struct {
		name string
		at   time.Time
		want error
	}{
		{"iat at skew", fixture.Now.Add(-time.Minute - 2*time.Second), nil},
		{"iat beyond skew", fixture.Now.Add(-time.Minute - 3*time.Second), credential.ErrRefused},
		{"exp within skew", fixture.Now.Add(time.Hour + time.Second), nil},
		{"exp at skew", fixture.Now.Add(time.Hour + 2*time.Second), credential.ErrRefused},
		{"exp beyond skew", fixture.Now.Add(time.Hour + 3*time.Second), credential.ErrRefused},
		{"zero time", time.Time{}, wallet.ErrConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := f.request()
			request.Time.Now, request.Time.ClockSkew = tc.at, 2*time.Second
			_, err := resolve(t, f.options(), request)
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("Resolve = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestConstructorNilPorts(t *testing.T) {
	for _, roots := range []wallet.RootsOfTrust{nil, rootsFunc(nil)} {
		if _, err := federation.New(federation.Options{Roots: roots, Client: &http.Client{}}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("nil roots: %v, want ErrConfig", err)
		}
	}
}
