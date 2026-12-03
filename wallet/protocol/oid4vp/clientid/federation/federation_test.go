package federation_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/federation"
)

type rootsSource struct {
	roots    []credential.RootOfTrust
	err      error
	purposes []credential.TrustPurpose
}

func (r *rootsSource) Roots(_ context.Context, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	r.purposes = append(r.purposes, purpose)
	return r.roots, r.err
}

type countedTransport struct {
	next  http.RoundTripper
	calls atomic.Int32
}

func (c *countedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return c.next.RoundTrip(r)
}

type response struct {
	body, mediaType string
	status          int
}

type federationFixture struct {
	entityID, anchorID, endpoint string
	client                       *http.Client
	roots                        *rootsSource
	anchor, entity, requestKey   *ecdsa.PrivateKey
	requestKeyID                 string
	responseMode                 string
	metadata                     map[string]any
	policy                       map[string]any
	routes                       map[string]response
	leaf, superior, anchorEC     string
}

func newFixture(t *testing.T) *federationFixture {
	t.Helper()
	f := &federationFixture{routes: map[string]response{}, requestKeyID: "request", responseMode: "direct_post"}
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entry, ok := f.routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", entry.mediaType)
		w.WriteHeader(entry.status)
		if _, err := io.WriteString(w, entry.body); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	f.client = client
	f.entityID, f.anchorID, f.endpoint = server.URL+"/verifier", server.URL+"/anchor", server.URL+"/response"
	f.anchor, f.entity, f.requestKey = newKey(t), newKey(t), newKey(t)
	f.roots = &rootsSource{roots: []credential.RootOfTrust{{Federation: &credential.FederationTrustAnchor{EntityID: f.anchorID, JWKS: jwks(t, f.anchor, "anchor")}}}}
	f.metadata = map[string]any{"redirect_uris": []string{f.endpoint}, "jwks": json.RawMessage(jwks(t, f.requestKey, "request"))}
	f.publish(t, []string{f.anchorID})
	return f
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func jwks(t *testing.T, k crypto.Signer, kid string) []byte {
	t.Helper()
	return encode(t, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: k.Public(), KeyID: kid, Use: "sig", Algorithm: "ES256"}}})
}

func encode(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sign(t *testing.T, k crypto.Signer, kid, typ string, claims any, extra map[jose.HeaderKey]any) string {
	t.Helper()
	options := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	for name, value := range extra {
		options.WithHeader(name, value)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: k, KeyID: kid}}, options)
	if err != nil {
		t.Fatal(err)
	}
	message, err := signer.Sign(encode(t, claims))
	if err != nil {
		t.Fatal(err)
	}
	compact, err := message.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

func (f *federationFixture) publish(t *testing.T, hints []string) {
	t.Helper()
	statement := func(issuer, subject string, public crypto.Signer, kid string) map[string]any {
		return map[string]any{"iss": issuer, "sub": subject, "iat": fixture.Now.Add(-time.Minute).Unix(), "exp": fixture.Now.Add(time.Hour).Unix(), "jwks": json.RawMessage(jwks(t, public, kid))}
	}
	leaf := statement(f.entityID, f.entityID, f.entity, "entity")
	leaf["authority_hints"] = hints
	leaf["metadata"] = map[string]any{"openid_relying_party": f.metadata, "federation_entity": map[string]any{"organization_name": "Verifier Ltd"}}
	f.leaf = sign(t, f.entity, "entity", "entity-statement+jwt", leaf, nil)
	anchor := statement(f.anchorID, f.anchorID, f.anchor, "anchor")
	anchor["metadata"] = map[string]any{"federation_entity": map[string]any{"federation_fetch_endpoint": f.anchorID + "/fetch"}}
	f.anchorEC = sign(t, f.anchor, "anchor", "entity-statement+jwt", anchor, nil)
	superior := statement(f.anchorID, f.entityID, f.entity, "entity")
	if f.policy != nil {
		superior["metadata_policy"] = f.policy
	}
	f.superior = sign(t, f.anchor, "anchor", "entity-statement+jwt", superior, nil)
	f.routes["/verifier/.well-known/openid-federation"] = response{f.leaf, "application/entity-statement+jwt", http.StatusOK}
	f.routes["/anchor/.well-known/openid-federation"] = response{f.anchorEC, "application/entity-statement+jwt", http.StatusOK}
	f.routes["/anchor/fetch"] = response{f.superior, "application/entity-statement+jwt", http.StatusOK}
}

func (f *federationFixture) request(t *testing.T, k crypto.Signer, extra map[jose.HeaderKey]any) oid4vp.SignedRequest {
	t.Helper()
	compact := sign(t, k, f.requestKeyID, "oauth-authz-req+jwt", map[string]any{"client_id": "openid_federation:" + f.entityID, "response_uri": f.endpoint, "response_mode": f.responseMode, "nonce": "nonce"}, extra)
	parts := strings.Split(compact, ".")
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	return oid4vp.SignedRequest{ClientID: "openid_federation:" + f.entityID, SigningInput: []byte(parts[0] + "." + parts[1]), Signature: signature, ResponseURI: f.endpoint, ResponseMode: f.responseMode}
}

func (f *federationFixture) authenticator(t *testing.T, allowHost func(string) bool) *federation.Authenticator {
	t.Helper()
	a, err := federation.New(federation.Options{Roots: f.roots, Client: f.client, AllowHost: allowHost})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func assertRefused(t *testing.T, err error, fragment string) {
	t.Helper()
	if !errors.Is(err, presentation.ErrRefused) || errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, wallet.ErrConfig) || !strings.Contains(err.Error(), fragment) {
		t.Fatalf("error = %v, want refusal containing %q", err, fragment)
	}
}

func TestVerifierTrustResponseURIAllowed(t *testing.T) {
	for _, endpoint := range []string{"registered", "", "https://attacker.example/response", "registered-query", "registered-slash"} {
		t.Run(endpoint, func(t *testing.T) {
			f := newFixture(t)
			switch endpoint {
			case "registered":
			case "registered-query":
				f.endpoint += "?other=1"
			case "registered-slash":
				f.endpoint += "/"
			default:
				f.endpoint = endpoint
			}
			r := f.request(t, f.requestKey, nil)
			got, err := f.authenticator(t, nil).Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now})
			if endpoint != "registered" {
				assertRefused(t, err, "response_uri")
				return
			}
			want := presentation.Authentication{Prefix: presentation.PrefixOpenIDFederation, ClientID: r.ClientID, Root: f.anchorID, Identity: []presentation.IdentityClaim{
				{Attribute: "entity_id", Value: f.entityID, Source: presentation.SourceFederation},
				{Attribute: "organization", Value: "Verifier Ltd", Source: presentation.SourceFederation},
			}}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("Authenticate = %+v, %v; want %+v", got, err, want)
			}
		})
	}
}

func TestFederationPrefixUntrustedAnchorRefused(t *testing.T) {
	f := newFixture(t)
	f.roots.roots[0].Federation.JWKS = jwks(t, newKey(t), "anchor")
	_, err := f.authenticator(t, nil).Authenticate(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now})
	assertRefused(t, err, "signature")
}

func TestFederationClientIDQueryRefused(t *testing.T) {
	for _, query := range []string{"?x=1", "?"} {
		t.Run(query, func(t *testing.T) {
			f := newFixture(t)
			f.entityID += query
			transport := &countedTransport{next: f.client.Transport}
			f.client.Transport = transport
			_, err := f.authenticator(t, nil).Authenticate(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now})
			assertRefused(t, err, "query")
			if transport.calls.Load() != 0 {
				t.Fatalf("fetches = %d, want 0", transport.calls.Load())
			}
		})
	}
}

func TestFederationResponseMode(t *testing.T) {
	for _, mode := range []string{"direct_post", "direct_post.jwt", "dc_api", "dc_api.jwt", "fragment", "query", ""} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			f.responseMode = mode
			allowed := mode == "direct_post" || mode == "direct_post.jwt"
			if !allowed {
				f.endpoint = ""
			}
			transport := &countedTransport{next: f.client.Transport}
			f.client.Transport = transport
			_, err := f.authenticator(t, nil).Authenticate(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now})
			if allowed {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			assertRefused(t, err, "response_mode")
			if !strings.Contains(err.Error(), `"`+mode+`"`) || transport.calls.Load() != 0 {
				t.Fatalf("error = %v, fetches = %d, want named mode refusal before fetch", err, transport.calls.Load())
			}
		})
	}
}

func TestVerifierTrustMetadataPolicy(t *testing.T) {
	f := newFixture(t)
	f.metadata["redirect_uris"] = []string{f.endpoint, "https://attacker.example/response"}
	f.policy = map[string]any{
		"openid_relying_party": map[string]any{"redirect_uris": map[string]any{"value": []string{f.endpoint}}},
		"federation_entity":    map[string]any{"organization_name": map[string]any{"value": "Verified Organization"}},
	}
	f.publish(t, []string{f.anchorID})
	a := f.authenticator(t, nil)
	r := f.request(t, f.requestKey, nil)
	got, err := a.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now})
	if err != nil || len(got.Identity) != 2 || got.Identity[1].Value != "Verified Organization" {
		t.Fatalf("policy identity = %+v, %v", got.Identity, err)
	}
	f.endpoint = "https://attacker.example/response"
	r = f.request(t, f.requestKey, nil)
	_, err = a.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now})
	assertRefused(t, err, "response_uri")
}

func TestVerifierSignatureUsesMetadataKeys(t *testing.T) {
	for _, test := range []string{"valid", "entity key", "wrong signature", "encryption key", "wrong kid", "no kid", "wrong alg", "private key", "no keys", "tampered signed header", "unknown header"} {
		t.Run(test, func(t *testing.T) {
			f := newFixture(t)
			r := f.request(t, f.requestKey, nil)
			switch test {
			case "entity key":
				r = f.request(t, f.entity, nil)
			case "wrong signature":
				r.Signature[0] ^= 1
			case "no kid":
				f.requestKeyID = ""
				f.metadata["jwks"] = json.RawMessage(jwks(t, f.requestKey, ""))
				r = f.request(t, f.requestKey, nil)
			case "encryption key", "wrong kid", "wrong alg", "private key":
				k := jose.JSONWebKey{Key: f.requestKey.Public(), KeyID: "request", Use: "sig", Algorithm: "ES256"}
				switch test {
				case "encryption key":
					k.Use = "enc"
				case "wrong kid":
					k.KeyID = "other"
				case "wrong alg":
					k.Algorithm = "ES384"
				case "private key":
					k.Key = f.requestKey
				}
				f.metadata["jwks"] = json.RawMessage(encode(t, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k}}))
			case "no keys":
				delete(f.metadata, "jwks")
			case "tampered signed header":
				_, payload, _ := strings.Cut(string(r.SigningInput), ".")
				r.SigningInput = []byte(base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"request"}`)) + "." + payload)
			case "unknown header":
				r = f.request(t, f.requestKey, map[jose.HeaderKey]any{"extension": "ignored"})
			}
			f.publish(t, []string{f.anchorID})
			_, err := f.authenticator(t, nil).Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now})
			if test == "valid" || test == "unknown header" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				assertRefused(t, err, "")
				if test == "tampered signed header" && !errors.Is(err, jws.ErrSignature) {
					t.Fatalf("tampered header: %v", err)
				}
			}
		})
	}
}

func TestFederationHostRefusedBeforeFetch(t *testing.T) {
	for _, test := range []string{"Verifier host", "authority hint", "key host"} {
		t.Run(test, func(t *testing.T) {
			f := newFixture(t)
			transport := &countedTransport{next: f.client.Transport}
			f.client.Transport = transport
			host, err := url.Parse(f.entityID)
			if err != nil {
				t.Fatal(err)
			}
			allow := func(name string) bool { return name == host.Hostname() }
			wantCalls := int32(0)
			switch test {
			case "Verifier host":
				allow = func(string) bool { return false }
			case "authority hint":
				f.publish(t, []string{"https://private.example/anchor"})
				wantCalls = 1
			case "key host":
				delete(f.metadata, "jwks")
				f.metadata["jwks_uri"] = "https://private.example/keys"
				f.publish(t, []string{f.anchorID})
				wantCalls = 3
			}
			_, err = f.authenticator(t, allow).Authenticate(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now})
			assertRefused(t, err, "not allowed")
			if transport.calls.Load() != wantCalls {
				t.Fatalf("error = %v, fetches = %d, want %d and host refusal", err, transport.calls.Load(), wantCalls)
			}
		})
	}
}

func TestFederationDiscoversInsteadOfUsingCarriedTrustChain(t *testing.T) {
	for _, carried := range []any{[]string{"invalid"}, "malformed", nil} {
		t.Run(string(encode(t, carried)), func(t *testing.T) {
			f := newFixture(t)
			r := f.request(t, f.requestKey, map[jose.HeaderKey]any{"trust_chain": carried})
			if _, err := f.authenticator(t, nil).Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now}); err != nil {
				t.Fatal(err)
			}
		})
	}
	f := newFixture(t)
	r := f.request(t, f.requestKey, map[jose.HeaderKey]any{"trust_chain": []string{f.leaf, f.superior}})
	delete(f.routes, "/anchor/.well-known/openid-federation")
	_, err := f.authenticator(t, nil).Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now})
	assertRefused(t, err, "404")
}

func TestFederationRootsReadForEveryAuthentication(t *testing.T) {
	f := newFixture(t)
	a := f.authenticator(t, nil)
	r := f.request(t, f.requestKey, nil)
	if _, err := a.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now}); err != nil {
		t.Fatal(err)
	}
	f.roots.roots = []credential.RootOfTrust{{Certificate: []byte("ignored")}}
	_, err := a.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now})
	if !errors.Is(err, wallet.ErrConfig) || !reflect.DeepEqual(f.roots.purposes, []credential.TrustPurpose{credential.TrustPurposeVerifiers, credential.TrustPurposeVerifiers}) {
		t.Fatalf("roots purposes = %v, error = %v", f.roots.purposes, err)
	}
}

func TestFederationMalformedRequestDoesNotReadRoots(t *testing.T) {
	f := newFixture(t)
	f.requestKeyID = ""
	f.roots.err = errors.New("roots unavailable")
	_, err := f.authenticator(t, nil).Authenticate(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now})
	assertRefused(t, err, "kid")
	if len(f.roots.purposes) != 0 {
		t.Fatalf("roots calls = %d, want 0", len(f.roots.purposes))
	}
}

func TestFederationConfigurationAndFetchErrors(t *testing.T) {
	f := newFixture(t)
	for _, options := range []federation.Options{{}, {Client: f.client}, {Roots: f.roots}, {Client: f.client, Roots: (*rootsSource)(nil)}} {
		if _, err := federation.New(options); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("New = %v, want ErrConfig", err)
		}
	}
	f.roots.err = errors.New("root source offline")
	_, err := f.authenticator(t, nil).Authenticate(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now})
	if !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, f.roots.err) {
		t.Fatalf("root error = %v, want unavailable with cause", err)
	}
	f.roots.err = nil
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = f.authenticator(t, nil).Authenticate(ctx, f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now})
	if !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel error = %v, want unavailable with cause", err)
	}
	f.routes["/anchor/fetch"] = response{"", "text/plain", http.StatusServiceUnavailable}
	_, err = f.authenticator(t, nil).Authenticate(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now})
	if !errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, presentation.ErrRefused) || !errors.Is(err, fedchain.ErrFetch) {
		t.Fatalf("discovery 503 = %v, want unavailable with fetch cause", err)
	}
}

func TestVerifierMetadataKeysFromURIs(t *testing.T) {
	for _, test := range []string{"JWKS", "signed JWKS", "wrong signer", "wrong typ", "wrong subject", "expired", "fractional expiry", "null expiry", "string expiry", "wrong media type", "oversized", "redirect", "bad request", "not found", "request timeout", "rate limited", "server error", "dial failure"} {
		t.Run(test, func(t *testing.T) {
			f := newFixture(t)
			delete(f.metadata, "jwks")
			f.metadata["signed_jwks_uri"] = f.anchorID + "/keys"
			claims := map[string]any{"iss": f.entityID, "sub": f.entityID, "keys": []jose.JSONWebKey{{Key: f.requestKey.Public(), KeyID: "request", Use: "sig", Algorithm: "ES256"}}, "exp": fixture.Now.Add(time.Hour).Unix()}
			signer, typ := f.entity, "jwk-set+jwt"
			switch test {
			case "wrong signer":
				signer = f.anchor
			case "wrong typ":
				typ = "entity-statement+jwt"
			case "wrong subject":
				claims["sub"] = f.anchorID
			case "expired":
				claims["exp"] = fixture.Now.Unix()
			case "fractional expiry":
				claims["exp"] = float64(fixture.Now.Unix()) + .5
			case "null expiry":
				claims["exp"] = nil
			case "string expiry":
				claims["exp"] = "999999999999"
			}
			entry := response{sign(t, signer, "entity", typ, claims, nil), "application/jwk-set+jwt", http.StatusOK}
			dialFailure := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("key host unreachable")}
			switch test {
			case "JWKS":
				delete(f.metadata, "signed_jwks_uri")
				f.metadata["jwks_uri"] = f.anchorID + "/keys"
				entry.body, entry.mediaType = string(jwks(t, f.requestKey, "request")), "application/jwk-set+json"
			case "wrong media type":
				entry.mediaType = "text/html"
			case "oversized":
				entry.body = strings.Repeat("x", 128<<10+1)
			case "redirect":
				entry.status = http.StatusFound
			case "bad request":
				entry.status = http.StatusBadRequest
			case "not found":
				entry.status = http.StatusNotFound
			case "request timeout":
				entry.status = http.StatusRequestTimeout
			case "rate limited":
				entry.status = http.StatusTooManyRequests
			case "server error":
				entry.status = http.StatusInternalServerError
			case "dial failure":
				delete(f.metadata, "signed_jwks_uri")
				f.metadata["jwks_uri"] = "https://keys.invalid/keys"
				dialer := &net.Dialer{}
				fixture.As[*http.Transport](f.client.Transport).DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
					if address == "keys.invalid:443" {
						return nil, dialFailure
					}
					return dialer.DialContext(ctx, network, address)
				}
			}
			f.routes["/anchor/keys"] = entry
			f.publish(t, []string{f.anchorID})
			_, metadata, err := f.authenticator(t, nil).AuthenticateMetadata(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now})
			switch test {
			case "JWKS", "signed JWKS", "fractional expiry":
				if err != nil {
					t.Fatal(err)
				}
				var got struct {
					JWKS jose.JSONWebKeySet `json:"jwks"`
				}
				if err := json.Unmarshal(metadata, &got); err != nil {
					t.Fatal(err)
				}
				if len(got.JWKS.Keys) != 1 || !reflect.DeepEqual(got.JWKS.Keys[0].Key, f.requestKey.Public()) {
					t.Fatalf("resolved remote keys = %s", metadata)
				}
			case "request timeout", "rate limited", "server error", "dial failure":
				if !errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, presentation.ErrRefused) {
					t.Fatalf("HTTP %d = %v, want unavailable", entry.status, err)
				}
				if test == "dial failure" && !errors.Is(err, dialFailure) {
					t.Fatalf("error = %v, want dial cause %v", err, dialFailure)
				}
			default:
				assertRefused(t, err, "")
			}
		})
	}
}

func TestSignedJWKSFractionalExpiry(t *testing.T) {
	for _, test := range []struct {
		name    string
		after   time.Duration
		skew    time.Duration
		refused bool
	}{
		{"before", 250 * time.Millisecond, 0, false},
		{"at", 500 * time.Millisecond, 0, true},
		{"after", 750 * time.Millisecond, 0, true},
		{"skew before", time.Second + 500*time.Millisecond - time.Nanosecond, time.Second, false},
		{"skew at", time.Second + 500*time.Millisecond, time.Second, true},
		{"skew after", time.Second + 500*time.Millisecond + time.Nanosecond, time.Second, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFixture(t)
			delete(f.metadata, "jwks")
			f.metadata["signed_jwks_uri"] = f.anchorID + "/keys"
			claims := map[string]any{"iss": f.entityID, "sub": f.entityID, "keys": []jose.JSONWebKey{{Key: f.requestKey.Public(), KeyID: "request", Use: "sig", Algorithm: "ES256"}}, "exp": float64(fixture.Now.Unix()) + .5}
			f.routes["/anchor/keys"] = response{sign(t, f.entity, "entity", "jwk-set+jwt", claims, nil), "application/jwk-set+jwt", http.StatusOK}
			f.publish(t, []string{f.anchorID})
			a, err := federation.New(federation.Options{Roots: f.roots, Client: f.client})
			if err != nil {
				t.Fatal(err)
			}
			_, err = a.Authenticate(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now.Add(test.after), ClockSkew: test.skew})
			if test.refused {
				assertRefused(t, err, "expired")
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestResolvedKeyUses(t *testing.T) {
	for _, source := range []string{"jwks", "jwks_uri", "signed_jwks_uri"} {
		for _, missing := range []string{"none", "signing", "encryption"} {
			t.Run(source+"/"+missing, func(t *testing.T) {
				f := newFixture(t)
				var keys []map[string]any
				if err := json.Unmarshal(encode(t, []jose.JSONWebKey{
					{Key: f.requestKey.Public(), KeyID: "request", Use: "sig", Algorithm: "ES256"},
					{Key: newKey(t).Public(), Use: "enc", Algorithm: "ECDH-ES"},
				}), &keys); err != nil {
					t.Fatal(err)
				}
				if missing == "signing" {
					delete(keys[0], "use")
				} else if missing == "encryption" {
					delete(keys[1], "use")
				}
				set := map[string]any{"keys": keys}
				if source == "jwks" {
					f.metadata["jwks"] = set
				} else {
					delete(f.metadata, "jwks")
					f.metadata[source] = f.anchorID + "/keys"
					entry := response{string(encode(t, set)), "application/jwk-set+json", http.StatusOK}
					if source == "signed_jwks_uri" {
						set["iss"], set["sub"] = f.entityID, f.entityID
						entry = response{sign(t, f.entity, "entity", "jwk-set+jwt", set, nil), "application/jwk-set+jwt", http.StatusOK}
					}
					f.routes["/anchor/keys"] = entry
				}
				f.publish(t, []string{f.anchorID})
				_, metadata, err := f.authenticator(t, nil).AuthenticateMetadata(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now})
				if missing != "none" {
					assertRefused(t, err, "use")
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				var got struct {
					JWKS struct {
						Keys []map[string]any `json:"keys"`
					} `json:"jwks"`
				}
				if err := json.Unmarshal(metadata, &got); err != nil || !reflect.DeepEqual(got.JWKS.Keys, keys) {
					t.Fatalf("resolved keys = %s, %v", metadata, err)
				}
			})
		}
	}
}

func TestSignedJWKSKeyUses(t *testing.T) {
	type declaration struct {
		name       string
		fields     map[string]any
		encryption bool
	}
	declarations := []declaration{
		{"explicit enc", map[string]any{"use": "enc"}, true},
		{"all signing no alg", nil, false},
		{"all signing alg", map[string]any{"alg": "ES256"}, false},
		{"all signing ops", map[string]any{"key_ops": []string{"sign", "verify"}}, false},
		{"unknown extensions", map[string]any{"alg": "ECDH-ES-extension", "key_ops": []string{"encrypt-extension"}}, false},
		{"unknown use", map[string]any{"use": "extension"}, false},
		{"conflicting declarations", map[string]any{"use": "sig", "alg": "RSA-OAEP", "key_ops": []string{"verify"}}, true},
	}
	for _, alg := range []string{
		"RSA1_5", "RSA-OAEP", "RSA-OAEP-256", "A128KW", "A192KW", "A256KW", "dir",
		"ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW",
		"A128GCMKW", "A192GCMKW", "A256GCMKW",
		"PBES2-HS256+A128KW", "PBES2-HS384+A192KW", "PBES2-HS512+A256KW",
		"A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512", "A128GCM", "A192GCM", "A256GCM",
	} {
		declarations = append(declarations, declaration{"alg " + alg, map[string]any{"alg": alg}, true})
	}
	for _, op := range []string{"encrypt", "decrypt", "wrapKey", "unwrapKey", "deriveKey", "deriveBits"} {
		declarations = append(declarations, declaration{"ops " + op, map[string]any{"key_ops": []string{op}}, true})
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range declarations {
		for _, reversed := range []bool{false, true} {
			for _, variant := range []string{"specified", "signing omitted", "signing empty", "signing null", "other omitted", "other empty", "other null", "both omitted", "third omitted"} {
				if declaration.name == "explicit enc" && (strings.HasPrefix(variant, "other") || variant == "both omitted") {
					continue
				}
				t.Run(fmt.Sprintf("%s/reversed=%t/%s", declaration.name, reversed, variant), func(t *testing.T) {
					f := newFixture(t)
					public := newKey(t).Public()
					if strings.Contains(declaration.name, "RSA") {
						public = rsaKey.Public()
					}
					var keys []map[string]any
					if err := json.Unmarshal(encode(t, []jose.JSONWebKey{
						{Key: f.requestKey.Public(), KeyID: "request", Use: "sig", Algorithm: "ES256"},
						{Key: public, Use: "sig"},
					}), &keys); err != nil {
						t.Fatal(err)
					}
					if declaration.encryption {
						keys[1]["use"] = "enc"
					}
					for name, value := range declaration.fields {
						keys[1][name] = value
					}
					index := 0
					if strings.HasPrefix(variant, "other") {
						index = 1
					}
					switch {
					case variant == "both omitted":
						delete(keys[0], "use")
						delete(keys[1], "use")
					case strings.HasSuffix(variant, "omitted"):
						if variant == "third omitted" {
							keys = append(keys, map[string]any{"kty": "unknown", "kid": "unselected"})
						} else {
							delete(keys[index], "use")
						}
					case strings.HasSuffix(variant, "empty"):
						keys[index]["use"] = ""
					case strings.HasSuffix(variant, "null"):
						keys[index]["use"] = nil
					}
					if !declaration.encryption {
						delete(keys[0], "use")
						if declaration.name == "all signing no alg" {
							delete(keys[0], "alg")
						}
						if declaration.name == "all signing ops" {
							keys[0]["key_ops"] = []string{"verify"}
						}
					}
					if reversed {
						keys[0], keys[1] = keys[1], keys[0]
					}
					delete(f.metadata, "jwks")
					f.metadata["signed_jwks_uri"] = f.anchorID + "/keys"
					claims := map[string]any{"iss": f.entityID, "sub": f.entityID, "keys": keys}
					f.routes["/anchor/keys"] = response{sign(t, f.entity, "entity", "jwk-set+jwt", claims, nil), "application/jwk-set+jwt", http.StatusOK}
					f.publish(t, []string{f.anchorID})
					_, metadata, err := f.authenticator(t, nil).AuthenticateMetadata(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now})
					if declaration.encryption && variant != "specified" {
						assertRefused(t, err, "use")
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					var got struct {
						Keys struct {
							Entries []map[string]any `json:"keys"`
						} `json:"jwks"`
					}
					if err := json.Unmarshal(metadata, &got); err != nil || string(encode(t, got.Keys.Entries)) != string(encode(t, keys)) {
						t.Fatalf("resolved keys = %s, %v", metadata, err)
					}
				})
			}
		}
	}
}

func TestSignedJWKSKeyUseTypesAndSignatures(t *testing.T) {
	for _, test := range []struct {
		name, field string
		value       any
	}{
		{"use number", "use", 42},
		{"use bool", "use", true},
		{"use array", "use", []string{"sig"}},
		{"use object", "use", map[string]any{}},
		{"alg number", "alg", 42},
		{"alg null", "alg", nil},
		{"alg array", "alg", []string{"ES256"}},
		{"ops string", "key_ops", "encrypt"},
		{"ops null", "key_ops", nil},
		{"ops number", "key_ops", 42},
		{"ops member number", "key_ops", []any{42}},
		{"ops member null", "key_ops", []any{nil}},
		{"ops later invalid", "key_ops", []any{"encrypt", 42}},
		{"valid", "", nil},
		{"wrapper signature", "", nil},
		{"request signature", "", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFixture(t)
			var keys []map[string]any
			if err := json.Unmarshal(encode(t, []jose.JSONWebKey{
				{Key: f.requestKey.Public(), KeyID: "request", Use: "sig", Algorithm: "ES256"},
				{Key: newKey(t).Public(), Use: "enc", Algorithm: "ECDH-ES"},
			}), &keys); err != nil {
				t.Fatal(err)
			}
			if test.field != "" {
				keys[1][test.field] = test.value
			}
			delete(f.metadata, "jwks")
			f.metadata["signed_jwks_uri"] = f.anchorID + "/keys"
			signer := f.entity
			if test.name == "wrapper signature" {
				signer = f.anchor
			}
			f.routes["/anchor/keys"] = response{sign(t, signer, "entity", "jwk-set+jwt", map[string]any{"iss": f.entityID, "sub": f.entityID, "keys": keys}, nil), "application/jwk-set+jwt", http.StatusOK}
			f.publish(t, []string{f.anchorID})
			request := f.request(t, f.requestKey, nil)
			if test.name == "request signature" {
				request.Signature[0] ^= 1
			}
			_, err := f.authenticator(t, nil).Authenticate(t.Context(), request, credential.VerificationTime{Now: fixture.Now})
			if test.name == "valid" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				assertRefused(t, err, "")
				if test.field != "" && !strings.Contains(err.Error(), "JWK use parameters") {
					t.Fatalf("field type refused elsewhere: %v", err)
				}
				if test.field == "" && !errors.Is(err, jws.ErrSignature) {
					t.Fatalf("lost signature cause: %v", err)
				}
			}
		})
	}
}

func TestFederationResolvedResponseMetadata(t *testing.T) {
	f := newFixture(t)
	leafKey, resolvedKey := newKey(t), newKey(t)
	keys := func(enc *ecdsa.PrivateKey) jose.JSONWebKeySet {
		return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: f.requestKey.Public(), KeyID: "request", Use: "sig", Algorithm: "ES256"},
			{Key: enc.Public(), KeyID: "response", Use: "enc", Algorithm: "ECDH-ES"},
			{Key: f.requestKey.Public(), Use: "sig", Algorithm: "ES256"},
		}}
	}
	f.metadata["jwks"] = keys(leafKey)
	f.metadata["encrypted_response_enc_values_supported"] = []string{"A128GCM"}
	f.metadata["vp_formats_supported"] = map[string]any{"dc+sd-jwt": map[string]any{"kb-jwt_alg_values": []string{"ES384"}}}
	f.policy = map[string]any{"openid_relying_party": map[string]any{
		"jwks": map[string]any{"value": keys(resolvedKey)},
		"encrypted_response_enc_values_supported": map[string]any{"value": []string{"A256GCM"}},
		"vp_formats_supported":                    map[string]any{"value": map[string]any{"dc+sd-jwt": map[string]any{"kb-jwt_alg_values": []string{"ES256"}}}},
	}}
	f.responseMode = "direct_post.jwt"
	f.publish(t, []string{f.anchorID})
	auth, raw, err := f.authenticator(t, nil).AuthenticateMetadata(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: fixture.Now})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		JWKS        jose.JSONWebKeySet             `json:"jwks"`
		Encryptions []string                       `json:"encrypted_response_enc_values_supported"`
		Formats     map[string]map[string][]string `json:"vp_formats_supported"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if auth.Root != f.anchorID || len(got.JWKS.Keys) != 3 || !reflect.DeepEqual(got.JWKS.Keys[1].Key, resolvedKey.Public()) || !reflect.DeepEqual(got.Encryptions, []string{"A256GCM"}) || !reflect.DeepEqual(got.Formats["dc+sd-jwt"]["kb-jwt_alg_values"], []string{"ES256"}) {
		t.Fatalf("resolved authentication = %+v, metadata = %s", auth, raw)
	}
}

func TestEntityStatementClockSkew(t *testing.T) {
	for _, statement := range []string{"leaf", "subordinate", "anchor"} {
		for _, claim := range []string{"exp", "iat"} {
			for _, skew := range []time.Duration{0, time.Second} {
				for _, delta := range []time.Duration{-time.Second, -time.Nanosecond, 0, time.Nanosecond, time.Second} {
					t.Run(fmt.Sprintf("%s/%s/skew=%s/delta=%s", statement, claim, skew, delta), func(t *testing.T) {
						f := newFixture(t)
						now := fixture.Now.Add(500 * time.Millisecond)
						at := now.Add(skew + delta)
						if claim == "exp" {
							at = now.Add(-skew + delta)
						}
						raw, signer, kid, route := f.leaf, f.entity, "entity", "/verifier/.well-known/openid-federation"
						if statement == "subordinate" {
							raw, signer, kid, route = f.superior, f.anchor, "anchor", "/anchor/fetch"
						}
						if statement == "anchor" {
							raw, signer, kid, route = f.anchorEC, f.anchor, "anchor", "/anchor/.well-known/openid-federation"
						}
						payload, err := base64.RawURLEncoding.DecodeString(strings.Split(raw, ".")[1])
						if err != nil {
							t.Fatal(err)
						}
						var claims map[string]json.RawMessage
						if err := json.Unmarshal(payload, &claims); err != nil {
							t.Fatal(err)
						}
						claims[claim] = json.RawMessage(fmt.Sprintf("%d.%09d", at.Unix(), at.Nanosecond()))
						f.routes[route] = response{sign(t, signer, kid, "entity-statement+jwt", claims, nil), "application/entity-statement+jwt", http.StatusOK}
						_, err = f.authenticator(t, nil).Authenticate(t.Context(), f.request(t, f.requestKey, nil), credential.VerificationTime{Now: now, ClockSkew: skew})
						refused := claim == "exp" && delta <= 0 || claim == "iat" && delta > 0
						if refused {
							assertRefused(t, err, "outside "+claim+" validity")
							if !errors.Is(err, fedchain.ErrInvalidChain) {
								t.Fatalf("lost chain cause: %v", err)
							}
						} else if err != nil {
							t.Fatal(err)
						}
					})
				}
			}
		}
	}
}
