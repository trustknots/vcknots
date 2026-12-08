package oid4vp

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

type refusingPresentations struct {
	PresentationOperations
	cause error
}

func (p refusingPresentations) CheckVerifierAllowed(presentation.Request) error {
	return p.cause
}

func TestReceiveUsesInjectedPresentationOperations(t *testing.T) {
	cause := errors.New("verifier denied by the application")
	authenticator := &recordingAuthenticator{prefix: presentation.PrefixRedirectURI}
	client, err := NewWithPresentations(refusingPresentations{cause: cause}, requestOptions(authenticator))
	if err != nil {
		t.Fatal(err)
	}
	values := requestValues("redirect_uri:https://verifier.example/cb", "direct_post")
	exchange, err := client.ReceiveRequest(t.Context(), invocation(values))
	if exchange != nil || !errors.Is(err, cause) {
		t.Fatalf("injected policy refusal was lost: %v, %v", exchange, err)
	}
}

type recordingAuthenticator struct {
	prefix             presentation.Prefix
	prefixReads        int
	requests           []SignedRequest
	verification       []credential.VerificationTime
	identity           []presentation.IdentityClaim
	metadata           json.RawMessage
	metadataByClientID map[string]json.RawMessage
	err                error
}

func (a *recordingAuthenticator) Prefix() presentation.Prefix {
	a.prefixReads++
	return a.prefix
}

func (a *recordingAuthenticator) Authenticate(_ context.Context, s SignedRequest, verification credential.VerificationTime) (presentation.Authentication, error) {
	a.requests = append(a.requests, s)
	a.verification = append(a.verification, verification)
	return presentation.Authentication{Prefix: a.prefix, ClientID: s.ClientID, Identity: a.identity}, a.err
}

func (a *recordingAuthenticator) AuthenticateMetadata(ctx context.Context, s SignedRequest, verification credential.VerificationTime) (presentation.Authentication, json.RawMessage, error) {
	auth, err := a.Authenticate(ctx, s, verification)
	if metadata, ok := a.metadataByClientID[s.ClientID]; ok {
		return auth, metadata, err
	}
	return auth, a.metadata, err
}

func testRequestClient(t *testing.T, httpClient *http.Client, options Options) *Client {
	t.Helper()
	options.HTTPClient = httpClient
	c, err := newRequestClient(nil, options)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func requestOptions(a ...VerifierAuthenticator) Options {
	return Options{HTTPClient: &http.Client{}, Authenticators: a, Now: func() time.Time { return fixture.Now }}
}

func requestValues(clientID, mode string) url.Values {
	v := url.Values{"client_id": {clientID}, "response_type": {"vp_token"}, "response_mode": {mode}, "nonce": {"nonce"}, "state": {"state"}, "dcql_query": {`{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["urn:example:identity"]}}]}`}}
	endpoint := "https://verifier.example/cb"
	if value, ok := strings.CutPrefix(clientID, "redirect_uri:"); ok {
		endpoint = value
	}
	if mode == "fragment" {
		v.Set("redirect_uri", endpoint)
	} else {
		v.Set("response_uri", endpoint)
	}
	return v
}

func invocation(values url.Values) string { return "openid4vp://present?" + values.Encode() }

func requestClaims(values url.Values) map[string]any {
	claims := map[string]any{"aud": "https://self-issued.me/v2", "exp": fixture.Now.Add(time.Hour).Unix()}
	for k, v := range values {
		switch k {
		case "dcql_query", "client_metadata", "transaction_data", "verifier_info":
			claims[k] = json.RawMessage(v[0])
		default:
			claims[k] = v[0]
		}
	}
	return claims
}

func signedObject(t *testing.T, claims map[string]any, typ string) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signer := fixture.Key(t, jose.EdDSA)
	compact, err := jws.Sign(jose.EdDSA, map[string]any{"typ": typ}, payload, func(input []byte) ([]byte, error) { return signer.Sign(rand.Reader, input, crypto.Hash(0)) })
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

func objectInvocation(clientID, compact string) string {
	return invocation(url.Values{"client_id": {clientID}, "request": {compact}})
}

func TestRequestRouting(t *testing.T) {
	prefixes := []presentation.Prefix{presentation.PrefixRedirectURI, presentation.PrefixX509SANDNS, presentation.PrefixX509Hash, presentation.PrefixDecentralizedIdentifier, presentation.PrefixVerifierAttestation, presentation.PrefixOpenIDFederation}
	for _, prefix := range prefixes {
		t.Run(string(prefix), func(t *testing.T) {
			a := &recordingAuthenticator{prefix: prefix}
			id := string(prefix) + ":verifier"
			if prefix == presentation.PrefixRedirectURI {
				id = "redirect_uri:https://verifier.example/cb"
			}
			values := requestValues(id, "direct_post")
			input, compact := invocation(values), ""
			if prefix != presentation.PrefixRedirectURI {
				compact = signedObject(t, requestClaims(values), "oauth-authz-req+jwt")
				input = objectInvocation(id, compact)
			}
			r, err := testRequestClient(t, &http.Client{}, requestOptions(a)).receiveRequest(t.Context(), requestInput{Invocation: input})
			if err != nil {
				t.Fatal(err)
			}
			if len(a.requests) != 1 || a.requests[0].ClientID != id || a.requests[0].ResponseURI != "https://verifier.example/cb" {
				t.Fatalf("routed request = %+v", a.requests)
			}
			if r.Request.VerifierID() != id || len(r.Request.Verifier.Authentications) != 1 {
				t.Fatalf("verifier = %+v", r.Request.Verifier)
			}
			if compact != "" {
				s := a.requests[0]
				if !ed25519.Verify(fixture.As[ed25519.PublicKey](fixture.Key(t, jose.EdDSA).Public()), s.SigningInput, s.Signature) {
					t.Fatal("authenticator did not receive the original signing input and signature")
				}
				protected, err := s.ProtectedHeader()
				if err != nil {
					t.Fatal(err)
				}
				var header map[string]any
				if err := json.Unmarshal(protected, &header); err != nil {
					t.Fatal(err)
				}
				if header["alg"] != "EdDSA" || header["typ"] != "oauth-authz-req+jwt" {
					t.Fatalf("header = %v", header)
				}
			}
			before := len(a.requests)
			if _, err := testRequestClient(t, &http.Client{}, requestOptions(a)).authenticate(t.Context(), r.SignedRequests, nil); err != nil || len(a.requests) != before+1 {
				t.Fatalf("stored request reauthentication: %v", err)
			}
		})
	}
	for _, id := range []string{"origin:https://verifier.example", "bare-client", "unknown:verifier", "x509_hash:verifier", "x509_hash:"} {
		t.Run(id, func(t *testing.T) {
			a := &recordingAuthenticator{prefix: presentation.PrefixRedirectURI}
			_, err := testRequestClient(t, &http.Client{}, requestOptions(a)).receiveRequest(t.Context(), requestInput{Invocation: invocation(requestValues(id, "direct_post"))})
			if !errors.Is(err, presentation.ErrPrefix) || len(a.requests) != 0 {
				t.Fatalf("unregistered client_id accepted or authenticated: %v", err)
			}
		})
	}
}

func TestUnsignedRequestNeedsRedirectURIPrefix(t *testing.T) {
	clientIDs := []string{"", "x509_san_dns:verifier.example", "x509_hash:aGFzaA", "decentralized_identifier:did:example:123", "verifier_attestation:verifier.example", "openid_federation:https://verifier.example"}
	for _, extra := range []string{"", "openid"} {
		for _, id := range clientIDs {
			t.Run(id+extra, func(t *testing.T) {
				var hits atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
				t.Cleanup(server.Close)
				values := requestValues(id, "direct_post")
				values.Set("response_uri", server.URL+"/collect")
				if extra != "" {
					values.Set("scope", extra)
				}
				var authenticators []VerifierAuthenticator
				for _, p := range []presentation.Prefix{presentation.PrefixRedirectURI, presentation.PrefixX509SANDNS, presentation.PrefixX509Hash, presentation.PrefixDecentralizedIdentifier, presentation.PrefixVerifierAttestation, presentation.PrefixOpenIDFederation} {
					authenticators = append(authenticators, &recordingAuthenticator{prefix: p})
				}
				o := requestOptions(authenticators...)
				o.AllowHTTP = true
				_, err := testRequestClient(t, server.Client(), o).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
				if !errors.Is(err, presentation.ErrRefused) || hits.Load() != 0 {
					t.Fatalf("unsigned client_id %q: err=%v hits=%d", id, err, hits.Load())
				}
			})
		}
	}
}

func TestAuthenticationFailureRevealsNoVerifier(t *testing.T) {
	id := "x509_hash:verifier"
	cause := fmt.Errorf("%w: test signature refusal", presentation.ErrRefused)
	a := &recordingAuthenticator{prefix: presentation.PrefixX509Hash, err: cause, identity: []presentation.IdentityClaim{{Attribute: "organization", Value: "untrusted", Source: presentation.SourceCertificate}}}
	r, err := testRequestClient(t, &http.Client{}, requestOptions(a)).receiveRequest(t.Context(), requestInput{Invocation: objectInvocation(id, signedObject(t, requestClaims(requestValues(id, "direct_post")), "oauth-authz-req+jwt"))})
	if !errors.Is(err, cause) || len(r.Request.Verifier.Authentications) != 0 || len(a.requests) != 1 {
		t.Fatalf("failed authentication returned a verifier: %+v %v", r, err)
	}
}

func TestVerifierIdentityAuthenticatedOnly(t *testing.T) {
	id := "x509_hash:verifier"
	values := requestValues(id, "direct_post")
	values.Set("client_metadata", `{"client_name":"injected name","logo_uri":"https://evil.example/logo","vp_formats_supported":{"dc+sd-jwt":{}}}`)
	values.Set("verifier_info", `[{"format":"jwt","data":"unchecked attestation"}]`)
	identity := []presentation.IdentityClaim{{Attribute: "organization", Value: "certificate organization", Source: presentation.SourceCertificate}, {Attribute: "entity_id", Value: "https://federation.example", Source: presentation.SourceFederation}, {Attribute: "organization", Value: "verified attestation", Source: presentation.SourceVerifierInfo}}
	a := &recordingAuthenticator{prefix: presentation.PrefixX509Hash, identity: identity}
	r, err := testRequestClient(t, &http.Client{}, requestOptions(a)).receiveRequest(t.Context(), requestInput{Invocation: objectInvocation(id, signedObject(t, requestClaims(values), "oauth-authz-req+jwt"))})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Request.Verifier.Identity(); !reflect.DeepEqual(got, identity) {
		t.Fatalf("identity contains unchecked claims: %+v", got)
	}
	unsigned := requestValues("redirect_uri:https://verifier.example/cb", "direct_post")
	unsigned.Set("client_metadata", values.Get("client_metadata"))
	unsigned.Set("verifier_info", values.Get("verifier_info"))
	r, err = testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: invocation(unsigned)})
	if err != nil || len(r.Request.Verifier.Identity()) != 0 {
		t.Fatalf("unsigned metadata became identity: %+v %v", r.Request.Verifier, err)
	}
}

func TestReceiveSchemeAgnostic(t *testing.T) {
	values := requestValues("redirect_uri:https://verifier.example/cb", "direct_post")
	for _, scheme := range []string{"openid4vp", "haip-vp", "https"} {
		t.Run(scheme, func(t *testing.T) {
			r, err := testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: scheme + "://present?" + values.Encode()})
			if err != nil || r.ResponseURI != "https://verifier.example/cb" {
				t.Fatalf("scheme %s: %+v %v", scheme, r, err)
			}
		})
	}
}

func TestDraftWireRefused(t *testing.T) {
	for _, name := range []string{"presentation_definition", "presentation_definition_uri", "client_id_scheme"} {
		for _, signed := range []bool{false, true} {
			t.Run(fmt.Sprint(name, signed), func(t *testing.T) {
				id := "redirect_uri:https://verifier.example/cb"
				if signed {
					id = "x509_hash:verifier"
				}
				values := requestValues(id, "direct_post")
				values.Set(name, "draft")
				input := invocation(values)
				prefix := presentation.PrefixRedirectURI
				if signed {
					input = objectInvocation(id, signedObject(t, requestClaims(values), "oauth-authz-req+jwt"))
					prefix = presentation.PrefixX509Hash
				}
				_, err := testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: prefix})).receiveRequest(t.Context(), requestInput{Invocation: input})
				if !errors.Is(err, presentation.ErrMalformed) || !strings.Contains(err.Error(), "draft parameter") {
					t.Fatalf("draft wire %s: %v", name, err)
				}
			})
		}
	}
}

func TestRequestObjectRefusals(t *testing.T) {
	id := "x509_hash:verifier"
	tests := []struct {
		name    string
		mutate  func(map[string]any)
		typ     string
		options func(*Options)
		want    error
		details []string
	}{
		{"wrong audience", func(c map[string]any) { c["aud"] = "https://another-wallet.example" }, "oauth-authz-req+jwt", nil, presentation.ErrUnauthenticated, nil},
		{"missing audience", func(c map[string]any) { delete(c, "aud") }, "oauth-authz-req+jwt", nil, presentation.ErrUnauthenticated, nil},
		{"expired", func(c map[string]any) { c["exp"] = fixture.Now.Unix() }, "oauth-authz-req+jwt", nil, presentation.ErrUnauthenticated, nil},
		{"not yet valid", func(c map[string]any) { c["nbf"] = fixture.Now.Add(time.Second).Unix() }, "oauth-authz-req+jwt", nil, presentation.ErrUnauthenticated, nil},
		{"future issued", func(c map[string]any) { c["iat"] = fixture.Now.Add(time.Second).Unix() }, "oauth-authz-req+jwt", nil, presentation.ErrUnauthenticated, nil},
		{"wrong date type", func(c map[string]any) { c["exp"] = "tomorrow" }, "oauth-authz-req+jwt", nil, presentation.ErrMalformed, []string{"exp", "must be a NumericDate", "malformed NumericDate"}},
		{"huge exponent", func(c map[string]any) { c["exp"] = json.Number("1e1025") }, "oauth-authz-req+jwt", nil, presentation.ErrMalformed, nil},
		{"wrong type", nil, "JWT", nil, presentation.ErrMalformed, nil},
		{"nested request", func(c map[string]any) { c["request"] = "nested" }, "oauth-authz-req+jwt", nil, presentation.ErrMalformed, nil},
		{"mismatched client", func(c map[string]any) { c["client_id"] = "x509_hash:other" }, "oauth-authz-req+jwt", nil, presentation.ErrMalformed, nil},
		{"algorithm refused", nil, "oauth-authz-req+jwt", func(o *Options) { o.SigningAlgorithms = []string{"ES256"} }, presentation.ErrMalformed, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			claims := requestClaims(requestValues(id, "direct_post"))
			if tc.mutate != nil {
				tc.mutate(claims)
			}
			a := &recordingAuthenticator{prefix: presentation.PrefixX509Hash}
			o := requestOptions(a)
			if tc.options != nil {
				tc.options(&o)
			}
			_, err := testRequestClient(t, &http.Client{}, o).receiveRequest(t.Context(), requestInput{Invocation: objectInvocation(id, signedObject(t, claims, tc.typ))})
			if !errors.Is(err, tc.want) || errors.Is(err, wallet.ErrConfig) || len(a.requests) != 0 {
				t.Fatalf("want %v before authentication, got %v calls=%d", tc.want, err, len(a.requests))
			}
			for _, detail := range tc.details {
				if count := strings.Count(err.Error(), detail); count != 1 {
					t.Fatalf("error = %q; want %q once, got %d occurrences", err, detail, count)
				}
			}
			for _, pkg := range []string{"presentation:", "oid4vp:"} {
				if count := strings.Count(err.Error(), pkg); count != 1 {
					t.Fatalf("error = %q; want %q once, got %d occurrences", err, pkg, count)
				}
			}
		})
	}
	claims := requestClaims(requestValues(id, "direct_post"))
	claims["aud"] = []string{"https://another-wallet.example", "https://custom-wallet.example"}
	claims["iss"] = map[string]any{"ignored": true}
	o := requestOptions(&recordingAuthenticator{prefix: presentation.PrefixX509Hash})
	o.WalletAudience = []string{"https://custom-wallet.example"}
	if _, err := testRequestClient(t, &http.Client{}, o).receiveRequest(t.Context(), requestInput{Invocation: objectInvocation(id, signedObject(t, claims, "oauth-authz-req+jwt"))}); err != nil {
		t.Fatal(err)
	}
}

func TestRequestObjectClockSkew(t *testing.T) {
	for _, claim := range []string{"exp", "nbf", "iat"} {
		for _, delta := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
			t.Run(fmt.Sprintf("%s/%s", claim, delta), func(t *testing.T) {
				id := "x509_hash:verifier"
				at := fixture.Now.Add(time.Second + delta)
				if claim == "exp" {
					at = fixture.Now.Add(-time.Second + delta)
				}
				claims := requestClaims(requestValues(id, "direct_post"))
				claims[claim] = json.RawMessage(fmt.Sprintf("%d.%09d", at.Unix(), at.Nanosecond()))
				o := requestOptions(&recordingAuthenticator{prefix: presentation.PrefixX509Hash})
				o.ClockSkew = time.Second
				_, err := testRequestClient(t, &http.Client{}, o).receiveRequest(t.Context(), requestInput{Invocation: objectInvocation(id, signedObject(t, claims, "oauth-authz-req+jwt"))})
				refused := claim == "exp" && delta <= 0 || claim != "exp" && delta > 0
				if refused {
					if !errors.Is(err, presentation.ErrUnauthenticated) || !strings.Contains(err.Error(), claim+" validity") {
						t.Fatalf("receive = %v; want %s validity refusal", err, claim)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestRequestObjectIgnoresOuterResponseParameters(t *testing.T) {
	id := "x509_hash:verifier"
	compact := signedObject(t, requestClaims(requestValues(id, "direct_post")), "oauth-authz-req+jwt")
	var hits atomic.Int32
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
		if _, err := io.WriteString(w, compact); err != nil {
			t.Error(err)
		}
	}))
	client.Timeout = time.Second
	for _, reference := range []bool{false, true} {
		values := url.Values{"client_id": {id}, "response_mode": {"fragment"}, "redirect_uri": {"javascript:ignored"}}
		if reference {
			values.Set("request_uri", server.URL)
		} else {
			values.Set("request", compact)
		}
		a := &recordingAuthenticator{prefix: presentation.PrefixX509Hash}
		r, err := testRequestClient(t, client, requestOptions(a)).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
		if err != nil || r.ResponseMode != "direct_post" || r.ResponseURI != "https://verifier.example/cb" || len(a.requests) != 1 {
			t.Fatalf("outer response parameters overrode request object: %+v %v", r, err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("request_uri fetches=%d, want 1", hits.Load())
	}
}

func TestRedirectURIRequestObjectRefusedBeforeFetch(t *testing.T) {
	var hits atomic.Int32
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	client.Timeout = time.Second
	id := "redirect_uri:https://verifier.example/cb"
	for _, parameter := range []string{"request", "request_uri"} {
		values := url.Values{"client_id": {id}, parameter: {server.URL}}
		a := &recordingAuthenticator{prefix: presentation.PrefixRedirectURI}
		_, err := testRequestClient(t, client, requestOptions(a)).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
		if !errors.Is(err, presentation.ErrUnauthenticated) || len(a.requests) != 0 || hits.Load() != 0 {
			t.Fatalf("redirect_uri object authenticated or fetched: %v calls=%d hits=%d", err, len(a.requests), hits.Load())
		}
	}
}

func TestRequestURIRefusesTrailingLineBreak(t *testing.T) {
	id := "x509_hash:verifier"
	compact := signedObject(t, requestClaims(requestValues(id, "direct_post")), "oauth-authz-req+jwt")
	for _, suffix := range []string{"", "\n"} {
		t.Run(fmt.Sprintf("suffix=%q", suffix), func(t *testing.T) {
			server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
				if _, err := io.WriteString(w, compact+suffix); err != nil {
					t.Error(err)
				}
			}))
			client.Timeout = time.Second
			a := &recordingAuthenticator{prefix: presentation.PrefixX509Hash}
			_, err := testRequestClient(t, client, requestOptions(a)).receiveRequest(t.Context(), requestInput{Invocation: invocation(url.Values{"client_id": {id}, "request_uri": {server.URL}})})
			if suffix != "" {
				if !errors.Is(err, presentation.ErrMalformed) || !errors.Is(err, jws.ErrMalformed) || len(a.requests) != 0 {
					t.Fatalf("request_uri line break: %v, calls=%d", err, len(a.requests))
				}
				return
			}
			if err != nil || len(a.requests) != 1 || !ed25519.Verify(fixture.As[ed25519.PublicKey](fixture.Key(t, jose.EdDSA).Public()), a.requests[0].SigningInput, a.requests[0].Signature) {
				t.Fatalf("valid request_uri: %v, calls=%d", err, len(a.requests))
			}
		})
	}
}

func TestResponseURIRequiresAbsoluteHTTPS(t *testing.T) {
	for _, endpoint := range []string{"http://verifier.example/cb", "javascript:alert(1)", "/relative/cb"} {
		for _, signed := range []bool{false, true} {
			t.Run(fmt.Sprint(endpoint, signed), func(t *testing.T) {
				id, prefix := "redirect_uri:https://verifier.example/cb", presentation.PrefixRedirectURI
				if signed {
					id, prefix = "x509_hash:verifier", presentation.PrefixX509Hash
				}
				values := requestValues(id, "direct_post")
				values.Set("response_uri", endpoint)
				input := invocation(values)
				if signed {
					input = objectInvocation(id, signedObject(t, requestClaims(values), "oauth-authz-req+jwt"))
				}
				a := &recordingAuthenticator{prefix: prefix}
				_, err := testRequestClient(t, &http.Client{}, requestOptions(a)).receiveRequest(t.Context(), requestInput{Invocation: input})
				if !errors.Is(err, presentation.ErrMalformed) || len(a.requests) != 0 {
					t.Fatalf("invalid response_uri authenticated: %v calls=%d", err, len(a.requests))
				}
			})
		}
	}
}

func TestRequestURIMethodAndBounds(t *testing.T) {
	id := "x509_hash:verifier"
	for _, method := range []string{"", "get", "post", "GET", "POST", "Get", "delete"} {
		t.Run(method, func(t *testing.T) {
			var hits atomic.Int32
			server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				want := http.MethodGet
				if method == "post" {
					want = http.MethodPost
				}
				if r.Method != want {
					t.Errorf("HTTP method=%s want=%s", r.Method, want)
				}
				claims := requestClaims(requestValues(id, "direct_post"))
				if method == "post" {
					if err := r.ParseForm(); err != nil {
						t.Error(err)
					}
					if r.Form.Get("wallet_nonce") == "" {
						t.Error("missing POST wallet_nonce")
					}
					claims["wallet_nonce"] = r.Form.Get("wallet_nonce")
				}
				w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
				if _, err := io.WriteString(w, signedObject(t, claims, "oauth-authz-req+jwt")); err != nil {
					t.Error(err)
				}
			}))
			client.Timeout = time.Second
			values := url.Values{"client_id": {id}, "request_uri": {server.URL}}
			if method != "" {
				values.Set("request_uri_method", method)
			}
			_, err := testRequestClient(t, client, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixX509Hash})).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
			if method == "" || method == "get" || method == "post" {
				if err != nil || hits.Load() != 1 {
					t.Fatalf("valid method: %v hits=%d", err, hits.Load())
				}
			} else if !errors.Is(err, presentation.ErrMalformed) || hits.Load() != 0 {
				t.Fatalf("case-sensitive method: %v hits=%d", err, hits.Load())
			}
		})
	}
	for _, size := range []int{requestObjectLimit, requestObjectLimit + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
				io.WriteString(w, strings.Repeat("x", size)) //nolint:errcheck // The client can close the connection when the size limit is reached.
			}))
			client.Timeout = time.Second
			_, err := testRequestClient(t, client, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixX509Hash})).receiveRequest(t.Context(), requestInput{Invocation: invocation(url.Values{"client_id": {id}, "request_uri": {server.URL}})})
			if !errors.Is(err, presentation.ErrRefused) || errors.Is(err, httpfetch.ErrBodyTooLarge) != (size > requestObjectLimit) {
				t.Fatalf("size %d: %v", size, err)
			}
		})
	}
}

func TestHTTPResponseEndpointRefusedBeforeFetch(t *testing.T) {
	for _, mode := range []string{"direct_post", "direct_post.jwt", "fragment"} {
		t.Run(mode, func(t *testing.T) {
			var hits atomic.Int32
			server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
			client.Timeout = time.Second
			for _, reference := range []bool{false, true} {
				values := requestValues("redirect_uri:http://verifier.example/cb", mode)
				if reference {
					values.Set("request_uri", server.URL)
				}
				_, err := testRequestClient(t, client, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
				if !errors.Is(err, presentation.ErrMalformed) || hits.Load() != 0 {
					t.Fatalf("mode %s fetched or accepted HTTP: %v hits=%d", mode, err, hits.Load())
				}
			}
		})
	}
}

func TestRequestUnsupportedFeatures(t *testing.T) {
	for _, mode := range []string{"query", "form_post", "direct_post.unknown", "dc_api", "dc_api.jwt"} {
		values := requestValues("redirect_uri:https://verifier.example/cb", mode)
		_, err := testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("mode %s: %v", mode, err)
		}
	}
}

func TestRequestClientRejectsInvalidConfiguration(t *testing.T) {
	a := &recordingAuthenticator{prefix: presentation.PrefixX509Hash}
	var nilAuthenticator *recordingAuthenticator
	for _, o := range []Options{{Authenticators: []VerifierAuthenticator{nil}}, {Authenticators: []VerifierAuthenticator{nilAuthenticator}}, {Authenticators: []VerifierAuthenticator{a, a}}, {Authenticators: []VerifierAuthenticator{&recordingAuthenticator{prefix: presentation.PrefixOrigin}}}, {ClockSkew: -time.Second}, {SigningAlgorithms: []string{"none"}}, {WalletAudience: []string{""}}} {
		o.HTTPClient = &http.Client{}
		if _, err := newRequestClient(nil, o); !errors.Is(err, wallet.ErrConfig) || errors.Is(err, presentation.ErrRefused) {
			t.Fatalf("configuration: %v", err)
		}
	}
	if _, err := newRequestClient(nil, Options{}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("nil client: %v", err)
	}
}

func TestResponseEndpointPresenceAndHTTPOption(t *testing.T) {
	for _, mode := range []string{"direct_post", "direct_post.jwt"} {
		for _, scheme := range []string{"http", "https"} {
			t.Run(mode+scheme, func(t *testing.T) {
				id := "redirect_uri:" + scheme + "://verifier.example/cb"
				values := requestValues(id, mode)
				if mode == "direct_post.jwt" {
					raw, err := json.Marshal(map[string]any{"jwks": map[string]any{"keys": []any{encryptionJWK(t, "ECDH-ES", "a")}}})
					if err != nil {
						t.Fatal(err)
					}
					values.Set("client_metadata", string(raw))
				}
				o := requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})
				o.AllowHTTP = scheme == "http"
				for _, omitted := range []bool{false, true} {
					if omitted {
						values.Del("response_uri")
						values.Del("redirect_uri")
					}
					r, err := testRequestClient(t, &http.Client{}, o).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
					if err != nil || r.SignedRequests[0].ResponseURI != scheme+"://verifier.example/cb" {
						t.Fatalf("endpoint omitted=%v: %+v %v", omitted, r, err)
					}
				}
				values.Set("response_uri", "")
				if _, err := testRequestClient(t, &http.Client{}, o).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)}); !errors.Is(err, presentation.ErrMalformed) {
					t.Fatalf("explicit empty endpoint: %v", err)
				}
			})
		}
	}
}

func TestRequestParameterRefusals(t *testing.T) {
	for _, row := range []struct {
		change        func(url.Values)
		authenticated bool
	}{
		{func(v url.Values) { v.Set("scope", "openid") }, true},
		{func(v url.Values) { v.Set("redirect_uri", "https://verifier.example/cb") }, true},
		{func(v url.Values) { v.Set("response_type", "id_token") }, true},
		{func(v url.Values) { v.Del("nonce") }, true},
		{func(v url.Values) { v.Add("nonce", "another") }, false},
		{func(v url.Values) { v.Set("request_uri_method", "get") }, false},
		{func(v url.Values) { v.Set("response_uri", "https://user:password@verifier.example/cb") }, false},
		{func(v url.Values) { v.Set("response_uri", "https://verifier.example/cb#fragment") }, false},
	} {
		values := requestValues("redirect_uri:https://verifier.example/cb", "direct_post")
		row.change(values)
		a := &recordingAuthenticator{prefix: presentation.PrefixRedirectURI}
		r, err := testRequestClient(t, &http.Client{}, requestOptions(a)).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
		if !errors.Is(err, presentation.ErrMalformed) || (len(a.requests) == 1) != row.authenticated || (len(r.Request.Verifier.Authentications) == 1) != row.authenticated {
			t.Fatalf("parameter refusal: %v, calls=%d, verifier=%+v", err, len(a.requests), r.Request.Verifier)
		}
	}
}

func TestMalformedQueryUTF8Refused(t *testing.T) {
	values := requestValues("redirect_uri:https://verifier.example/cb", "direct_post")
	values.Set("nonce", string([]byte{0xff}))
	_, err := testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
	if !errors.Is(err, presentation.ErrRefused) || !errors.Is(err, presentation.ErrMalformed) {
		t.Fatalf("malformed query is not classified as a refusal: %v", err)
	}
}

func TestRequestURIPostNonceMustMatch(t *testing.T) {
	for _, echo := range []string{"missing", "wrong"} {
		t.Run(echo, func(t *testing.T) {
			id := "x509_hash:verifier"
			a := &recordingAuthenticator{prefix: presentation.PrefixX509Hash}
			server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Error(err)
				}
				if r.Form.Get("wallet_nonce") == "" {
					t.Error("POST omitted wallet_nonce")
				}
				claims := requestClaims(requestValues(id, "direct_post"))
				if echo == "wrong" {
					claims["wallet_nonce"] = "different nonce"
				}
				w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
				if _, err := io.WriteString(w, signedObject(t, claims, "oauth-authz-req+jwt")); err != nil {
					t.Error(err)
				}
			}))
			client.Timeout = time.Second
			values := url.Values{"client_id": {id}, "request_uri": {server.URL}, "request_uri_method": {"post"}}
			r, err := testRequestClient(t, client, requestOptions(a)).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
			if !errors.Is(err, presentation.ErrUnauthenticated) || len(a.requests) != 1 || len(r.Request.Verifier.Authentications) != 0 {
				t.Fatalf("unchecked wallet_nonce returned a verifier: %+v %v", r, err)
			}
		})
	}
}

func TestProtectedHeader(t *testing.T) {
	for _, tt := range []struct {
		name, input, want string
		malformed         bool
	}{
		{name: "valid", input: "eyJhbGciOiJFZERTQSJ9.e30", want: `{"alg":"EdDSA"}`},
		{name: "absent", malformed: true},
		{name: "no separator", input: "e30", malformed: true},
		{name: "empty first segment", input: ".e30", malformed: true},
		{name: "invalid base64", input: "!.e30", malformed: true},
		{name: "non-canonical base64", input: "e31.e30", malformed: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := SignedRequest{SigningInput: []byte(tt.input)}
			header, err := r.ProtectedHeader()
			if tt.malformed {
				if !errors.Is(err, presentation.ErrMalformed) || !errors.Is(err, presentation.ErrRefused) {
					t.Fatalf("ProtectedHeader = %s, %v; want malformed refusal", header, err)
				}
			} else if err != nil || string(header) != tt.want {
				t.Fatalf("ProtectedHeader = %s, %v; want %s", header, err, tt.want)
			}
		})
	}
}

func TestFederationRequestMetadata(t *testing.T) {
	resolvedKey := jose.JSONWebKey{Key: fixture.Key(t, jose.ES256).Public(), KeyID: "response", Algorithm: "ECDH-ES", Use: "enc"}
	claimedKey := resolvedKey
	claimedKey.Key = fixture.Key(t, jose.ES384).Public()
	metadata := func(k any, enc, alg string) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"jwks": map[string]any{"keys": []any{k}},
			"encrypted_response_enc_values_supported": []string{enc},
			"vp_formats_supported":                    map[string]any{"dc+sd-jwt": map[string]any{"kb-jwt_alg_values": []string{alg}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	resolved := metadata(resolvedKey, "A256GCM", "ES256")
	claimed := metadata(claimedKey, "A128GCM", "ES384")
	for _, name := range []string{"different key", "malformed client metadata", "absent client metadata", "no resolved key", "resolved formats", "other prefix", "authentication failed"} {
		t.Run(name, func(t *testing.T) {
			a := &recordingAuthenticator{prefix: presentation.PrefixOpenIDFederation, metadata: resolved}
			mode := "direct_post.jwt"
			if name == "other prefix" {
				a.prefix = presentation.PrefixX509Hash
			}
			if name == "resolved formats" {
				mode = "direct_post"
			}
			values := requestValues(string(a.prefix)+":verifier", mode)
			values.Set("client_metadata", string(claimed))
			switch name {
			case "malformed client metadata":
				values.Set("client_metadata", `"ignored"`)
			case "absent client metadata":
				values.Del("client_metadata")
			case "no resolved key":
				a.metadata = json.RawMessage(`{}`)
			case "authentication failed":
				a.err = errors.New("federation trust refused")
			}
			r, err := testRequestClient(t, &http.Client{}, requestOptions(a)).receiveRequest(t.Context(), requestInput{Invocation: objectInvocation(values.Get("client_id"), signedObject(t, requestClaims(values), "oauth-authz-req+jwt"))})
			switch name {
			case "no resolved key":
				if !errors.Is(err, presentation.ErrRefused) || !strings.Contains(err.Error(), "no usable response encryption key") {
					t.Fatalf("missing resolved key: %v", err)
				}
				return
			case "authentication failed":
				if !errors.Is(err, a.err) || r.Encryption != nil {
					t.Fatalf("authentication failure: %+v, %v", r, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if r.SignedRequests[0].ResponseMode != mode {
				t.Fatalf("retained response mode = %q, want %q", r.SignedRequests[0].ResponseMode, mode)
			}
			wantKey, wantEnc, wantAlg := resolvedKey, jose.A256GCM, "ES256"
			if name == "other prefix" {
				wantKey, wantEnc, wantAlg = claimedKey, jose.A128GCM, "ES384"
			}
			if !reflect.DeepEqual(r.Request.Algorithms["dc+sd-jwt"], []string{wantAlg}) {
				t.Fatalf("algorithms = %v, want %s", r.Request.Algorithms, wantAlg)
			}
			if mode == "direct_post" {
				return
			}
			if r.Encryption == nil || !reflect.DeepEqual(r.Encryption.Key.Key, wantKey.Key) || r.Encryption.Encryption != wantEnc {
				t.Fatalf("encryption = %+v, want resolved key and %s", r.Encryption, wantEnc)
			}
		})
	}
}

func TestFederationSignaturesRequireIdenticalMetadata(t *testing.T) {
	for _, second := range []string{`{}`, `{ }`} {
		t.Run(second, func(t *testing.T) {
			a := &recordingAuthenticator{prefix: presentation.PrefixOpenIDFederation, metadataByClientID: map[string]json.RawMessage{
				"openid_federation:first":  json.RawMessage(`{}`),
				"openid_federation:second": json.RawMessage(second),
			}}
			var signatures []SignedRequest
			for _, id := range []string{"openid_federation:first", "openid_federation:second"} {
				values := requestValues(id, "direct_post")
				s, _, err := parseRequestObject(signedObject(t, requestClaims(values), "oauth-authz-req+jwt"), requestOptions(a), false)
				if err != nil {
					t.Fatal(err)
				}
				s.ClientID = id
				signatures = append(signatures, s)
			}
			_, err := testRequestClient(t, &http.Client{}, requestOptions(a)).authenticate(t.Context(), signatures, nil)
			if second == `{}` {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, presentation.ErrRefused) || !strings.Contains(err.Error(), "different metadata") {
				t.Fatalf("different metadata: %v", err)
			}
		})
	}
}

func TestResponseMetadataEncryptionCandidates(t *testing.T) {
	good := encryptionJWK(t, "ECDH-ES", "response")
	for _, tc := range []struct {
		name    string
		other   any
		refused bool
		cause   error
	}{
		{"kidless signing key", jose.JSONWebKey{Key: fixture.Key(t, jose.ES256).Public(), Use: "sig", Algorithm: "ES256"}, false, nil},
		{"signing key shares kid", jose.JSONWebKey{Key: fixture.Key(t, jose.ES256).Public(), Use: "sig", Algorithm: "ES256", KeyID: "response"}, false, nil},
		{"X25519", map[string]any{"kty": "OKP", "crv": "X25519", "alg": "ECDH-ES"}, false, nil},
		{"unsupported type", map[string]any{"kty": "unknown", "alg": "ECDH-ES"}, false, nil},
		{"unsupported algorithm", map[string]any{"kty": "EC", "alg": "unknown"}, false, nil},
		{"weak RSA", map[string]any{"kty": "RSA", "n": "AQ", "e": "AQAB", "alg": "ECDH-ES"}, false, nil},
		{"invalid EC candidate", map[string]any{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "kid": "invalid", "alg": "ECDH-ES"}, true, nil},
		{"unsupported EC curve", map[string]any{"kty": "EC", "crv": "P-256K", "kid": "invalid", "alg": "ECDH-ES"}, true, key.ErrKeyType},
		{"duplicate candidate kid", good, true, nil},
	} {
		for _, prefix := range []presentation.Prefix{presentation.PrefixOpenIDFederation, presentation.PrefixRedirectURI} {
			for _, mode := range []string{"direct_post", "direct_post.jwt"} {
				t.Run(tc.name+"/"+string(prefix)+"/"+mode, func(t *testing.T) {
					raw, err := json.Marshal(map[string]any{"jwks": map[string]any{"keys": []any{tc.other, good}}})
					if err != nil {
						t.Fatal(err)
					}
					a := &recordingAuthenticator{prefix: prefix, metadata: raw}
					id := string(prefix) + ":verifier"
					if prefix == presentation.PrefixRedirectURI {
						id = "redirect_uri:https://verifier.example/cb"
					}
					values := requestValues(id, mode)
					input := ""
					if prefix == presentation.PrefixOpenIDFederation {
						input = objectInvocation(id, signedObject(t, requestClaims(values), "oauth-authz-req+jwt"))
					} else {
						values.Set("client_metadata", string(raw))
						input = invocation(values)
					}
					r, err := testRequestClient(t, &http.Client{}, requestOptions(a)).receiveRequest(t.Context(), requestInput{Invocation: input})
					if tc.refused {
						if !errors.Is(err, presentation.ErrRefused) || errors.Is(err, presentation.ErrMalformed) != (prefix == presentation.PrefixRedirectURI) || tc.cause != nil && !errors.Is(err, tc.cause) {
							t.Fatalf("candidate refusal = %v", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if mode == "direct_post.jwt" && (r.Encryption == nil || r.Encryption.Key.KeyID != "response") {
						t.Fatalf("encryption = %+v", r.Encryption)
					}
				})
			}
		}
	}
}

func TestReceiveVerificationTime(t *testing.T) {
	for _, prefix := range []presentation.Prefix{presentation.PrefixRedirectURI, presentation.PrefixX509Hash, presentation.PrefixX509SANDNS, presentation.PrefixDecentralizedIdentifier, presentation.PrefixVerifierAttestation, presentation.PrefixOpenIDFederation} {
		t.Run(string(prefix), func(t *testing.T) {
			a := &recordingAuthenticator{prefix: prefix, metadata: json.RawMessage(`{}`)}
			id := string(prefix) + ":verifier"
			if prefix == presentation.PrefixRedirectURI {
				id = "redirect_uri:https://verifier.example/response"
			}
			values := requestValues(id, "direct_post")
			call := invocation(values)
			if prefix != presentation.PrefixRedirectURI {
				call = objectInvocation(id, signedObject(t, requestClaims(values), "oauth-authz-req+jwt"))
			}
			reads := 0
			o := Options{Authenticators: []VerifierAuthenticator{a}, ClockSkew: time.Second, Now: func() time.Time { reads++; return fixture.Now.Add(time.Duration(reads-1) * time.Hour) }}
			if _, err := testRequestClient(t, &http.Client{}, o).receiveRequest(t.Context(), requestInput{Invocation: call}); err != nil {
				t.Fatal(err)
			}
			if len(a.verification) != 1 || !a.verification[0].Now.Equal(fixture.Now) || a.verification[0].ClockSkew != time.Second {
				t.Fatalf("clock reads=%d, verification=%+v", reads, a.verification)
			}
		})
	}
}

func TestAuthenticateDCAPISignatureCandidates(t *testing.T) {
	const goodID = "x509_hash:verified"
	const otherID = "openid_federation:other"
	signer := fixture.Key(t, jose.EdDSA)
	candidate := func(id string) SignedRequest {
		t.Helper()
		header := map[string]any{"typ": "oauth-authz-req+jwt", "client_id": id}
		if id == otherID {
			header["verifier_info"] = []map[string]string{{"format": "test-format", "data": "other-party"}}
		}
		compact, err := jws.Sign(jose.EdDSA, header, []byte(`{}`), func(input []byte) ([]byte, error) {
			return signer.Sign(rand.Reader, input, crypto.Hash(0))
		})
		if err != nil {
			t.Fatal(err)
		}
		s, _, err := parseRequestObject(compact, Options{}, true)
		if err != nil {
			t.Fatal(err)
		}
		s.ClientID, s.Origin = id, "https://verifier.example"
		return s
	}
	good, other := candidate(goodID), candidate(otherID)
	input := json.RawMessage(`{"name":"request"}`)
	for _, tc := range []struct {
		name                 string
		signatures           []SignedRequest
		candidateError, want error
	}{
		{"refused first", []SignedRequest{other, good}, presentation.ErrRefused, nil},
		{"refused last", []SignedRequest{good, other}, presentation.ErrRefused, nil},
		{"none authenticated", []SignedRequest{other}, presentation.ErrRefused, presentation.ErrUnauthenticated},
		{"failed signature", []SignedRequest{other}, errors.Join(presentation.ErrRefused, jws.ErrSignature), ErrVerifierSignature},
		{"failed signature beside a verified signer", []SignedRequest{other, good}, errors.Join(presentation.ErrRefused, jws.ErrSignature), nil},
		{"provider unavailable", []SignedRequest{good, other}, wallet.ErrUnavailable, wallet.ErrUnavailable},
		{"provider misconfigured", []SignedRequest{good, other}, errors.Join(presentation.ErrRefused, wallet.ErrConfig), wallet.ErrConfig},
		{"malformed candidate", []SignedRequest{good, other}, presentation.ErrMalformed, presentation.ErrMalformed},
		{"incomplete trust decision", []SignedRequest{good, other}, errors.Join(presentation.ErrRefused, wallet.ErrUnavailable), wallet.ErrUnavailable},
		{"canceled trust decision", []SignedRequest{good, other}, errors.Join(presentation.ErrRefused, context.Canceled), context.Canceled},
		{"timed out trust decision", []SignedRequest{good, other}, errors.Join(presentation.ErrRefused, context.DeadlineExceeded), context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verified := &recordingAuthenticator{prefix: presentation.PrefixX509Hash, identity: []presentation.IdentityClaim{
				{Attribute: "organization", Value: "authenticated", Source: presentation.SourceCertificate},
			}}
			alternate := &recordingAuthenticator{
				prefix: presentation.PrefixOpenIDFederation, metadata: json.RawMessage(`{"name":"other"}`), err: tc.candidateError,
				identity: []presentation.IdentityClaim{{Attribute: "organization", Value: "other", Source: presentation.SourceVerifierInfo}},
			}
			options := requestOptions(verified, alternate)
			options.AcceptAnyDCAPISignature = true
			got, err := testRequestClient(t, &http.Client{}, options).authenticate(t.Context(), tc.signatures, input)
			if tc.want != nil {
				if !errors.Is(err, tc.want) || len(got.verifier.Authentications) != 0 || len(got.signatures) != 0 || got.metadata.raw != nil {
					t.Fatalf("failed authentication returned %+v, %v", got, err)
				}
				return
			}
			if err != nil || len(got.verifier.Authentications) != 1 || got.verifier.Authentications[0].ClientID != goodID ||
				len(got.signatures) != 1 || got.signatures[0].ClientID != goodID || !reflect.DeepEqual(got.verifier.Identity(), verified.identity) ||
				got.metadata.fromChain || string(got.metadata.raw) != string(input) {
				t.Fatalf("candidate selection returned %+v, %v", got, err)
			}
		})
	}
}

func TestAuthenticateSingleClock(t *testing.T) {
	a := &recordingAuthenticator{prefix: presentation.PrefixX509Hash}
	var signatures []SignedRequest
	for _, id := range []string{"x509_hash:first", "x509_hash:second"} {
		compact := signedObject(t, requestClaims(requestValues(id, "direct_post")), "oauth-authz-req+jwt")
		s, _, err := parseRequestObject(compact, requestOptions(a), false)
		if err != nil {
			t.Fatal(err)
		}
		s.ClientID = id
		signatures = append(signatures, s)
	}
	reads := 0
	o := Options{Authenticators: []VerifierAuthenticator{a}, ClockSkew: time.Second, Now: func() time.Time { reads++; return fixture.Now.Add(time.Duration(reads-1) * time.Hour) }}
	if _, err := testRequestClient(t, &http.Client{}, o).authenticate(t.Context(), signatures, nil); err != nil {
		t.Fatal(err)
	}
	if len(a.verification) != 2 {
		t.Fatalf("reads=%d verification=%+v", reads, a.verification)
	}
	for _, v := range a.verification {
		if !v.Now.Equal(fixture.Now) || v.ClockSkew != time.Second {
			t.Fatalf("verification=%+v", v)
		}
	}
}

func TestReceiveInvalidVerificationTime(t *testing.T) {
	a := &recordingAuthenticator{prefix: presentation.PrefixRedirectURI}
	o := requestOptions(a)
	o.Now = func() time.Time { return time.Time{} }
	call := invocation(requestValues("redirect_uri:https://verifier.example/response", "direct_post"))
	_, err := testRequestClient(t, &http.Client{}, o).receiveRequest(t.Context(), requestInput{Invocation: call})
	if !errors.Is(err, wallet.ErrConfig) || errors.Is(err, presentation.ErrUnauthenticated) {
		t.Fatalf("receive = %v; want ErrConfig without ErrUnauthenticated", err)
	}
	if len(a.verification) != 0 {
		t.Fatalf("authenticator received invalid verification time: %+v", a.verification)
	}
}

func TestAuthenticatorRegistrationProperty(t *testing.T) {
	prefixes := []presentation.Prefix{
		presentation.PrefixRedirectURI, presentation.PrefixX509SANDNS, presentation.PrefixX509Hash,
		presentation.PrefixDecentralizedIdentifier, presentation.PrefixVerifierAttestation, presentation.PrefixOpenIDFederation,
	}
	rapid.Check(t, func(t *rapid.T) {
		order := rapid.SliceOfNDistinct(rapid.SampledFrom(prefixes), 1, len(prefixes), func(p presentation.Prefix) presentation.Prefix { return p }).Draw(t, "prefixes")
		authenticators := make([]VerifierAuthenticator, 0, len(order))
		for _, prefix := range order {
			authenticators = append(authenticators, &recordingAuthenticator{prefix: prefix})
		}
		c, err := newRequestClient(nil, requestOptions(authenticators...))
		if err != nil {
			t.Fatal(err)
		}
		for i, prefix := range order {
			if got := c.authenticators[prefix]; got != authenticators[i] {
				t.Fatalf("lookup for %s returned %v", prefix, got)
			}
		}
		duplicate := authenticators[rapid.IntRange(0, len(authenticators)-1).Draw(t, "duplicate")]
		if _, err := newRequestClient(nil, requestOptions(append(authenticators, duplicate)...)); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("duplicate authenticator = %v, want ErrConfig", err)
		}
	})
}

func TestReceiveUsesConstructedAuthenticatorRegistry(t *testing.T) {
	a := &recordingAuthenticator{prefix: presentation.PrefixRedirectURI}
	o := requestOptions(a)
	c := testRequestClient(t, &http.Client{}, o)
	o.Authenticators[0] = nil

	call := invocation(requestValues("redirect_uri:https://verifier.example/response", "direct_post"))
	for range 2 {
		if _, err := c.receiveRequest(t.Context(), requestInput{Invocation: call}); err != nil {
			t.Fatal(err)
		}
	}
	if a.prefixReads != 1 || len(a.requests) != 2 {
		t.Fatalf("prefix reads = %d, authentications = %d; want 1, 2", a.prefixReads, len(a.requests))
	}
}

func TestFederationRequiresMetadataAuthenticator(t *testing.T) {
	auth := struct{ VerifierAuthenticator }{&recordingAuthenticator{prefix: presentation.PrefixOpenIDFederation}}
	client, err := NewWithPresentations(refusingPresentations{}, requestOptions(auth))
	if client != nil || !errors.Is(err, wallet.ErrConfig) || errors.Is(err, presentation.ErrRefused) {
		t.Fatalf("federation authenticator without metadata: client=%v err=%v", client, err)
	}
}

func TestConstructorNilPorts(t *testing.T) {
	w, err := wallet.New(wallet.Options{Repository: mem.New(), PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(w, Options{HTTPClient: &http.Client{}}); err != nil {
		t.Fatalf("absent optional authenticators: %v", err)
	}
	if _, err := New(w, Options{HTTPClient: &http.Client{}, ClockSkew: -time.Nanosecond}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("negative clock skew: %v, want ErrConfig", err)
	}
	for _, auth := range []VerifierAuthenticator{nil, (*recordingAuthenticator)(nil)} {
		if _, err := New(w, Options{HTTPClient: &http.Client{}, Authenticators: []VerifierAuthenticator{auth}}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("nil authenticator: %v, want ErrConfig", err)
		}
	}
	if _, err := New(w, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixX509Hash})); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyNumericDateVerificationTime(t *testing.T) {
	for _, tc := range []struct {
		name string
		time credential.VerificationTime
		want error
	}{
		{"missing instant", credential.VerificationTime{}, wallet.ErrConfig},
		{"negative skew", credential.VerificationTime{Now: fixture.Now, ClockSkew: -time.Nanosecond}, wallet.ErrConfig},
		{"zero skew", credential.VerificationTime{Now: fixture.Now}, nil},
		{"positive skew", credential.VerificationTime{Now: fixture.Now, ClockSkew: time.Second}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(strconv.FormatInt(fixture.Now.Add(time.Hour).Unix(), 10))
			if err := VerifyNumericDate(raw, "exp", tc.time); !errors.Is(err, tc.want) {
				t.Fatalf("VerifyNumericDate = %v; want %v", err, tc.want)
			}
		})
	}
}

func TestDCQLWireValues(t *testing.T) {
	values := requestValues("redirect_uri:https://verifier.example/cb", "direct_post")
	values.Set("dcql_query", `{"extension":"ignored","credentials":[{"id":"sd","format":"dc+sd-jwt","meta":{"vct_values":["type-a","type-b"]},"claims":[{"id":"c","path":["people",0,null,"age"],"values":[9007199254740993,true,"value"]}],"claim_sets":[["c"]],"trusted_authorities":[{"type":"aki","values":["authority"]}]},{"id":"vc","format":"jwt_vc_json","meta":{"type_values":[["VerifiableCredential","Identity"],["Other"]]},"require_cryptographic_holder_binding":false,"multiple":true},{"id":"mdoc","format":"mso_mdoc","meta":{"doctype_value":"org.iso.18013.5.1.mDL"}}],"credential_sets":[{"options":[["sd","mdoc"],["vc"]]},{"options":[["vc"]],"required":false}]}`)
	r, err := testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
	if err != nil {
		t.Fatal(err)
	}
	q := r.Request.Query
	if !q.Credentials[0].RequireKeyBinding || q.Credentials[1].RequireKeyBinding || !q.Credentials[2].RequireKeyBinding || !q.Credentials[1].Multiple {
		t.Fatalf("holder binding/multiple defaults: %+v", q.Credentials)
	}
	if !q.CredentialSets[0].Required || q.CredentialSets[1].Required {
		t.Fatalf("credential set defaults: %+v", q.CredentialSets)
	}
	wantMeta := []map[string][][]string{{"vct_values": {{"type-a"}, {"type-b"}}}, {"type_values": {{"VerifiableCredential", "Identity"}, {"Other"}}}, {"doctype_value": {{"org.iso.18013.5.1.mDL"}}}}
	for i, c := range q.Credentials {
		if !reflect.DeepEqual(c.Meta, wantMeta[i]) {
			t.Fatalf("meta[%d]=%v", i, c.Meta)
		}
	}
	claim := q.Credentials[0].Claims[0]
	if !reflect.DeepEqual([]any(claim.Path), []any{"people", 0, nil, "age"}) || !reflect.DeepEqual(claim.Values, []any{json.Number("9007199254740993"), true, "value"}) {
		t.Fatalf("claim = %+v", claim)
	}
	if !reflect.DeepEqual(q.Credentials[0].ClaimSets, [][]string{{"c"}}) || q.Credentials[0].TrustedAuthorities[0].Values[0] != "authority" {
		t.Fatalf("claim/authority constraints = %+v", q.Credentials[0])
	}
}

func TestDCQLMalformedWireRefused(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{"credentials":[]}`, `{"credentials":[],"credentials":[]}`, `{"credentials":[{"id":"a","format":"dc+sd-jwt","require_cryptographic_holder_binding":null}]}`, `{"credentials":[{"id":"a","format":"dc+sd-jwt","multiple":"true"}]}`, `{"credentials":[{"id":"a","format":"dc+sd-jwt","claims":[{"path":[1.5]}]}]}`} {
		values := requestValues("redirect_uri:https://verifier.example/cb", "direct_post")
		values.Set("dcql_query", raw)
		if _, err := testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)}); !errors.Is(err, presentation.ErrMalformed) {
			t.Fatalf("query %s: %v", raw, err)
		}
	}
}
