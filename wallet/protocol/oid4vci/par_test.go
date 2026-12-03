package oid4vci

import (
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet"
)

func TestPARRequiredNeverFallsBack(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		required, serverRequired, endpoint bool
		status                             int
		body                               string
		valid                              bool
	}{
		{name: "option without endpoint", required: true},
		{name: "server without endpoint", serverRequired: true},
		{name: "pushed", required: true, endpoint: true, status: 201, body: `{"request_uri":"urn:example:request:123","expires_in":60}`, valid: true},
		{name: "optional PAR available", endpoint: true, status: 201, body: `{"request_uri":"urn:example:request:123","expires_in":60}`, valid: true},
		{name: "PAR refused", endpoint: true, status: 400, body: `{"error":"invalid_request"}`},
		{name: "PAR unavailable", endpoint: true, status: 503, body: `{"error":"temporarily_unavailable"}`},
		{name: "status not created", endpoint: true, status: 200, body: `{"request_uri":"urn:example:request:123","expires_in":60}`},
		{name: "no URI", endpoint: true, status: 201, body: `{"expires_in":60}`},
		{name: "relative URI", endpoint: true, status: 201, body: `{"request_uri":"relative","expires_in":60}`},
		{name: "malformed URI", endpoint: true, status: 201, body: `{"request_uri":"https://as.example/%zz","expires_in":60}`},
		{name: "no expiration", endpoint: true, status: 201, body: `{"request_uri":"urn:example:request:123"}`},
		{name: "expired", endpoint: true, status: 201, body: `{"request_uri":"urn:example:request:123","expires_in":0}`},
		{name: "negative expiration", endpoint: true, status: 201, body: `{"request_uri":"urn:example:request:123","expires_in":-1}`},
		{name: "overflow expiration", endpoint: true, status: 201, body: `{"request_uri":"urn:example:request:123","expires_in":9223372036854775807}`},
		{name: "duplicate URI", endpoint: true, status: 201, body: `{"request_uri":"urn:example:one","request_uri":"urn:example:two","expires_in":60}`},
		{name: "malformed body", endpoint: true, status: 201, body: `not json`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newAuthorizationFixture(t)
			x.client.options.RequirePAR = tc.required
			x.authorization["require_pushed_authorization_requests"] = tc.serverRequired
			if tc.endpoint {
				x.authorization["pushed_authorization_request_endpoint"] = x.par.URL + "/par"
			}
			x.parStatus, x.parBody = tc.status, tc.body
			f := x.receiveAuthorization()
			location, err := f.BeginAuthorization(t.Context())
			if (err == nil) != tc.valid || len(x.parForms) != boolInt(tc.endpoint) || len(x.tokenForms) != 0 {
				t.Fatalf("location=%s err=%v PAR=%d", location, err, len(x.parForms))
			}
			if !tc.valid {
				wantStage := offered
				if tc.status == 400 {
					wantStage = ended
				}
				if location != "" || f.stage != wantStage {
					t.Fatalf("plain fallback or changed stage: %s %d", location, f.stage)
				}
				return
			}
			u, err := url.Parse(location)
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			if len(q) != 2 || q.Get("request_uri") != "urn:example:request:123" || q.Get("client_id") != "wallet-client" {
				t.Fatalf("browser request leaks PAR payload: %v", q)
			}
			form := x.parForms[0]
			if form.Get("response_type") != "code" || form.Get("client_id") != "wallet-client" || form.Get("code_challenge_method") != "S256" || form.Get("state") == "" || form.Get("redirect_uri") != x.client.options.RedirectURI || form.Has("code_verifier") || strings.TrimSpace(form.Get("authorization_details")) == "" {
				t.Fatalf("PAR payload: %v", form)
			}
			if err := f.ReceiveAuthorizationResponse(t.Context(), x.callback(f)); err != nil {
				t.Fatal(err)
			}
			if _, err := f.BeginAuthorization(t.Context()); !errors.Is(err, ErrState) || len(x.parForms) != 1 {
				t.Fatalf("PAR replay: %v", err)
			}
		})
	}
}

func TestAuthorizationCodeDPoPChallenge(t *testing.T) {
	x := newAuthorizationFixture(t)
	x.client.options.DPoP = DPoPPolicyRequired
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.token["token_type"] = "DPoP"
	x.tokenNonce = true
	f := x.receiveAuthorization()
	location, err := f.BeginAuthorization(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.ReceiveAuthorizationResponse(t.Context(), x.callback(f)); err != nil {
		t.Fatal(err)
	}
	if len(x.tokenForms) != 2 || len(x.dpopClaims) != 2 || x.dpopClaims[1]["nonce"] != "as-nonce" || x.dpopClaims[0]["jti"] == x.dpopClaims[1]["jti"] || x.tokenForms[0].Encode() != x.tokenForms[1].Encode() {
		t.Fatalf("DPoP challenge lost PKCE or nonce: %v %v", x.tokenForms, x.dpopClaims)
	}
	thumbprint, err := x.dpopHeaders[0].JSONWebKey.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("dpop_jkt") != base64.RawURLEncoding.EncodeToString(thumbprint) {
		t.Fatal("authorization code is not bound to token DPoP key")
	}
}

func TestPARNoRedirect(t *testing.T) {
	x := newAuthorizationFixture(t)
	var redirects int
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirects++
		http.Redirect(w, r, x.server.URL+"/token", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirect.Close)
	x.authorization["pushed_authorization_request_endpoint"] = redirect.URL + "/par"
	f := x.receiveAuthorization()
	location, err := f.BeginAuthorization(t.Context())
	if err == nil || location != "" || redirects != 1 || len(x.tokenForms) != 0 {
		t.Fatalf("redirect followed or fallback: location=%s err=%v redirects=%d", location, err, redirects)
	}
}

func TestPARDPoPKeyAndNonceBindTokenRequest(t *testing.T) {
	x := newAuthorizationFixture(t)
	x.client.options.DPoP = DPoPPolicyRequired
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.authorization["pushed_authorization_request_endpoint"] = x.par.URL + "/par"
	x.token["token_type"] = "DPoP"
	x.parNonce = true
	f := x.receiveAuthorization()
	if _, err := f.BeginAuthorization(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(x.parClaims) != 2 || x.parClaims[1]["nonce"] != "as-par-nonce" || x.parClaims[0]["jti"] == x.parClaims[1]["jti"] {
		t.Fatalf("PAR nonce challenge did not use AS scope: %v", x.parClaims)
	}
	if err := f.ReceiveAuthorizationResponse(t.Context(), x.callback(f)); err != nil {
		t.Fatal(err)
	}
	if len(x.dpopClaims) != 1 || x.dpopClaims[0]["nonce"] != "as-par-nonce" || !reflect.DeepEqual(x.parHeaders[0].JSONWebKey, x.dpopHeaders[0].JSONWebKey) {
		t.Fatalf("token request lost PAR key or nonce: %v", x.dpopClaims)
	}
}

func TestPARRetryPreservesAuthorization(t *testing.T) {
	for _, pending := range []bool{false, true} {
		for _, failure := range []string{"503", "lost response"} {
			t.Run(fmt.Sprintf("pending=%t/%s", pending, failure), func(t *testing.T) {
				x := newAuthorizationFixture(t)
				x.authorization["pushed_authorization_request_endpoint"] = x.par.URL + "/par"
				f := x.receiveAuthorization()
				if pending {
					if _, err := f.BeginAuthorization(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				beforeStage, beforeAuth, beforeCalls := f.stage, f.authorizationState, len(x.parForms)
				x.parDrop = failure == "lost response"
				if failure == "503" {
					x.parStatus, x.parBody = 503, `{"error":"temporarily_unavailable"}`
				}
				if _, err := f.BeginAuthorization(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || f.stage != beforeStage || f.authorizationState != beforeAuth {
					t.Fatalf("PAR failure lost resumable state: err=%v stage=%d", err, f.stage)
				}
				x.parDrop, x.parStatus, x.parBody = false, 201, `{"request_uri":"urn:example:retry","expires_in":60}`
				location, err := f.BeginAuthorization(t.Context())
				if err != nil || location == "" || f.stage != authorizing || len(x.parForms) != beforeCalls+2 {
					t.Fatalf("PAR retry: location=%s err=%v calls=%d", location, err, len(x.parForms))
				}
				if f.authorizationState.State == beforeAuth.State || f.authorizationState.CodeVerifier == beforeAuth.CodeVerifier {
					t.Fatal("successful retry reused authorization secrets")
				}
				if err := f.ReceiveAuthorizationResponse(t.Context(), x.callback(f)); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}
