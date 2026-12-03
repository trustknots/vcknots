package oid4vci

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"

	"github.com/trustknots/vcknots/wallet/internal/fixture"
)

type authorizationFixture struct {
	*issuanceFixture
	par        *httptest.Server
	parForms   []url.Values
	parStatus  int
	parBody    string
	parNonce   bool
	parDrop    bool
	parHeaders []jose.Header
	parClaims  []map[string]any
}

func newAuthorizationFixture(t *testing.T) *authorizationFixture {
	t.Helper()
	x := &authorizationFixture{issuanceFixture: newIssuanceFixture(t), parStatus: http.StatusCreated, parBody: `{"request_uri":"urn:example:request:123","expires_in":60}`}
	x.client.options.ClientID = "wallet-client"
	x.client.options.RedirectURI = "wallet://callback/credential?tenant=one"
	x.authorization["grant_types_supported"] = []string{authorizationCode}
	x.authorization["authorization_endpoint"] = x.server.URL + "/authorize"
	x.authorization["token_endpoint_auth_methods_supported"] = []string{"none"}
	x.authorization["code_challenge_methods_supported"] = []string{"S256"}
	x.par = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/par" || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("unexpected PAR request: %s %s %s", r.Method, r.URL, r.Header.Get("Content-Type"))
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		x.parForms = append(x.parForms, r.PostForm)
		if x.parDrop {
			panic(http.ErrAbortHandler)
		}
		if proof := r.Header.Get("DPoP"); proof != "" {
			_, header, claims := x.verifyProof(proof)
			x.parHeaders = append(x.parHeaders, header)
			x.parClaims = append(x.parClaims, claims)
			if claims["htu"] != x.par.URL+"/par" || claims["htm"] != "POST" || header.ExtraHeaders["typ"] != "dpop+jwt" {
				t.Errorf("PAR DPoP: %v %v", header, claims)
			}
		}
		if x.parNonce {
			w.Header().Set("DPoP-Nonce", "as-par-nonce")
			if len(x.parForms) == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				if _, err := w.Write([]byte(`{"error":"use_dpop_nonce"}`)); err != nil {
					x.t.Error(err)
				}
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(x.parStatus)
		if _, err := w.Write([]byte(x.parBody)); err != nil && !errors.Is(err, http.ErrBodyNotAllowed) {
			x.t.Error(err)
		}
	}))
	t.Cleanup(x.par.Close)
	return x
}

func (x *authorizationFixture) receiveAuthorization() *Flow {
	x.t.Helper()
	raw, err := marshalMessage(offer{CredentialIssuer: x.server.URL, ConfigurationIDs: []string{"degree"}, Grants: nil})
	if err != nil {
		x.t.Fatal(err)
	}
	f, err := x.client.ReceiveOffer(x.t.Context(), "openid-credential-offer://?"+url.Values{"credential_offer": {string(raw)}}.Encode())
	if err != nil {
		x.t.Fatal(err)
	}
	return f
}

func (x *authorizationFixture) callback(f *Flow) string {
	u, err := url.Parse(x.client.options.RedirectURI)
	if err != nil {
		x.t.Fatal(err)
	}
	q := u.Query()
	q.Set("state", f.authorizationState.State)
	q.Set("iss", x.server.URL)
	q.Set("code", "authorization-code")
	u.RawQuery = q.Encode()
	return u.String()
}

func TestAuthorizationCodeS256Exchange(t *testing.T) {
	x := newAuthorizationFixture(t)
	x.token["expires_in"] = 60
	f := x.receiveAuthorization()
	f.grants[authorizationCode] = offerGrant{IssuerState: "issuer-context"}
	location, err := f.BeginAuthorization(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("client_id") != "wallet-client" || q.Get("redirect_uri") != x.client.options.RedirectURI || q.Get("response_type") != "code" || q.Get("issuer_state") != "issuer-context" || q.Get("state") == "" || q.Get("code_challenge_method") != "S256" || q.Has("code_verifier") {
		t.Fatalf("authorization request: %v", q)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	f, err = x.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.ReceiveAuthorizationResponse(t.Context(), x.callback(f)); err != nil {
		t.Fatal(err)
	}
	if len(x.tokenForms) != 1 {
		t.Fatalf("token calls: %d", len(x.tokenForms))
	}
	form := x.tokenForms[0]
	verifier := form.Get("code_verifier")
	sum := sha256.Sum256([]byte(verifier))
	if len(verifier) < 43 || len(verifier) > 128 || base64.RawURLEncoding.EncodeToString(sum[:]) != q.Get("code_challenge") || form.Get("grant_type") != authorizationCode || form.Get("code") != "authorization-code" || form.Get("client_id") != "wallet-client" || form.Get("redirect_uri") != x.client.options.RedirectURI {
		t.Fatalf("token exchange did not bind PKCE, code and client: %v", form)
	}
	if f.authorizationState != (authorizationState{}) {
		t.Fatal("authorization secrets survived token exchange")
	}
	if f.clientID != "wallet-client" || f.tokenExpiresAt.IsZero() {
		t.Fatal("token state lost")
	}
	if err := f.ReceiveAuthorizationResponse(t.Context(), x.callback(f)); !errors.Is(err, ErrState) || len(x.tokenForms) != 1 {
		t.Fatalf("code replay: %v", err)
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	records, err := x.repo.List(t.Context())
	if err != nil || len(records) != 1 {
		t.Fatalf("issued credentials: %v %v", records, err)
	}
}

func TestAuthorizationResponseBoundary(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		advertised, required bool
		modify               func(*url.URL, url.Values)
		valid                bool
	}{
		{name: "matching issuer", advertised: true, valid: true},
		{name: "missing optional issuer", modify: func(_ *url.URL, q url.Values) { q.Del("iss") }, valid: true},
		{name: "state mismatch", modify: func(_ *url.URL, q url.Values) { q.Set("state", "forged-state") }},
		{name: "state missing", modify: func(_ *url.URL, q url.Values) { q.Del("state") }},
		{name: "state duplicate", modify: func(_ *url.URL, q url.Values) { q.Add("state", q.Get("state")) }},
		{name: "issuer advertised missing", advertised: true, modify: func(_ *url.URL, q url.Values) { q.Del("iss") }},
		{name: "issuer required missing", required: true, modify: func(_ *url.URL, q url.Values) { q.Del("iss") }},
		{name: "issuer mismatch", modify: func(_ *url.URL, q url.Values) { q.Set("iss", "https://attacker.example") }},
		{name: "issuer duplicate", modify: func(_ *url.URL, q url.Values) { q.Add("iss", q.Get("iss")) }},
		{name: "issuer empty", modify: func(_ *url.URL, q url.Values) { q.Set("iss", "") }},
		{name: "code missing", modify: func(_ *url.URL, q url.Values) { q.Del("code") }},
		{name: "code duplicate", modify: func(_ *url.URL, q url.Values) { q.Add("code", "other-code") }},
		{name: "redirect host", modify: func(u *url.URL, _ url.Values) { u.Host = "attacker" }},
		{name: "redirect path", modify: func(u *url.URL, _ url.Values) { u.Path = "/other" }},
		{name: "redirect escaped path", modify: func(u *url.URL, _ url.Values) { u.RawPath = "/%63redential" }},
		{name: "redirect query", modify: func(_ *url.URL, q url.Values) { q.Set("tenant", "other") }},
		{name: "fragment", modify: func(u *url.URL, _ url.Values) { u.Fragment = "fragment" }},
		{name: "malformed query"},
		{name: "forged error", modify: func(_ *url.URL, q url.Values) {
			q.Del("code")
			q.Set("error", "access_denied")
			q.Set("state", "forged")
		}},
		{name: "code and error", modify: func(_ *url.URL, q url.Values) { q.Set("error", "access_denied") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newAuthorizationFixture(t)
			x.authorization["authorization_response_iss_parameter_supported"] = tc.advertised
			x.client.options.RequireAuthorizationResponseIssuer = tc.required
			f := x.receiveAuthorization()
			if _, err := f.BeginAuthorization(t.Context()); err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(x.callback(f))
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			if tc.modify != nil {
				tc.modify(u, q)
			}
			u.RawQuery = q.Encode()
			if tc.name == "malformed query" {
				u.RawQuery += "&bad=%zz"
			}
			err = f.ReceiveAuthorizationResponse(t.Context(), u.String())
			if (err == nil) != tc.valid || len(x.tokenForms) != boolInt(tc.valid) || !tc.valid && (!errors.Is(err, ErrMalformed) || f.stage != authorizing) {
				t.Fatalf("valid=%t err=%v token calls=%d stage=%d", tc.valid, err, len(x.tokenForms), f.stage)
			}
		})
	}
}

func TestAuthorizationErrorAndTokenOutcomes(t *testing.T) {
	for _, kind := range []string{"denied", "token refused", "token lost", "invalid token", "invalid grant", "config before send"} {
		t.Run(kind, func(t *testing.T) {
			x := newAuthorizationFixture(t)
			f := x.receiveAuthorization()
			if _, err := f.BeginAuthorization(t.Context()); err != nil {
				t.Fatal(err)
			}
			callback := x.callback(f)
			wantStage, wantError := ended, ErrRefused
			switch kind {
			case "denied":
				u, err := url.Parse(callback)
				if err != nil {
					t.Fatal(err)
				}
				q := u.Query()
				q.Del("code")
				q.Set("error", "access_denied")
				q.Set("error_description", "user refused")
				u.RawQuery = q.Encode()
				callback = u.String()
			case "token refused":
				x.tokenRefusal = "invalid_grant"
			case "token lost":
				x.tokenDrop = true
				wantStage, wantError = outcomeUnknown, wallet.ErrUnavailable
			case "invalid token":
				wantStage = outcomeUnknown
				x.token["access_token"] = ""
				wantError = ErrMalformed
			case "invalid grant":
				wantStage = outcomeUnknown
				x.token["authorization_details"] = []any{}
				wantError = ErrMalformed
			case "config before send":
				x.client.http.Timeout = 0
				wantStage, wantError = authorizing, wallet.ErrConfig
			}
			err := f.ReceiveAuthorizationResponse(context.Background(), callback)
			if !errors.Is(err, wantError) || f.stage != wantStage || (f.authorizationState != (authorizationState{})) != (wantStage == authorizing) {
				t.Fatalf("error=%v stage=%d", err, f.stage)
			}
			calls := len(x.tokenForms)
			if kind == "denied" && calls != 0 {
				t.Fatal("denied authorization reached token endpoint")
			}
			if kind != "config before send" {
				if err := f.ReceiveAuthorizationResponse(t.Context(), callback); !errors.Is(err, ErrState) || len(x.tokenForms) != calls {
					t.Fatalf("replay after %s: %v", kind, err)
				}
			}
		})
	}
}

func TestWalletInitiatedAuthorization(t *testing.T) {
	for _, scope := range []string{"degree_scope", ""} {
		t.Run(fmt.Sprintf("scope=%q", scope), func(t *testing.T) {
			x := newAuthorizationFixture(t)
			fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["scope"] = scope
			x.metadata["authorization_servers"] = []string{x.server.URL}
			f, err := x.client.BeginIssuance(t.Context(), IssuanceRequest{CredentialIssuer: x.server.URL, ConfigurationIDs: []string{"degree"}})
			if err != nil {
				t.Fatal(err)
			}
			location, err := f.BeginAuthorization(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(location)
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			if scope != "" {
				if q.Get("scope") != scope || q.Has("authorization_details") {
					t.Fatalf("scope request: %v", q)
				}
			} else {
				var details []authorizationDetail
				if err := json.Unmarshal([]byte(q.Get("authorization_details")), &details); err != nil {
					t.Fatal(err)
				}
				expected := []authorizationDetail{{Type: "openid_credential", ConfigurationID: "degree", Locations: []string{x.server.URL}}}
				if !reflect.DeepEqual(details, expected) || q.Has("scope") {
					t.Fatalf("details request: %v %v", details, q)
				}
			}
		})
	}
}

func TestAuthorizationCapabilities(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*authorizationFixture)
		want      error
	}{
		{"S256 only", func(x *authorizationFixture) { x.authorization["code_challenge_methods_supported"] = []string{"plain"} }, errors.ErrUnsupported},
		{"empty methods", func(x *authorizationFixture) { x.authorization["code_challenge_methods_supported"] = []string{} }, errors.ErrUnsupported},
		{"scope required", func(x *authorizationFixture) { x.client.options.RequireScopeAuthorization = true }, ErrMalformed},
		{"client authentication", func(x *authorizationFixture) { x.client.options.RequireClientAuthentication = true }, errors.ErrUnsupported},
		{"client ID", func(x *authorizationFixture) { x.client.options.ClientID = "" }, wallet.ErrConfig},
		{"redirect absent", func(x *authorizationFixture) { x.client.options.RedirectURI = "" }, wallet.ErrConfig},
		{"redirect fragment", func(x *authorizationFixture) { x.client.options.RedirectURI += "#" }, wallet.ErrConfig},
		{"redirect relative", func(x *authorizationFixture) { x.client.options.RedirectURI = "/callback" }, wallet.ErrConfig},
		{"confidential client", func(x *authorizationFixture) {
			x.authorization["token_endpoint_auth_methods_supported"] = []string{"client_secret_basic"}
		}, errors.ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newAuthorizationFixture(t)
			tc.configure(x)
			f := x.receiveAuthorization()
			location, err := f.BeginAuthorization(t.Context())
			if !errors.Is(err, tc.want) || location != "" || len(x.parForms)+len(x.tokenForms) != 0 || f.stage != offered {
				t.Fatalf("location=%s err=%v stage=%d", location, err, f.stage)
			}
		})
	}
}

func TestAuthorizationCheckpointRejectsMissingSecrets(t *testing.T) {
	x := newAuthorizationFixture(t)
	f := x.receiveAuthorization()
	if _, err := f.BeginAuthorization(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"State", "CodeVerifier", "RedirectURI", "ClientID"} {
		t.Run(field, func(t *testing.T) {
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			var cp map[string]any
			if err := json.Unmarshal(raw, &cp); err != nil {
				t.Fatal(err)
			}
			fixture.As[map[string]any](cp["AuthorizationState"])[field] = ""
			raw, err = json.Marshal(cp)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := x.client.Restore(raw); !errors.Is(err, ErrMalformed) {
				t.Fatalf("accepted missing %s: %v", field, err)
			}
		})
	}
}

func TestAuthorizationStatesAreFresh(t *testing.T) {
	x := newAuthorizationFixture(t)
	var previous authorizationState
	for range 2 {
		f := x.receiveAuthorization()
		if _, err := f.BeginAuthorization(t.Context()); err != nil {
			t.Fatal(err)
		}
		a := f.authorizationState
		if a.State == previous.State || a.CodeVerifier == previous.CodeVerifier || len(a.State) < 20 || strings.ContainsAny(a.CodeVerifier, "=+/ ") {
			t.Fatal("authorization secrets reused or invalid")
		}
		previous = a
	}
}

func TestAuthorizationRestartsWithFreshSecrets(t *testing.T) {
	for _, code := range []string{"", "temporarily_unavailable", "server_error", "access_denied"} {
		t.Run(code, func(t *testing.T) {
			x := newAuthorizationFixture(t)
			f := x.receiveAuthorization()
			if _, err := f.BeginAuthorization(t.Context()); err != nil {
				t.Fatal(err)
			}
			before := f.authorizationState
			oldCallback := x.callback(f)
			if code != "" {
				u, err := url.Parse(oldCallback)
				if err != nil {
					t.Fatal(err)
				}
				q := u.Query()
				q.Del("code")
				q.Set("error", code)
				u.RawQuery = q.Encode()
				err = f.ReceiveAuthorizationResponse(t.Context(), u.String())
				if code == "access_denied" {
					if !errors.Is(err, ErrRefused) || errors.Is(err, wallet.ErrUnavailable) || f.stage != ended || f.authorizationState != (authorizationState{}) {
						t.Fatalf("permanent refusal: %v %d", err, f.stage)
					}
					return
				}
				if !errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, ErrRefused) || f.stage != authorizing || f.authorizationState != before {
					t.Fatalf("temporary refusal: %v %d", err, f.stage)
				}
			}
			if _, err := f.BeginAuthorization(t.Context()); err != nil {
				t.Fatal(err)
			}
			after := f.authorizationState
			if before.State == after.State || before.CodeVerifier == after.CodeVerifier {
				t.Fatal("restart reused authorization secrets")
			}
			if err := f.ReceiveAuthorizationResponse(t.Context(), oldCallback); !errors.Is(err, ErrMalformed) || len(x.tokenForms) != 0 {
				t.Fatalf("old callback accepted after restart: %v", err)
			}
			if err := f.ReceiveAuthorizationResponse(t.Context(), x.callback(f)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAuthorizationRestoredClientAuthenticationRequired(t *testing.T) {
	x := newAuthorizationFixture(t)
	f := x.receiveAuthorization()
	if _, err := f.BeginAuthorization(t.Context()); err != nil {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	options := x.client.options
	options.RequireClientAuthentication = true
	strict, err := NewWithIssuances(x.client.issuances, x.client.http, options)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := strict.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.ReceiveAuthorizationResponse(t.Context(), x.callback(restored)); !errors.Is(err, errors.ErrUnsupported) || len(x.tokenForms) != 0 {
		t.Fatalf("required authentication bypass: err=%v token calls=%d", err, len(x.tokenForms))
	}
}

func TestAuthorizationCheckpointSecretsOnlyWhileAuthorizing(t *testing.T) {
	x := newAuthorizationFixture(t)
	f := x.receiveAuthorization()
	if _, err := f.BeginAuthorization(t.Context()); err != nil {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []stage{offered, authorized, outcomeUnknown, ended} {
		var cp map[string]any
		if err := json.Unmarshal(raw, &cp); err != nil {
			t.Fatal(err)
		}
		cp["Stage"] = s
		invalid, err := json.Marshal(cp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.client.Restore(invalid); !errors.Is(err, ErrMalformed) {
			t.Fatalf("secrets restored outside authorizing: stage=%d err=%v", s, err)
		}
	}
}
