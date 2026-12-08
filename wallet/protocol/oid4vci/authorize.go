package oid4vci

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/wire"
)

type authorizationState struct {
	State        string
	CodeVerifier string
	RedirectURI  string
	ClientID     string
}

// IssuanceRequest identifies the credentials for a Wallet-initiated issuance.
type IssuanceRequest struct {
	CredentialIssuer string
	ConfigurationIDs []string
}

// BeginIssuance fetches metadata and returns an authorization-code Flow for the requested configurations.
func (c *Client) BeginIssuance(ctx context.Context, r IssuanceRequest) (*Flow, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c.receiveOffer(ctx, offer{CredentialIssuer: r.CredentialIssuer, ConfigurationIDs: r.ConfigurationIDs}, nil)
}

// BeginAuthorization starts or restarts S256 authorization, pushing the request when PAR is available or required.
func (f *Flow) BeginAuthorization(ctx context.Context) (string, error) {
	if err := f.requireStep(authorizationURL); err != nil {
		return "", err
	}
	if err := f.client.validate(); err != nil {
		return "", err
	}
	// The returned URL sends the user to the Authorization Server.
	if err := f.gate.checkBeforeEffect(ctx); err != nil {
		return "", err
	}
	o := f.client.options
	if o.RedirectURI == "" {
		return "", fmt.Errorf("%w: oid4vci: redirect URI is required", wallet.ErrConfig)
	}
	if err := validateRedirectURI(o.RedirectURI); err != nil {
		return "", fmt.Errorf("%w: oid4vci: redirect URI: %w", wallet.ErrConfig, err)
	}
	if err := f.client.verifyURL(f.authorization.AuthorizationEndpoint, false); err != nil {
		return "", err
	}
	if f.authorization.ChallengeMethods != nil && !slices.Contains(f.authorization.ChallengeMethods, "S256") {
		return "", fmt.Errorf("%w: S256 is not supported", errors.ErrUnsupported)
	}
	if err := f.validateClientAuthentication(ctx); err != nil {
		return "", err
	}
	if f.attestation != nil {
		o.ClientID = f.attestation.ClientID
	}
	if o.ClientID == "" {
		return "", fmt.Errorf("%w: client ID is required", wallet.ErrConfig)
	}
	if methods := f.authorization.AuthMethods; f.attestation == nil && f.registration == nil && (methods == nil || !slices.Contains(methods, "none")) {
		return "", fmt.Errorf("%w: no usable token endpoint authentication method", errors.ErrUnsupported)
	}
	if f.authorization.PAREndpoint == "" && (o.RequirePAR || f.authorization.RequirePAR) {
		return "", fmt.Errorf("%w: PAR is required but no endpoint is advertised", ErrMalformed)
	}
	form, err := f.authorizationParameters()
	if err != nil {
		return "", err
	}
	f.requestContext = tokenRequestContext{Known: true, AuthorizationDetailsUsed: form.Has("authorization_details")}
	for _, scope := range strings.Fields(form.Get("scope")) {
		for _, config := range f.view.Configurations {
			if f.metadata.Configurations[config.ID].Scope == scope {
				f.requestContext.ScopeConfigurations = append(f.requestContext.ScopeConfigurations, configurationScope{ConfigurationID: config.ID, Scope: scope})
			}
		}
	}
	slices.SortFunc(f.requestContext.ScopeConfigurations, func(a, b configurationScope) int {
		return strings.Compare(a.ConfigurationID+"\x00"+a.Scope, b.ConfigurationID+"\x00"+b.Scope)
	})
	if err := f.validateRequestContext(); err != nil {
		return "", err
	}
	if err := f.generateDPoP(ctx); err != nil {
		return "", err
	}
	auth := newAuthorizationState(o)
	form.Set("response_type", "code")
	form.Set("client_id", auth.ClientID)
	form.Set("redirect_uri", auth.RedirectURI)
	form.Set("state", auth.State)
	form.Set("code_challenge", pkceChallenge(auth.CodeVerifier))
	form.Set("code_challenge_method", "S256")
	if f.dpop != nil && f.authorization.PAREndpoint == "" {
		thumbprint, err := f.dpop.Public.Thumbprint()
		if err != nil {
			return "", err
		}
		form.Set("dpop_jkt", thumbprint)
	}
	if issuerState := f.grants[authorizationCode].IssuerState; issuerState != "" {
		form.Set("issuer_state", issuerState)
	}
	if f.authorization.PAREndpoint != "" {
		requestURI, err := f.pushAuthorization(ctx, form)
		if err != nil {
			return "", err
		}
		form = url.Values{"client_id": {auth.ClientID}, "request_uri": {requestURI}}
	}
	u, err := url.Parse(f.authorization.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("%w: authorization endpoint: %w", ErrMalformed, err)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("%w: authorization endpoint query: %w", ErrMalformed, err)
	}
	for name, values := range form {
		q[name] = values
	}
	u.RawQuery = q.Encode()
	f.authorizationState, f.stage = auth, authorizing
	return u.String(), nil
}

func (f *Flow) pushAuthorization(ctx context.Context, form url.Values) (string, error) {
	if err := f.client.verifyURL(f.authorization.PAREndpoint, false); err != nil {
		return "", err
	}
	if err := f.requestAttestationChallenge(ctx); err != nil {
		return "", err
	}
	resp, err := f.post(ctx, f.authorization.PAREndpoint, "application/x-www-form-urlencoded", []byte(form.Encode()), pushedAuthorization)
	if err != nil {
		if errors.Is(err, ErrRefused) {
			return "", f.refuse(ctx, err)
		}
		return "", err
	}
	var pushed struct {
		RequestURI string `json:"request_uri"`
		ExpiresIn  int64  `json:"expires_in"`
	}
	if err := wire.DecodeJSONResponse(resp, &pushed); err != nil {
		return "", err
	}
	u, err := url.Parse(pushed.RequestURI)
	if err != nil {
		return "", fmt.Errorf("%w: PAR request URI: %w", ErrMalformed, err)
	}
	if resp.StatusCode != http.StatusCreated || !u.IsAbs() || pushed.ExpiresIn <= 0 || pushed.ExpiresIn > math.MaxInt64/int64(time.Second) {
		return "", fmt.Errorf("%w: invalid PAR response", ErrMalformed)
	}
	return pushed.RequestURI, nil
}

type authorizationDetail struct {
	Type            string   `json:"type"`
	ConfigurationID string   `json:"credential_configuration_id"`
	Locations       []string `json:"locations,omitempty"`
}

func (f *Flow) authorizationParameters() (url.Values, error) {
	form := url.Values{}
	var scopes []string
	var details []authorizationDetail
	for _, config := range f.view.Configurations {
		scope := f.metadata.Configurations[config.ID].Scope
		if strings.TrimSpace(scope) == "" && f.client.options.RequireScopeAuthorization {
			return nil, fmt.Errorf("%w: configuration %q has no scope", ErrMalformed, config.ID)
		}
		scopes = append(scopes, scope)
		d := authorizationDetail{Type: "openid_credential", ConfigurationID: config.ID}
		if len(f.metadata.Servers) != 0 {
			d.Locations = []string{f.metadata.CredentialIssuer}
		}
		details = append(details, d)
	}
	if !slices.ContainsFunc(scopes, func(s string) bool { return strings.TrimSpace(s) == "" }) {
		form.Set("scope", strings.Join(scopes, " "))
	} else {
		raw, err := wire.Marshal(details)
		if err != nil {
			return nil, err
		}
		form.Set("authorization_details", string(raw))
	}
	return form, nil
}

// ReceiveAuthorizationResponse verifies the redirect, state and issuer before exchanging the code.
func (f *Flow) ReceiveAuthorizationResponse(ctx context.Context, responseURL string) error {
	if err := f.requireStep(authorizationResponse); err != nil {
		return err
	}
	if err := f.client.validate(); err != nil {
		return err
	}
	auth := f.authorizationState
	if err := f.validateClientAuthentication(ctx); err != nil {
		return err
	}
	if f.attestation != nil && auth.ClientID != f.attestation.ClientID || f.registration != nil && auth.ClientID != f.registration.ClientID {
		return fmt.Errorf("%w: authorization client ID changed", ErrMalformed)
	}
	u, err := url.Parse(responseURL)
	if err != nil {
		return fmt.Errorf("%w: authorization response: %w", ErrMalformed, err)
	}
	redirect, err := url.Parse(auth.RedirectURI)
	if err != nil {
		return fmt.Errorf("%w: registered redirect URI: %w", ErrMalformed, err)
	}
	if !u.IsAbs() || strings.Contains(responseURL, "#") || u.Scheme != redirect.Scheme || u.Host != redirect.Host || u.EscapedPath() != redirect.EscapedPath() || u.User != nil || u.Opaque != redirect.Opaque {
		return fmt.Errorf("%w: authorization response redirect URI mismatch", ErrMalformed)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return fmt.Errorf("%w: authorization response query: %w", ErrMalformed, err)
	}
	if err := wire.VerifyAuthorizationResponse(wire.AuthorizationExpectation{State: auth.State, Issuer: f.authorization.Issuer, RequireIssuer: f.authorization.IssuerParameterSupported || f.client.options.RequireAuthorizationResponseIssuer}, q); err != nil {
		return err
	}
	for name, values := range redirect.Query() {
		if !slices.Equal(q[name], values) {
			return fmt.Errorf("%w: redirect query mismatch", ErrMalformed)
		}
	}
	if values, ok := q["error"]; ok {
		if len(values) != 1 || values[0] == "" || len(q["code"]) != 0 || len(q["error_description"]) > 1 {
			return fmt.Errorf("%w: invalid authorization error", ErrMalformed)
		}
		if values[0] == "temporarily_unavailable" || values[0] == "server_error" {
			return fmt.Errorf("%w: authorization error %s: %s", wallet.ErrUnavailable, values[0], q.Get("error_description"))
		}
		return f.refuse(ctx, &endpointError{Code: values[0], Description: q.Get("error_description")})
	}
	if len(q["code"]) != 1 || q.Get("code") == "" {
		return fmt.Errorf("%w: missing code or authorization state", ErrMalformed)
	}
	if err := f.client.verifyURL(f.authorization.TokenEndpoint, false); err != nil {
		return err
	}
	if err := f.generateDPoP(ctx); err != nil {
		return err
	}
	return f.requestToken(ctx, url.Values{"grant_type": {authorizationCode}, "code": {q.Get("code")}, "client_id": {auth.ClientID}, "redirect_uri": {auth.RedirectURI}, "code_verifier": {auth.CodeVerifier}})
}

func newAuthorizationState(o Options) authorizationState {
	return authorizationState{State: o.NewToken(), CodeVerifier: o.NewToken() + o.NewToken(), ClientID: o.ClientID, RedirectURI: o.RedirectURI}
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func isCodeVerifier(verifier string) bool {
	return len(verifier) >= 43 && len(verifier) <= 128 && strings.IndexFunc(verifier, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r))
	}) == -1
}

func validateRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if !u.IsAbs() || u.User != nil || u.Opaque != "" || strings.Contains(raw, "#") || u.Host == "" && u.Path == "" {
		return fmt.Errorf("redirect URI must be absolute with no userinfo or fragment")
	}
	_, err = url.ParseQuery(u.RawQuery)
	return err
}
