package oid4vci

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/issuance"
)

type tokenResponse struct {
	AccessToken  string               `json:"access_token"`
	Type         string               `json:"token_type"`
	ExpiresIn    *int64               `json:"expires_in,omitempty"`
	RefreshToken string               `json:"refresh_token,omitempty"`
	Details      []tokenAuthorization `json:"authorization_details,omitempty"`
	Scope        *string              `json:"scope,omitempty"`
}

type tokenAuthorization struct {
	Type            string   `json:"type"`
	ConfigurationID string   `json:"credential_configuration_id"`
	Identifiers     []string `json:"credential_identifiers"`
}

type credentialTarget struct {
	ConfigurationID string
	Identifier      string
}

// RequestToken exchanges the offered Pre-Authorized Code for an access token.
func (f *Flow) RequestToken(ctx context.Context, txCode string) error {
	if err := f.requireStep(tokenRequest); err != nil {
		return err
	}
	if err := f.client.validate(); err != nil {
		return err
	}
	if err := verifyTxCode(f.grants[preAuthorizedCode].TxCode != nil, txCode); err != nil {
		return err
	}
	if err := f.client.verifyURL(f.authorization.TokenEndpoint, false); err != nil {
		return err
	}
	if err := f.validateClientAuthentication(ctx); err != nil {
		return err
	}
	clientID := f.client.options.ClientID
	if f.attestation != nil {
		clientID = f.attestation.ClientID
	}
	if clientID == "" && !f.authorization.Anonymous {
		return fmt.Errorf("%w: authorization server does not allow anonymous access", errors.ErrUnsupported)
	}
	if methods := f.authorization.AuthMethods; f.attestation == nil && f.registration == nil && (methods != nil && !slices.Contains(methods, "none") || methods == nil && !(clientID == "" && f.authorization.Anonymous)) {
		return fmt.Errorf("%w: no usable token endpoint authentication method", errors.ErrUnsupported)
	}
	if err := f.generateDPoP(ctx); err != nil {
		return err
	}
	form := url.Values{"grant_type": {preAuthorizedCode}, "pre-authorized_code": {f.grants[preAuthorizedCode].PreAuthorizedCode}}
	if txCode != "" {
		form.Set("tx_code", txCode)
	}
	if clientID != "" {
		form.Set("client_id", clientID)
	}
	return f.requestToken(ctx, form)
}

type configurationScope struct {
	ConfigurationID string
	Scope           string
}
type tokenRequestContext struct {
	AuthorizationDetailsUsed    bool
	TokenDetailsUsed            bool
	ScopeConfigurations         []configurationScope
	PreAuthorizedConfigurations []string
	Known                       bool
}
type targetDatasets struct {
	Target   credentialTarget
	Datasets []credential.DatasetID
}
type pendingTokenResponse struct {
	Origin           string
	StatusCode       int
	Header           map[string][]string
	Body             []byte
	RequestStartedAt time.Time
	ReceivedAt       time.Time
	RequestContext   tokenRequestContext
	Original         *wallet.RefreshGrant
	Mapping          []targetDatasets
	Candidate        *wallet.GrantUpdate
	Version          uint64
	Disposition      string
}

func (p *pendingTokenResponse) UnmarshalJSON(raw []byte) error {
	type wire pendingTokenResponse
	if err := json.Unmarshal(raw, (*wire)(p), json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil {
		return err
	}
	for _, name := range []string{"Origin", "StatusCode", "Header", "Body", "RequestStartedAt", "ReceivedAt", "RequestContext", "Original", "Mapping", "Candidate", "Version", "Disposition"} {
		if _, ok := members[name]; !ok {
			return fmt.Errorf("%w: missing pending token %s", ErrMalformed, name)
		}
	}
	return nil
}

func (c *tokenRequestContext) UnmarshalJSON(raw []byte) error {
	type wire tokenRequestContext
	if err := json.Unmarshal(raw, (*wire)(c), json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil {
		return err
	}
	for _, name := range []string{"AuthorizationDetailsUsed", "TokenDetailsUsed", "Known", "ScopeConfigurations", "PreAuthorizedConfigurations"} {
		value, ok := members[name]
		if !ok || name != "ScopeConfigurations" && name != "PreAuthorizedConfigurations" && bytes.Equal(value, []byte("null")) {
			return fmt.Errorf("%w: missing request context %s", ErrMalformed, name)
		}
	}
	return nil
}

func (r *tokenResponse) UnmarshalJSON(raw []byte) error {
	type wire tokenResponse
	if err := unmarshalObject(raw, (*wire)(r)); err != nil {
		return err
	}
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil {
		return fmt.Errorf("%w: token response: %w", ErrMalformed, err)
	}
	for _, name := range []string{"access_token", "token_type", "expires_in", "refresh_token", "authorization_details", "scope"} {
		if bytes.Equal(bytes.TrimSpace(members[name]), []byte("null")) {
			return fmt.Errorf("%w: %s is null", ErrMalformed, name)
		}
	}
	if _, present := members["refresh_token"]; present && r.RefreshToken == "" {
		return fmt.Errorf("%w: empty refresh_token", ErrMalformed)
	}
	return nil
}

func (f *Flow) requestToken(ctx context.Context, form url.Values) error {
	if f.pendingToken != nil {
		return fmt.Errorf("%w: received token response requires recovery", ErrState)
	}
	if err := f.requestAttestationChallenge(ctx); err != nil {
		return err
	}
	f.requestContext.TokenDetailsUsed = form.Has("authorization_details")
	if f.refresh == nil && f.view.Grant == preAuthorizedCode {
		f.requestContext = tokenRequestContext{Known: true, TokenDetailsUsed: form.Has("authorization_details")}
		for _, config := range f.view.Configurations {
			f.requestContext.PreAuthorizedConfigurations = append(f.requestContext.PreAuthorizedConfigurations, config.ID)
		}
		slices.Sort(f.requestContext.PreAuthorizedConfigurations)
	}
	f.clientID = form.Get("client_id")
	_, err := f.post(ctx, f.authorization.TokenEndpoint, "application/x-www-form-urlencoded", []byte(form.Encode()), tokenExchange)
	if err != nil {
		if f.pendingToken != nil {
			return err
		}
		if errors.Is(err, ErrRefused) {
			return f.refuse(ctx, err)
		}
		return err
	}
	return f.recoverToken(ctx)
}

func (f *Flow) interpretToken(p *pendingTokenResponse) (tokenResponse, []credentialTarget, time.Time, string, error) {
	var token tokenResponse
	if len(http.Header(p.Header).Values("DPoP-Nonce")) > 1 || len(http.Header(p.Header).Values(attestationChallengeHeader)) > 1 {
		return token, nil, time.Time{}, "", fmt.Errorf("%w: duplicate token challenge", ErrMalformed)
	}
	if p.RequestStartedAt.IsZero() || p.ReceivedAt.IsZero() || p.ReceivedAt.Before(p.RequestStartedAt) || p.RequestStartedAt.Year() < 1 || p.RequestStartedAt.Year() > 9999 || p.ReceivedAt.Year() < 1 || p.ReceivedAt.Year() > 9999 {
		return token, nil, time.Time{}, "", fmt.Errorf("%w: invalid token response timestamps", ErrMalformed)
	}
	if err := decodeResponse(&httpfetch.Response{StatusCode: p.StatusCode, Header: http.Header(p.Header), Body: p.Body}, &token); err != nil {
		return token, nil, time.Time{}, "", err
	}
	if token.AccessToken == "" || strings.ContainsAny(token.AccessToken, "\r\n") || token.ExpiresIn != nil && (*token.ExpiresIn < 0 || *token.ExpiresIn > math.MaxInt64/int64(time.Second)) {
		return token, nil, time.Time{}, "", fmt.Errorf("%w: invalid access token", ErrMalformed)
	}
	if err := verifyTokenType(token.Type, f.client.options.DPoP == DPoPPolicyRequired || f.dpop != nil); err != nil {
		return token, nil, time.Time{}, "", err
	}
	switch {
	case strings.EqualFold(token.Type, "DPoP") && f.dpop != nil:
		token.Type = "DPoP"
	case strings.EqualFold(token.Type, "Bearer"):
		token.Type = "Bearer"
	default:
		return token, nil, time.Time{}, "", fmt.Errorf("%w: unsupported token_type", ErrMalformed)
	}
	var deadline time.Time
	expiry := "unknown"
	if token.ExpiresIn != nil {
		deadline = p.RequestStartedAt.Add(time.Duration(*token.ExpiresIn) * time.Second)
		if deadline.Year() < 1 || deadline.Year() > 9999 {
			return token, nil, time.Time{}, "", fmt.Errorf("%w: token expiry overflow", ErrMalformed)
		}
		expiry = "known"
	}
	targets, err := f.tokenTargets(token)
	return token, targets, deadline, expiry, err
}

func (f *Flow) recoverToken(ctx context.Context) error {
	p := f.pendingToken
	if p == nil {
		return fmt.Errorf("%w: no received token response", ErrState)
	}
	if p.Disposition == "access_refused" {
		return fmt.Errorf("%w: selected Dataset is outside current access permission", ErrRefused)
	}
	if p.Disposition == "current" || p.Disposition == "initial_authorized" {
		return nil
	}
	token, targets, deadline, expiry, err := f.interpretToken(p)
	if err != nil {
		return err
	}
	if p.Origin == "refresh" {
		selected, accessErr := f.refreshTargets(token, targets)
		if accessErr != nil && !errors.Is(accessErr, ErrRefused) {
			return accessErr
		}
		if p.Candidate == nil {
			raw, err := f.refreshBytes(token)
			if err != nil {
				return err
			}
			p.Candidate = &wallet.GrantUpdate{ID: p.Original.Grant.ID, Expect: p.Original.Grant.Version, ExpectDatasets: slices.Clone(p.Original.Grant.Datasets), Value: raw}
			p.Disposition = "candidate"
		}
		if err := f.persistToken(ctx, p); err != nil {
			return err
		}
		if accessErr != nil {
			p.Disposition = "access_refused"
			return accessErr
		}
		targets = selected
		p.Disposition = "current"
	} else {
		if len(targets) == 0 {
			return fmt.Errorf("%w: token grants no credential access", ErrRefused)
		}
		p.Disposition = "initial_authorized"
	}
	f.token, f.targets, f.tokenExpiresAt, f.tokenExpiry, f.stage = token, targets, deadline, expiry, authorized
	return nil
}

func (f *Flow) tokenTargets(token tokenResponse) ([]credentialTarget, error) {
	scopes := map[string]bool{}
	if token.Scope != nil {
		if strings.TrimSpace(*token.Scope) == "" || strings.Join(strings.Fields(*token.Scope), " ") != *token.Scope {
			return nil, fmt.Errorf("%w: malformed token scope", ErrMalformed)
		}
		for _, scope := range strings.Fields(*token.Scope) {
			if scopes[scope] || !slices.ContainsFunc(f.requestContext.ScopeConfigurations, func(c configurationScope) bool { return c.Scope == scope }) {
				return nil, fmt.Errorf("%w: unknown or duplicate token scope", ErrMalformed)
			}
			scopes[scope] = true
		}
	}

	var targets []credentialTarget
	if token.Details == nil {
		context := f.requestContext
		if !context.Known || context.AuthorizationDetailsUsed || context.TokenDetailsUsed || len(context.ScopeConfigurations) == 0 && len(context.PreAuthorizedConfigurations) == 0 {
			return nil, fmt.Errorf("%w: omitted authorization_details has no proven request context", ErrMalformed)
		}
		for _, id := range context.PreAuthorizedConfigurations {
			targets = append(targets, credentialTarget{ConfigurationID: id})
		}
		for _, entry := range context.ScopeConfigurations {
			if token.Scope == nil || scopes[entry.Scope] {
				targets = append(targets, credentialTarget{ConfigurationID: entry.ConfigurationID})
			}
		}
	} else {
		if len(token.Details) == 0 {
			return nil, fmt.Errorf("%w: empty authorization_details", ErrMalformed)
		}
		seen := map[string]bool{}
		for _, detail := range token.Details {
			if detail.Type != "openid_credential" {
				continue
			}
			if !slices.ContainsFunc(f.view.Configurations, func(c ConfigurationView) bool { return c.ID == detail.ConfigurationID }) || len(detail.Identifiers) == 0 {
				return nil, fmt.Errorf("%w: token grant is outside the offered configurations or has no identifiers", ErrMalformed)
			}
			for _, id := range detail.Identifiers {
				if id == "" || seen[id] {
					return nil, fmt.Errorf("%w: empty or duplicate credential_identifier", ErrMalformed)
				}
				seen[id] = true
				targets = append(targets, credentialTarget{ConfigurationID: detail.ConfigurationID, Identifier: id})
			}
		}
	}

	if token.Scope != nil {
		targets = slices.DeleteFunc(targets, func(target credentialTarget) bool {
			return !slices.ContainsFunc(f.requestContext.ScopeConfigurations, func(entry configurationScope) bool {
				return entry.ConfigurationID == target.ConfigurationID && scopes[entry.Scope]
			})
		})
	}
	return targets, nil
}

func (f *Flow) validateRequestContext() error {
	return f.validateTokenRequestContext(f.requestContext)
}

func (f *Flow) validateTokenRequestContext(c tokenRequestContext) error {
	if !c.Known && (c.AuthorizationDetailsUsed || c.TokenDetailsUsed || len(c.ScopeConfigurations) != 0 || len(c.PreAuthorizedConfigurations) != 0) {
		return fmt.Errorf("%w: unknown request provenance has authorization facts", ErrMalformed)
	}
	for n, id := range c.PreAuthorizedConfigurations {
		if id == "" || n > 0 && c.PreAuthorizedConfigurations[n-1] >= id || len(c.ScopeConfigurations) != 0 || !slices.ContainsFunc(f.view.Configurations, func(config ConfigurationView) bool { return config.ID == id }) {
			return fmt.Errorf("%w: invalid pre-authorized configuration provenance", ErrMalformed)
		}
	}
	seen := map[string]bool{}
	configurations := map[string]bool{}
	previous := ""
	for _, entry := range c.ScopeConfigurations {
		order := entry.ConfigurationID + "\x00" + entry.Scope
		if entry.ConfigurationID == "" || entry.Scope == "" || strings.ContainsAny(entry.Scope, " \t\r\n") || seen[entry.Scope] || configurations[entry.ConfigurationID] || !slices.ContainsFunc(f.view.Configurations, func(config ConfigurationView) bool { return config.ID == entry.ConfigurationID }) || order <= previous {
			return fmt.Errorf("%w: ambiguous scope configuration mapping", ErrMalformed)
		}
		for _, b := range []byte(entry.Scope) {
			if b < 0x21 || b > 0x7e || b == '"' || b == '\\' {
				return fmt.Errorf("%w: invalid scope token", ErrMalformed)
			}
		}
		seen[entry.Scope], configurations[entry.ConfigurationID], previous = true, true, order
	}
	return nil
}

func (f *Flow) accessTokenError() error {
	if f.tokenExpiry == "legacy_unknown" || f.token.Details == nil && !f.requestContext.Known {
		return fmt.Errorf("%w: legacy token expiry is ambiguous", ErrState)
	}
	if !f.tokenExpiresAt.IsZero() && !f.client.options.Now().Before(f.tokenExpiresAt) {
		return fmt.Errorf("%w: access token expired", ErrState)
	}
	return nil
}

func (f *Flow) validatePendingToken() error {
	if err := f.validateRequestContext(); err != nil {
		return err
	}
	switch f.tokenExpiry {
	case "", "unknown", "legacy_unknown":
		if !f.tokenExpiresAt.IsZero() {
			return fmt.Errorf("%w: unknown token expiry has a deadline", ErrMalformed)
		}
	case "known":
		if f.tokenExpiresAt.IsZero() {
			return fmt.Errorf("%w: known token expiry lost its deadline", ErrMalformed)
		}
	default:
		return fmt.Errorf("%w: unknown token expiry provenance", ErrMalformed)
	}
	p := f.pendingToken
	if p == nil {
		return nil
	}
	if f.unusedDPoP != nil || p.StatusCode < 200 || p.StatusCode >= 300 || p.Body == nil || p.Header == nil || p.RequestStartedAt.IsZero() || p.ReceivedAt.IsZero() || !reflect.DeepEqual(p.RequestContext, f.requestContext) {
		return fmt.Errorf("%w: inconsistent pending token evidence", ErrMalformed)
	}
	if p.Origin == "initial" {
		if f.refresh != nil || p.Original != nil || p.Mapping != nil || p.Candidate != nil || p.Version != 0 {
			return fmt.Errorf("%w: initial token has refresh evidence", ErrMalformed)
		}
	} else if p.Origin == "refresh" {
		if f.refresh == nil || p.Original == nil || f.issuance == nil || f.issuance.Record().Refresh == nil {
			return fmt.Errorf("%w: missing original refresh evidence", ErrMalformed)
		}
		g := p.Original.Grant
		if g.ID != f.grantID || g.Version == 0 || len(g.Datasets) == 0 || !slices.IsSorted(g.Datasets) || len(slices.Compact(slices.Clone(g.Datasets))) != len(g.Datasets) || len(p.Original.Datasets) != len(g.Datasets) {
			return fmt.Errorf("%w: invalid original membership", ErrMalformed)
		}
		original, err := decodeRefreshGrant(g.Value)
		if err != nil {
			return fmt.Errorf("%w: original refresh payload: %w", ErrMalformed, err)
		}
		if !reflect.DeepEqual(original, *f.refresh) || f.dpop == nil && g.KeyID != "" || f.dpop != nil && g.KeyID != f.dpop.ID {
			return fmt.Errorf("%w: original refresh authority changed", ErrMalformed)
		}
		rec := f.issuance.Record()
		rec.Refresh = nil
		unpinned, err := issuance.Restore(rec)
		if err != nil {
			return err
		}
		for n, member := range p.Original.Datasets {
			if member.ID != g.Datasets[n] || member.Issuance.CredentialIssuer != f.metadata.CredentialIssuer {
				return fmt.Errorf("%w: original refresh member identity", ErrMalformed)
			}
		}
		mapping, err := mapRefreshTargets(unpinned, f.refresh.Targets, *p.Original)
		if err != nil || !reflect.DeepEqual(mapping, p.Mapping) {
			return fmt.Errorf("%w: inconsistent original mapping: %w", ErrMalformed, err)
		}
		expectedVersion := g.Version
		if p.Version != 0 {
			expectedVersion = p.Version
		}
		if f.issuance.Record().Refresh.Version != expectedVersion {
			return fmt.Errorf("%w: acknowledged refresh version changed", ErrMalformed)
		}
	} else {
		return fmt.Errorf("%w: unknown token origin", ErrMalformed)
	}
	switch p.Disposition {
	case "received", "unresolved":
		if p.Version != 0 {
			return fmt.Errorf("%w: unclassified token version", ErrMalformed)
		}
	case "candidate":
		if p.Candidate == nil || p.Version != 0 {
			return fmt.Errorf("%w: invalid token candidate disposition", ErrMalformed)
		}
	case "current", "access_refused":
		if p.Candidate == nil || p.Version <= p.Candidate.Expect {
			return fmt.Errorf("%w: missing current token version", ErrMalformed)
		}
	case "initial_authorized":
		if p.Origin != "initial" {
			return fmt.Errorf("%w: refresh marked initial", ErrMalformed)
		}
	default:
		return fmt.Errorf("%w: unknown token disposition", ErrMalformed)
	}
	if p.Candidate != nil {
		if p.Original == nil {
			return fmt.Errorf("%w: candidate without original", ErrMalformed)
		}
		token, _, _, _, err := f.interpretToken(p)
		if err != nil {
			return err
		}
		value, err := f.refreshBytes(token)
		if err != nil {
			return err
		}
		expected := wallet.GrantUpdate{ID: p.Original.Grant.ID, Expect: p.Original.Grant.Version, ExpectDatasets: p.Original.Grant.Datasets, Value: value}
		if !reflect.DeepEqual(expected, *p.Candidate) {
			return fmt.Errorf("%w: token candidate differs from original response", ErrMalformed)
		}
	}
	if p.Disposition == "current" || p.Disposition == "initial_authorized" {
		token, targets, deadline, expiry, err := f.interpretToken(p)
		if err != nil {
			return err
		}
		if f.refresh != nil {
			targets, err = f.refreshTargets(token, targets)
			if err != nil {
				return err
			}
		}
		if !reflect.DeepEqual(targets, f.targets) || !reflect.DeepEqual(token, f.token) || !deadline.Equal(f.tokenExpiresAt) || expiry != f.tokenExpiry {
			return fmt.Errorf("%w: token state differs from captured response", ErrMalformed)
		}
	}
	return nil
}
