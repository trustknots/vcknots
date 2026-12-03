package oid4vci

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"slices"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

const refreshToken = "refresh_token"

type refreshGrant struct {
	Registration        *registrationBinding `json:",omitempty"`
	Version             int                  `json:",omitempty"`
	RequestContext      *tokenRequestContext `json:",omitempty"`
	Targets             []credentialTarget
	Token               string
	AuthorizationServer string
	DPoP                *key.Ref `json:",omitempty"`
	DPoPAlgorithms      []string
}

// MarshalJSONTo preserves each historical envelope, including nested checkpoints.
func (r refreshGrant) MarshalJSONTo(enc *jsontext.Encoder) error {
	if r.Version == 0 {
		return json.MarshalEncode(enc, struct {
			Targets             []credentialTarget
			Token               string
			AuthorizationServer string
			DPoP                *key.Ref `json:",omitempty"`
		}{r.Targets, r.Token, r.AuthorizationServer, r.DPoP})
	}
	if r.Version == 1 {
		return json.MarshalEncode(enc, struct {
			Version             int
			RequestContext      *tokenRequestContext
			Targets             []credentialTarget
			Token               string
			AuthorizationServer string
			DPoP                *key.Ref `json:",omitempty"`
		}{r.Version, r.RequestContext, r.Targets, r.Token, r.AuthorizationServer, r.DPoP})
	}
	type wire refreshGrant
	advertised, err := json.Marshal(r.DPoPAlgorithms, json.FormatNilSliceAsNull(true))
	if err != nil {
		return err
	}
	return json.MarshalEncode(enc, struct {
		wire
		DPoPAlgorithms jsontext.Value
	}{wire(r), advertised})
}

// Refresh refreshes a Dataset using its stored grant and fresh holder keys.
func (c *Client) Refresh(ctx context.Context, dataset credential.DatasetID) (*Flow, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	is, captured, err := c.issuances.BeginRefresh(ctx, dataset)
	raw := captured.Grant.Value
	if err != nil {
		return nil, err
	}
	grant, err := decodeRefreshGrant(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid stored refresh grant: %w", ErrMalformed, err)
	}
	if err := c.validateRegistrationBinding(grant.Registration); err != nil {
		return nil, err
	}
	if grant.Token == "" || grant.AuthorizationServer == "" || len(grant.Targets) == 0 {
		return nil, fmt.Errorf("%w: incomplete stored refresh grant", ErrMalformed)
	}
	if grant.DPoP == nil && captured.Grant.KeyID != "" || grant.DPoP != nil && grant.DPoP.ID != captured.Grant.KeyID {
		return nil, fmt.Errorf("%w: refresh DPoP differs from repository reference", ErrMalformed)
	}
	if grant.DPoP == nil && c.options.DPoP == DPoPPolicyRequired {
		return nil, fmt.Errorf("%w: stored grant has no DPoP key", ErrMalformed)
	}
	if grant.DPoP != nil {
		if c.issuances.GrantKeyStore() == nil {
			return nil, fmt.Errorf("%w: refresh DPoP requires a key store", wallet.ErrConfig)
		}
	}
	if err := c.validateDPoPKey(grant.DPoP); err != nil {
		return nil, err
	}
	if grant.Version == 2 {
		if err := c.validateDPoPSelection(grant.DPoP, grant.DPoPAlgorithms); err != nil {
			return nil, err
		}
	}
	rec := is.Record()
	rec.Refresh = nil
	unpinned, err := issuance.Restore(rec)
	if err != nil {
		return nil, err
	}
	mapping, err := mapRefreshTargets(unpinned, grant.Targets, captured)
	if err != nil {
		return nil, err
	}
	var selected credentialTarget
	for _, entry := range mapping {
		if slices.Contains(entry.Datasets, dataset) {
			selected = entry.Target
		}
	}
	if selected.ConfigurationID == "" {
		return nil, fmt.Errorf("%w: Dataset is outside stored refresh targets", ErrMalformed)
	}
	m, err := c.fetchIssuerMetadata(ctx, is.CredentialIssuer())
	if err != nil {
		return nil, err
	}
	config, ok := m.Configurations[selected.ConfigurationID]
	if !ok {
		return nil, fmt.Errorf("%w: refresh configuration is no longer advertised", ErrMalformed)
	}
	if err := m.validateCapabilities([]string{selected.ConfigurationID}, c.options.KeyAttester != nil); err != nil {
		return nil, err
	}
	as, err := c.fetchAuthorizationMetadata(ctx, m, grant.AuthorizationServer, refreshToken)
	if err != nil {
		return nil, err
	}
	snapshot := config.snapshot(credential.IssuanceSnapshot{CredentialIssuer: is.CredentialIssuer(), ConfigurationID: selected.ConfigurationID})
	f := &Flow{
		registration: grant.Registration, grantID: is.Record().Refresh.GrantID, client: c, stage: offered, issuance: is, refresh: &grant, refreshOriginal: &captured, refreshMapping: mapping, targets: []credentialTarget{selected}, dpop: grant.DPoP, metadata: m, authorization: as,
		view:      OfferView{CredentialIssuer: is.CredentialIssuer(), IssuerDisplay: m.display(), Grant: refreshToken},
		snapshots: map[string]credential.IssuanceSnapshot{selected.ConfigurationID: snapshot},
	}
	for _, stored := range grant.Targets {
		if slices.ContainsFunc(f.view.Configurations, func(v ConfigurationView) bool { return v.ID == stored.ConfigurationID }) {
			continue
		}
		config, ok := m.Configurations[stored.ConfigurationID]
		if !ok {
			return nil, fmt.Errorf("%w: stored refresh configuration is no longer advertised", ErrMalformed)
		}
		f.view.Configurations = append(f.view.Configurations, ConfigurationView{ID: stored.ConfigurationID, Format: config.Format})
	}
	if err := f.validateRegistration(); err != nil {
		return nil, err
	}
	advertised, err := c.dpopAlgorithms(as.DPoPAlgorithms)
	if err != nil {
		return nil, err
	}
	if grant.DPoP != nil && !slices.Contains(advertised, string(grant.DPoP.Algorithm)) {
		return nil, fmt.Errorf("%w: stored DPoP algorithm is no longer supported", key.ErrUnsupported)
	}
	if grant.RequestContext != nil {
		f.requestContext = *grant.RequestContext
	}
	if err := f.validateRequestContext(); err != nil {
		return nil, err
	}
	if err := f.validateClientAuthentication(ctx); err != nil {
		return nil, err
	}
	clientID := c.options.ClientID
	if f.attestation != nil {
		clientID = f.attestation.ClientID
	}
	if f.attestation == nil && f.registration == nil && (as.AuthMethods == nil || !slices.Contains(as.AuthMethods, "none")) {
		return nil, fmt.Errorf("%w: no usable refresh token authentication method", errors.ErrUnsupported)
	}
	form := url.Values{"grant_type": {refreshToken}, "refresh_token": {grant.Token}}
	if clientID != "" {
		form.Set("client_id", clientID)
	}
	if err := f.requestToken(ctx, form); err != nil {
		return f, f.deleteRefusedGrant(ctx, err)
	}
	return f, nil
}

func decodeRefreshGrant(raw []byte) (refreshGrant, error) {
	var grant refreshGrant
	var header struct{ Version int }
	if err := json.Unmarshal(raw, &header); err != nil {
		return grant, err
	}
	if header.Version != 0 && header.Version != 1 && header.Version != 2 {
		return grant, fmt.Errorf("%w: refresh payload version %d", credential.ErrSchema, header.Version)
	}
	if header.Version == 0 {
		var legacy struct {
			Targets             []credentialTarget
			Token               string
			AuthorizationServer string
			DPoP                *key.Ref `json:",omitempty"`
		}
		if err := json.Unmarshal(raw, &legacy, json.RejectUnknownMembers(true)); err != nil {
			return grant, err
		}
		grant = refreshGrant{Targets: legacy.Targets, Token: legacy.Token, AuthorizationServer: legacy.AuthorizationServer, DPoP: legacy.DPoP}
	} else {
		type wire refreshGrant
		if header.Version == 1 {
			var legacy struct {
				Version             int
				RequestContext      *tokenRequestContext
				Targets             []credentialTarget
				Token               string
				AuthorizationServer string
				DPoP                *key.Ref `json:",omitempty"`
			}
			if err := json.Unmarshal(raw, &legacy, json.RejectUnknownMembers(true)); err != nil {
				return grant, err
			}
			grant = refreshGrant{Version: legacy.Version, RequestContext: legacy.RequestContext, Targets: legacy.Targets, Token: legacy.Token, AuthorizationServer: legacy.AuthorizationServer, DPoP: legacy.DPoP}
		} else {
			if err := json.Unmarshal(raw, (*wire)(&grant), json.RejectUnknownMembers(true)); err != nil {
				return grant, err
			}
			var members map[string]jsontext.Value
			if err := json.Unmarshal(raw, &members); err != nil {
				return grant, err
			}
			for _, name := range []string{"Version", "RequestContext", "Targets", "Token", "AuthorizationServer"} {
				if len(members[name]) == 0 || bytes.Equal(members[name], []byte("null")) {
					return grant, fmt.Errorf("%w: missing refresh %s", ErrMalformed, name)
				}
			}
			if len(members["DPoPAlgorithms"]) == 0 {
				return grant, fmt.Errorf("%w: missing refresh DPoPAlgorithms", ErrMalformed)
			}
			if err := validateDPoPAdvertisement(grant.DPoP, grant.DPoPAlgorithms); err != nil {
				return grant, err
			}
			if bytes.Equal(members["Registration"], []byte("null")) {
				return grant, fmt.Errorf("%w: null refresh registration", ErrMalformed)
			}
		}
		if grant.RequestContext == nil {
			return grant, fmt.Errorf("%w: missing refresh request context", ErrMalformed)
		}
	}

	if grant.Registration != nil && (grant.Version != 2 || grant.AuthorizationServer != grant.Registration.AuthorizationServer) {
		return grant, fmt.Errorf("%w: inconsistent registered refresh server", ErrMalformed)
	}
	return grant, nil
}

func mapRefreshTargets(unpinned *issuance.Issuance, targets []credentialTarget, captured wallet.RefreshGrant) ([]targetDatasets, error) {
	mapping := make([]targetDatasets, len(targets))
	seen := map[credential.DatasetID]bool{}
	for n, target := range targets {
		if target.ConfigurationID == "" || slices.Contains(targets[:n], target) {
			return nil, fmt.Errorf("%w: ambiguous original refresh target", ErrMalformed)
		}
		mapping[n].Target = target
		for _, member := range captured.Datasets {
			if member.Issuance.ConfigurationID != target.ConfigurationID || member.Issuance.CredentialIssuer != unpinned.CredentialIssuer() {
				continue
			}
			if target.Identifier != "" && unpinned.Dataset(target.Identifier) != member.ID {
				continue
			}
			if seen[member.ID] {
				return nil, fmt.Errorf("%w: overlapping refresh mapping", ErrMalformed)
			}
			seen[member.ID] = true
			mapping[n].Datasets = append(mapping[n].Datasets, member.ID)
		}
	}
	if len(seen) != len(captured.Grant.Datasets) {
		return nil, fmt.Errorf("%w: incomplete original refresh mapping", ErrMalformed)
	}
	return mapping, nil
}

func (f *Flow) refreshTargets(token tokenResponse, targets []credentialTarget) ([]credentialTarget, error) {
	if f.refresh == nil {
		return targets, nil
	}
	if len(f.targets) != 1 {
		return nil, fmt.Errorf("%w: refresh requires one selected Dataset", ErrMalformed)
	}
	selected := f.targets[0]
	if f.pendingToken != nil && f.pendingToken.Original != nil {
		selected = credentialTarget{}
		for _, entry := range f.pendingToken.Mapping {
			if slices.Contains(entry.Datasets, f.issuance.Record().Refresh.Dataset) {
				selected = entry.Target
			}
		}
		if selected.ConfigurationID == "" {
			return nil, fmt.Errorf("%w: missing selected refresh mapping", ErrMalformed)
		}
	}
	for _, target := range targets {
		if target.Identifier == "" {
			if !slices.ContainsFunc(f.refresh.Targets, func(t credentialTarget) bool { return t.ConfigurationID == target.ConfigurationID }) {
				return nil, fmt.Errorf("%w: unmapped refresh configuration", ErrMalformed)
			}
		} else if !slices.Contains(f.refresh.Targets, target) {
			return nil, fmt.Errorf("%w: unmapped refresh identifier", ErrMalformed)
		}
	}
	for _, target := range targets {
		if target == selected || target.Identifier == "" && target.ConfigurationID == selected.ConfigurationID {
			return []credentialTarget{target}, nil
		}
	}
	return nil, fmt.Errorf("%w: selected Dataset is outside current access permission", ErrRefused)
}

func (f *Flow) persistToken(ctx context.Context, p *pendingTokenResponse) error {
	version, err := f.client.issuances.PutRefreshGrant(ctx, f.issuance, *p.Candidate)
	if err == nil {
		p.Version = version
		return nil
	}
	version = 0
	unchanged := true
	originalObserved := false
	for _, member := range p.Original.Grant.Datasets {
		current, ok, readErr := f.client.issuances.LookupRefreshGrant(ctx, member)
		if readErr != nil {
			return errors.Join(err, fmt.Errorf("reconcile refresh grant: %w", readErr))
		}
		members := slices.Clone(current.Datasets)
		slices.Sort(members)
		if ok && current.ID == p.Original.Grant.ID && current.KeyID == p.Original.Grant.KeyID && current.Version == p.Original.Grant.Version && bytes.Equal(current.Value, p.Original.Grant.Value) && slices.Equal(members, p.Original.Grant.Datasets) {
			originalObserved = true
			continue
		}
		unchanged = false
		if !ok || current.ID != p.Candidate.ID || current.KeyID != p.Original.Grant.KeyID || current.Version <= p.Candidate.Expect || p.Version != 0 && p.Version != current.Version || !bytes.Equal(current.Value, p.Candidate.Value) || !slices.Equal(members, p.Candidate.ExpectDatasets) {
			return errors.Join(err, wallet.ErrConflict)
		}
		if version != 0 && version != current.Version {
			return errors.Join(err, wallet.ErrConflict)
		}
		version = current.Version
	}
	if unchanged {
		return err
	}
	if version == 0 || originalObserved {
		return errors.Join(err, wallet.ErrConflict)
	}
	rec := f.issuance.Record()
	rec.Refresh.Version = version
	next, restoreErr := issuance.Restore(rec)
	if restoreErr != nil {
		return errors.Join(err, restoreErr)
	}
	*f.issuance = *next
	p.Version = version
	return nil
}

func (f *Flow) refreshBytes(token tokenResponse) ([]byte, error) {
	rt := token.RefreshToken
	if rt == "" && f.refresh != nil {
		rt = f.refresh.Token
	}
	if rt == "" {
		return nil, nil
	}
	targets := f.targets
	if f.refresh != nil {
		targets = f.refresh.Targets
	}
	context := f.requestContext
	version := 2
	if f.pendingToken != nil && f.pendingToken.Candidate != nil {
		candidate, err := decodeRefreshGrant(f.pendingToken.Candidate.Value)
		if err != nil {
			return nil, fmt.Errorf("%w: token candidate: %w", ErrMalformed, err)
		}
		version = candidate.Version
	}
	return json.Marshal(refreshGrant{Version: version, Registration: f.registration, RequestContext: &context, Token: rt, AuthorizationServer: f.authorization.Issuer, Targets: targets, DPoP: f.dpop, DPoPAlgorithms: slices.Clone(f.authorization.DPoPAlgorithms)}, json.Deterministic(true))
}

func (f *Flow) encodeRefreshGrant() ([]byte, error) {
	token := f.token.RefreshToken
	if token == "" && f.refresh != nil {
		token = f.refresh.Token
	}
	if token == "" {
		return nil, nil
	}
	targets := f.targets
	if f.refresh != nil {
		targets = f.refresh.Targets
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: missing refresh targets", ErrMalformed)
	}
	if f.grantID == "" {
		f.grantID = f.client.options.NewToken()
	}
	raw, err := f.refreshBytes(f.token)
	if err != nil {
		return nil, fmt.Errorf("encode refresh grant: %w", err)
	}
	return raw, nil
}

func (f *Flow) validateRefresh() error {
	if f.refresh == nil {
		if f.view.Grant == refreshToken || f.issuance != nil && f.issuance.Record().Refresh != nil {
			return fmt.Errorf("%w: missing refresh context", ErrMalformed)
		}
		return nil
	}
	r := f.refresh
	if err := f.client.validateDPoPKey(r.DPoP); err != nil {
		return err
	}
	if r.Version == 2 {
		if err := validateDPoPAdvertisement(r.DPoP, r.DPoPAlgorithms); err != nil {
			return err
		}
	}
	if r.Version != 0 && r.Version != 1 && r.Version != 2 {
		return fmt.Errorf("%w: refresh payload version %d", credential.ErrSchema, r.Version)
	}
	if r.Version < 2 && r.Registration != nil {
		return fmt.Errorf("%w: private registration in legacy refresh", ErrMalformed)
	}
	if (r.Version >= 1) != (r.RequestContext != nil) {
		return fmt.Errorf("%w: refresh version and request context disagree", ErrMalformed)
	}
	if r.RequestContext != nil {
		if err := f.validateTokenRequestContext(*r.RequestContext); err != nil {
			return err
		}
	}
	if f.issuance == nil || f.issuance.Record().Refresh == nil || f.grantID == "" || f.grantID != f.issuance.Record().Refresh.GrantID || len(f.targets) != 1 || !slices.ContainsFunc(r.Targets, func(t credentialTarget) bool {
		return t == f.targets[0] || f.targets[0].Identifier == "" && t.ConfigurationID == f.targets[0].ConfigurationID
	}) {
		return fmt.Errorf("%w: inconsistent shared refresh grant", ErrMalformed)
	}
	if f.view.Grant != refreshToken || r.Token == "" || r.AuthorizationServer != f.authorization.Issuer || !slices.ContainsFunc(f.view.Configurations, func(v ConfigurationView) bool { return v.ID == f.targets[0].ConfigurationID }) {
		return fmt.Errorf("%w: inconsistent refresh context", ErrMalformed)
	}
	if r.DPoP == nil && f.dpop != nil || r.DPoP != nil && (f.dpop == nil || r.DPoP.ID != f.dpop.ID || r.DPoP.Algorithm != f.dpop.Algorithm || !bytes.Equal(r.DPoP.Public.JWK(), f.dpop.Public.JWK())) {
		return fmt.Errorf("%w: refresh DPoP key changed", ErrMalformed)
	}
	return nil
}

func (f *Flow) deleteRefusedGrant(ctx context.Context, cause error) error {
	var failure *endpointError
	if !errors.As(cause, &failure) || failure.Code != "invalid_grant" {
		return cause
	}
	ctx = context.WithoutCancel(ctx)
	if err := f.client.issuances.DeleteRefreshGrant(ctx, f.issuance); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

func (r *refreshGrant) UnmarshalJSON(raw []byte) error {
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil {
		return err
	}
	if bytes.Equal(members["Version"], []byte("0")) {
		delete(members, "Version")
		var err error
		raw, err = json.Marshal(members)
		if err != nil {
			return err
		}
	}
	value, err := decodeRefreshGrant(raw)
	if err == nil {
		*r = value
	}
	return err
}
