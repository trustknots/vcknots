package oid4vci

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

const checkpointVersion = 5

type checkpointToken tokenResponse

type checkpoint struct {
	GrantID            string
	Refresh            *refreshGrant      `json:",omitempty"`
	Attestation        *walletAttestation `json:",omitempty"`
	AuthorizationState authorizationState

	PendingBatch   *wallet.Batch   `json:",omitempty"`
	TransactionID  string          `json:",omitempty"`
	NotificationID string          `json:",omitempty"`
	Notified       map[string]bool `json:",omitempty"`
	ClientID       string
	TokenExpiresAt time.Time
	Version        int
	Stage          stage
	Issuance       *issuance.Record
	View           OfferView
	Grants         map[string]offerGrant
	Metadata       issuerMetadata
	Authorization  authorizationMetadata
	Snapshots      map[string]credential.IssuanceSnapshot
	Token          checkpointToken
	DPoP           *key.Ref
	Nonces         map[string]string
	Targets        []credentialTarget
	TargetIndex    int
}

type legacyCheckpoint struct {
	GrantID            string
	Refresh            *legacyRefreshGrant `json:",omitempty"`
	Attestation        *walletAttestation  `json:",omitempty"`
	AuthorizationState authorizationState

	PendingBatch   *wallet.Batch   `json:",omitempty"`
	TransactionID  string          `json:",omitempty"`
	NotificationID string          `json:",omitempty"`
	Notified       map[string]bool `json:",omitempty"`
	ClientID       string
	TokenExpiresAt time.Time
	Version        int
	Stage          stage
	Issuance       *issuance.Record
	View           OfferView
	Grants         map[string]offerGrant
	Metadata       issuerMetadata
	Authorization  authorizationMetadata
	Snapshots      map[string]credential.IssuanceSnapshot
	Token          legacyTokenResponse
	DPoP           *key.Ref
	Nonces         map[string]string
	Targets        []credentialTarget
	TargetIndex    int
}

type checkpointV2 struct {
	legacyCheckpoint
	UnusedDPoP *unusedDPoPKey `json:",omitempty"`
}

type checkpointV3 struct {
	checkpoint
	UnusedDPoP     *unusedDPoPKey        `json:",omitempty"`
	PendingToken   *pendingTokenResponse `json:",omitempty"`
	RequestContext *tokenRequestContext
	TokenExpiry    string
	GrantVersion   uint64
}

type checkpointV4 struct {
	checkpointV3
	TerminalRecovery *terminalRecovery
}

type checkpointV5 struct {
	checkpointV4
	Registration *registrationBinding `json:",omitempty"`
}

// Checkpoint encodes the flow in version 5, including any codes, tokens and pending
// raw credentials it holds. The host must protect the bytes and enforce one-time use.
func (f *Flow) Checkpoint() ([]byte, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	if err := f.validateTerminalRecovery(); err != nil {
		return nil, err
	}
	if err := f.validateUnusedDPoP(); err != nil {
		return nil, err
	}
	if err := f.validatePendingToken(); err != nil {
		return nil, err
	}
	if err := f.validateRefresh(); err != nil {
		return nil, err
	}
	rec := checkpoint{GrantID: f.grantID, Refresh: f.refresh, Attestation: f.attestation, AuthorizationState: f.authorizationState, PendingBatch: f.pendingBatch, ClientID: f.clientID, TokenExpiresAt: f.tokenExpiresAt, Version: checkpointVersion, Stage: f.stage, View: f.view, Grants: f.grants, Metadata: f.metadata, Authorization: f.authorization, Snapshots: f.snapshots, Token: checkpointToken(f.token), DPoP: f.dpop, Nonces: f.nonces, Targets: f.targets, TargetIndex: f.targetIndex}
	rec.TransactionID, rec.NotificationID, rec.Notified = f.transactionID, f.notificationID, f.notified
	if f.issuance != nil {
		is := f.issuance.Record()
		rec.Issuance = &is
	}
	raw, err := json.Marshal(checkpointV5{Registration: f.registration, checkpointV4: checkpointV4{checkpointV3: checkpointV3{checkpoint: rec, UnusedDPoP: f.unusedDPoP, PendingToken: f.pendingToken, RequestContext: &f.requestContext, TokenExpiry: f.tokenExpiry, GrantVersion: f.grantVersion}, TerminalRecovery: f.terminalRecovery}}, json.Deterministic(true), json.FormatNilSliceAsNull(true), json.FormatNilMapAsNull(true), json.WithMarshalers(json.MarshalFunc(func(d time.Duration) ([]byte, error) { return json.Marshal(int64(d)) })))
	if err != nil {
		return nil, fmt.Errorf("oid4vci: checkpoint: %w", err)
	}
	return raw, nil
}

// Restore rebuilds a Flow from versions 1 through 5 of [Flow.Checkpoint] without
// network or storage access. It validates the encoded state but relies on the host
// to verify its integrity and prevent replay.
func (c *Client) Restore(raw []byte) (*Flow, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	var header struct{ Version int }
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, fmt.Errorf("%w: checkpoint header: %w", ErrMalformed, err)
	}
	if header.Version != 1 && header.Version != 2 && header.Version != 3 && header.Version != 4 && header.Version != checkpointVersion {
		return nil, fmt.Errorf("%w: checkpoint version %d", credential.ErrSchema, header.Version)
	}
	var saved checkpointV5
	var legacy checkpointV2
	var destination any = &saved
	if header.Version == 1 {
		destination = &legacy.legacyCheckpoint
	} else if header.Version == 2 {
		destination = &legacy
	} else if header.Version == 3 {
		destination = &saved.checkpointV3
	} else if header.Version == 4 {
		destination = &saved.checkpointV4
	}
	durationDecoder := json.WithUnmarshalers(json.UnmarshalFunc(func(raw []byte, d *time.Duration) error {
		var n int64
		if err := json.Unmarshal(raw, &n); err != nil {
			return err
		}
		*d = time.Duration(n)
		return nil
	}))
	if err := json.Unmarshal(raw, destination, json.RejectUnknownMembers(true), durationDecoder); err != nil {
		return nil, fmt.Errorf("%w: checkpoint: %w", ErrMalformed, err)
	}
	if header.Version < 3 {
		normalized, err := json.Marshal(legacy.legacyCheckpoint, json.FormatNilSliceAsNull(true), json.FormatNilMapAsNull(true), json.WithMarshalers(json.MarshalFunc(func(d time.Duration) ([]byte, error) { return json.Marshal(int64(d)) })))
		if err != nil {
			return nil, fmt.Errorf("%w: legacy checkpoint: %w", ErrMalformed, err)
		}
		var members map[string]jsontext.Value
		if err := json.Unmarshal(normalized, &members); err != nil {
			return nil, err
		}
		delete(members, "Token")
		normalized, err = json.Marshal(members)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(normalized, &saved.checkpoint, durationDecoder); err != nil {
			return nil, fmt.Errorf("%w: legacy checkpoint: %w", ErrMalformed, err)
		}
		oldToken := legacy.Token
		saved.Token = checkpointToken{AccessToken: oldToken.AccessToken, Type: oldToken.Type, RefreshToken: oldToken.RefreshToken, Details: oldToken.Details}
		if oldToken.ExpiresIn != 0 {
			saved.Token.ExpiresIn = &oldToken.ExpiresIn
		}
		saved.UnusedDPoP = legacy.UnusedDPoP
		saved.RequestContext = &tokenRequestContext{}
		if saved.Token.AccessToken != "" {
			if legacy.Token.ExpiresIn == 0 {
				saved.TokenExpiry = "legacy_unknown"
				saved.Token.ExpiresIn = nil
				saved.TokenExpiresAt = time.Time{}
			} else {
				saved.TokenExpiry = "known"
				if saved.TokenExpiresAt.IsZero() {
					return nil, fmt.Errorf("%w: legacy positive expiry has no saved deadline", ErrMalformed)
				}
			}
		}
	} else {
		var members map[string]jsontext.Value
		if err := json.Unmarshal(raw, &members); err != nil {
			return nil, err
		}
		for _, name := range []string{"RequestContext", "TokenExpiry", "GrantVersion"} {
			if len(members[name]) == 0 || bytes.Equal(members[name], []byte("null")) {
				return nil, fmt.Errorf("%w: missing checkpoint %s", ErrMalformed, name)
			}
		}
		if header.Version >= 4 && len(members["TerminalRecovery"]) == 0 {
			return nil, fmt.Errorf("%w: missing checkpoint TerminalRecovery", ErrMalformed)
		}
		if saved.RequestContext == nil {
			return nil, fmt.Errorf("%w: missing request context", ErrMalformed)
		}
	}
	var wireMembers map[string]jsontext.Value
	if err := json.Unmarshal(raw, &wireMembers); err != nil {
		return nil, err
	}
	if bytes.Equal(wireMembers["Registration"], []byte("null")) {
		return nil, fmt.Errorf("%w: null checkpoint registration", ErrMalformed)
	}
	if header.Version < 5 {
		var authorization map[string]jsontext.Value
		if err := json.Unmarshal(wireMembers["Authorization"], &authorization); err != nil {
			return nil, fmt.Errorf("%w: checkpoint authorization metadata: %w", ErrMalformed, err)
		}
		if _, present := authorization["token_endpoint_auth_signing_alg_values_supported"]; present {
			return nil, fmt.Errorf("%w: private capability in legacy checkpoint", ErrMalformed)
		}
	}
	if err := c.validateRegistrationBinding(saved.Registration); err != nil {
		return nil, err
	}
	rec := saved.checkpoint
	if rec.Stage != authorizing && rec.AuthorizationState != (authorizationState{}) {
		return nil, fmt.Errorf("%w: authorization state outside authorization", ErrMalformed)
	}
	if rec.Stage == authorizing {
		auth := rec.AuthorizationState
		if rec.View.Grant != authorizationCode || auth.State == "" || auth.ClientID == "" || !isCodeVerifier(auth.CodeVerifier) {
			return nil, fmt.Errorf("%w: incomplete authorization state", ErrMalformed)
		}
		if err := validateRedirectURI(auth.RedirectURI); err != nil {
			return nil, fmt.Errorf("%w: checkpoint redirect URI: %w", ErrMalformed, err)
		}
	}
	if rec.Stage < offered || rec.Stage > ended || rec.TargetIndex < 0 || rec.TargetIndex > len(rec.Targets) {
		return nil, fmt.Errorf("%w: invalid checkpoint state", ErrMalformed)
	}
	if rec.PendingBatch != nil && (rec.Stage != authorized || rec.Issuance == nil || rec.Issuance.State != issuance.StateStarted && saved.TerminalRecovery == nil || len(rec.PendingBatch.Credentials) == 0) {
		return nil, fmt.Errorf("%w: pending response outside a started issuance", ErrMalformed)
	}
	if rec.View.Grant != authorizationCode && rec.View.Grant != preAuthorizedCode && rec.View.Grant != refreshToken {
		return nil, fmt.Errorf("%w: checkpoint has no selected grant", ErrMalformed)
	}
	if rec.View.CredentialIssuer != rec.Metadata.CredentialIssuer || len(rec.View.Configurations) == 0 {
		return nil, fmt.Errorf("%w: checkpoint has inconsistent offer", ErrMalformed)
	}
	ids := make([]string, len(rec.View.Configurations))
	for i, config := range rec.View.Configurations {
		ids[i] = config.ID
	}
	if err := rec.Metadata.validateCapabilities(ids, c.options.KeyAttester != nil); err != nil {
		return nil, err
	}
	for _, endpoint := range []string{rec.Metadata.CredentialIssuer, rec.Metadata.CredentialEndpoint, rec.Authorization.Issuer, rec.Authorization.TokenEndpoint} {
		if err := c.verifyURL(endpoint, false); err != nil {
			return nil, err
		}
	}
	for _, endpoint := range []string{rec.Metadata.NonceEndpoint, rec.Metadata.DeferredEndpoint, rec.Metadata.NotificationEndpoint, rec.Authorization.AuthorizationEndpoint, rec.Authorization.PAREndpoint, rec.Authorization.ChallengeEndpoint} {
		if endpoint != "" {
			if err := c.verifyURL(endpoint, false); err != nil {
				return nil, err
			}
		}
	}
	if rec.Stage == authorized && (rec.Token.AccessToken == "" || rec.TargetIndex >= len(rec.Targets)) {
		return nil, fmt.Errorf("%w: authorized checkpoint has no remaining grant", ErrMalformed)
	}
	if rec.Token.AccessToken != "" {
		if err := verifyTokenType(rec.Token.Type, c.options.DPoP == DPoPPolicyRequired || rec.DPoP != nil); err != nil {
			return nil, err
		}
		if rec.Token.Type == "DPoP" && rec.DPoP == nil {
			return nil, fmt.Errorf("%w: checkpoint lost the DPoP key", ErrMalformed)
		}
	}
	if rec.Attestation != nil {
		if rec.Attestation.Instance.ID == "" || !slices.Contains(key.Algorithms(), rec.Attestation.Instance.Algorithm) {
			return nil, fmt.Errorf("%w: invalid client instance key", ErrMalformed)
		}
		if err := validateWalletAttestation(*rec.Attestation, rec.Authorization.Issuer); err != nil {
			return nil, err
		}
		if rec.Stage == authorizing && rec.AuthorizationState.ClientID != rec.Attestation.ClientID || rec.ClientID != "" && rec.ClientID != rec.Attestation.ClientID {
			return nil, fmt.Errorf("%w: client attestation ID mismatch", ErrMalformed)
		}
	}
	f := &Flow{registration: saved.Registration, grantID: rec.GrantID, refresh: rec.Refresh, attestation: rec.Attestation, authorizationState: rec.AuthorizationState, pendingBatch: rec.PendingBatch, clientID: rec.ClientID, tokenExpiresAt: rec.TokenExpiresAt, client: c, stage: rec.Stage, view: rec.View, grants: rec.Grants, metadata: rec.Metadata, authorization: rec.Authorization, snapshots: rec.Snapshots, token: tokenResponse(rec.Token), dpop: rec.DPoP, nonces: rec.Nonces, targets: rec.Targets, targetIndex: rec.TargetIndex}
	f.transactionID, f.notificationID, f.notified = rec.TransactionID, rec.NotificationID, rec.Notified
	f.unusedDPoP = saved.UnusedDPoP
	f.terminalRecovery = saved.TerminalRecovery
	f.pendingToken, f.requestContext, f.tokenExpiry, f.grantVersion = saved.PendingToken, *saved.RequestContext, saved.TokenExpiry, saved.GrantVersion
	if rec.Issuance != nil {
		is, err := issuance.Restore(*rec.Issuance)
		if err != nil {
			return nil, err
		}
		if is.CredentialIssuer() != rec.Metadata.CredentialIssuer {
			return nil, fmt.Errorf("%w: checkpoint issuance belongs to another issuer", ErrMalformed)
		}
		f.issuance = is
	}
	if rec.TransactionID != "" && (f.issuance == nil || f.issuance.State() != issuance.StateDeferred && f.stage != outcomeUnknown && f.pendingBatch == nil || rec.Metadata.DeferredEndpoint == "" || rec.TargetIndex >= len(rec.Targets)) {
		return nil, fmt.Errorf("%w: transaction outside deferred flow", ErrMalformed)
	}
	if f.stage == authorized && f.issuance != nil && f.issuance.State() == issuance.StateDeferred && rec.TransactionID == "" {
		return nil, fmt.Errorf("%w: deferred checkpoint has no transaction_id", ErrMalformed)
	}
	if err := f.validateRegistration(); err != nil {
		return nil, err
	}
	// A captured request may have reached the AS even when PAR left the stage offered.
	if f.dpop == nil && f.stage != ended && (f.stage != offered || f.requestContext.Known || header.Version < 3) {
		if c.options.DPoP == DPoPPolicyRequired {
			return nil, fmt.Errorf("%w: captured continuation has no DPoP key", wallet.ErrConfig)
		}
		if f.stage == offered || f.stage == authorizing {
			advertised, err := c.dpopAlgorithms(f.authorization.DPoPAlgorithms)
			if err != nil {
				return nil, err
			}
			if len(advertised) != 0 && c.issuances.GrantKeyStore() != nil {
				return nil, fmt.Errorf("%w: captured authorization cannot acquire DPoP", wallet.ErrConfig)
			}
		}
	}
	if f.dpop != nil || c.options.DPoPAlgorithm != "" {
		if err := f.validateSavedDPoP(); err != nil {
			return nil, err
		}
	}
	if err := f.validateTerminalRecovery(); err != nil {
		return nil, err
	}
	if err := f.validatePendingToken(); err != nil {
		return nil, err
	}
	if err := f.validateRefresh(); err != nil {
		return nil, err
	}
	if err := f.validateUnusedDPoP(); err != nil {
		return nil, err
	}
	return f, nil
}

type legacyTokenResponse struct {
	AccessToken  string               `json:"access_token"`
	Type         string               `json:"token_type"`
	ExpiresIn    int64                `json:"expires_in"`
	RefreshToken string               `json:"refresh_token"`
	Details      []tokenAuthorization `json:"authorization_details"`
}

type legacyRefreshGrant struct {
	Targets             []credentialTarget
	Token               string
	AuthorizationServer string
	DPoP                *key.Ref `json:",omitempty"`
}
