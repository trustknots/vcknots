package oid4vci

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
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

// checkpointVersion is the ordinary Flow's revision; an admitted Flow
// writes admittedCheckpointVersion, which ordinary revisions never read.
const (
	checkpointVersion         = 7
	admittedCheckpointVersion = 8
)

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

type checkpointV6 struct {
	checkpointV5
	UnusedClientInstance bool `json:",omitzero"`
}

// checkpointV7 names the flow's grant key allocations. FlowID exists before
// any key; RequestedKeys are uses allocated but not yet held; LegacyKeys are
// keys an older checkpoint named, which no allocation holds.
type checkpointV7 struct {
	checkpointV6
	FlowID        string
	RequestedKeys []key.Use `json:",omitempty"`
	LegacyKeys    []string  `json:",omitempty"`
}

// checkpointV8 is an admitted Flow: its admission with the fixed deadline,
// the grant ID an initial admission reserved, and the current child's
// committed attempt with the granted send whose answer is not recorded.
type checkpointV8 struct {
	checkpointV7
	Admission      issuance.Admitted
	ReservedGrant  string
	TargetAttempt  uint64
	TargetDispatch string
}

// Checkpoint encodes the flow in version 7, or an admitted Flow in version 8,
// including any codes, tokens and pending raw credentials it holds. The host
// must protect the bytes and enforce one-time use.
func (f *Flow) Checkpoint() ([]byte, error) {
	if err := f.validateSaved(); err != nil {
		return nil, err
	}
	rec := checkpoint{GrantID: f.grantID, Refresh: f.refresh, Attestation: f.attestation, AuthorizationState: f.authorizationState, PendingBatch: f.pendingBatch, ClientID: f.clientID, TokenExpiresAt: f.tokenExpiresAt, Version: checkpointVersion, Stage: f.stage, View: f.view, Grants: f.grants, Metadata: f.metadata, Authorization: f.authorization, Snapshots: f.snapshots, Token: checkpointToken(f.token), DPoP: f.dpop, Nonces: f.nonces, Targets: f.targets, TargetIndex: f.targetIndex}
	rec.TransactionID, rec.NotificationID, rec.Notified = f.transactionID, f.notificationID, f.notified
	if f.issuance != nil {
		is := f.issuance.Record()
		rec.Issuance = &is
	}
	v7 := checkpointV7{FlowID: f.id, RequestedKeys: f.requestedKeys, LegacyKeys: f.legacyKeys, checkpointV6: checkpointV6{UnusedClientInstance: f.unusedClientInstance, checkpointV5: checkpointV5{Registration: f.registration, checkpointV4: checkpointV4{checkpointV3: checkpointV3{checkpoint: rec, UnusedDPoP: f.unusedDPoP, PendingToken: f.pendingToken, RequestContext: &f.requestContext, TokenExpiry: f.tokenExpiry, GrantVersion: f.grantVersion}, TerminalRecovery: f.terminalRecovery}}}}
	var saved any = v7
	if f.admission != nil {
		v7.Version = admittedCheckpointVersion
		saved = checkpointV8{checkpointV7: v7, Admission: *f.admission, ReservedGrant: f.reservedGrant, TargetAttempt: f.targetAttempt, TargetDispatch: f.targetDispatch}
	}
	raw, err := json.Marshal(saved, json.Deterministic(true), json.FormatNilSliceAsNull(true), json.FormatNilMapAsNull(true), json.WithMarshalers(json.MarshalFunc(func(d time.Duration) ([]byte, error) { return json.Marshal(int64(d)) })))
	if err != nil {
		return nil, fmt.Errorf("oid4vci: checkpoint: %w", err)
	}
	return raw, nil
}

// validateSaved checks the state a checkpoint would save.
func (f *Flow) validateSaved() error {
	if err := f.validate(); err != nil {
		return err
	}
	if err := f.validateTerminalRecovery(); err != nil {
		return err
	}
	if err := f.validateUnusedInitialKeys(); err != nil {
		return err
	}
	if err := f.validatePendingToken(); err != nil {
		return err
	}
	if err := f.validateRefresh(); err != nil {
		return err
	}
	if err := f.validateAdmission(); err != nil {
		return err
	}
	return f.validatePendingBatchGrant()
}

// Restore rebuilds a Flow from versions 1 through 8 of [Flow.Checkpoint] without
// network or storage access. It validates the encoded state but relies on the host
// to verify its integrity and prevent replay. A version 8 Flow checks its
// admission with the receiving Client's Repository before each effect; the
// saved admission grants nothing by itself.
func (c *Client) Restore(raw []byte) (*Flow, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	var header struct{ Version int }
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, fmt.Errorf("%w: checkpoint header: %w", ErrMalformed, err)
	}
	if header.Version < 1 || header.Version > admittedCheckpointVersion {
		return nil, fmt.Errorf("%w: checkpoint version %d", credential.ErrSchema, header.Version)
	}
	var admitted checkpointV8
	current := &admitted.checkpointV7
	saved := &current.checkpointV6
	var legacy checkpointV2
	var destination any = current
	if header.Version == admittedCheckpointVersion {
		destination = &admitted
	} else if header.Version == 1 {
		destination = &legacy.legacyCheckpoint
	} else if header.Version == 2 {
		destination = &legacy
	} else if header.Version == 3 {
		destination = &saved.checkpointV3
	} else if header.Version == 4 {
		destination = &saved.checkpointV4
	} else if header.Version == 5 {
		destination = &saved.checkpointV5
	} else if header.Version == 6 {
		destination = saved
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
		if header.Version == admittedCheckpointVersion {
			for _, name := range []string{"Admission", "ReservedGrant", "TargetAttempt", "TargetDispatch"} {
				if len(members[name]) == 0 || bytes.Equal(members[name], []byte("null")) {
					return nil, fmt.Errorf("%w: missing checkpoint %s", ErrMalformed, name)
				}
			}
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
		if advertised, ok := rec.Metadata.Configurations[config.ID]; !ok || config.Format != advertised.Format {
			return nil, fmt.Errorf("%w: checkpoint configuration %q differs from issuer metadata", ErrMalformed, config.ID)
		}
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
		if _, err := validateWalletAttestation(*rec.Attestation, rec.Authorization.Issuer, time.Time{}); err != nil {
			return nil, err
		}
		if rec.Stage == authorizing && rec.AuthorizationState.ClientID != rec.Attestation.ClientID || rec.ClientID != "" && rec.ClientID != rec.Attestation.ClientID {
			return nil, fmt.Errorf("%w: client attestation ID mismatch", ErrMalformed)
		}
		if rec.Attestation.WalletManaged && (header.Version < 6 || !rec.Attestation.Generated) {
			return nil, fmt.Errorf("%w: invalid client instance key custody", ErrMalformed)
		}
		if (rec.Stage == offered || rec.Stage == authorizing) && c.attestationKeys(rec.Attestation) == nil {
			return nil, fmt.Errorf("%w: wallet attestation requires a key store", wallet.ErrConfig)
		}
	}
	f := &Flow{registration: saved.Registration, grantID: rec.GrantID, refresh: rec.Refresh, attestation: rec.Attestation, authorizationState: rec.AuthorizationState, pendingBatch: rec.PendingBatch, clientID: rec.ClientID, tokenExpiresAt: rec.TokenExpiresAt, client: c, stage: rec.Stage, view: rec.View, grants: rec.Grants, metadata: rec.Metadata, authorization: rec.Authorization, snapshots: rec.Snapshots, token: tokenResponse(rec.Token), dpop: rec.DPoP, nonces: rec.Nonces, targets: rec.Targets, targetIndex: rec.TargetIndex}
	f.transactionID, f.notificationID, f.notified = rec.TransactionID, rec.NotificationID, rec.Notified
	f.unusedDPoP = saved.UnusedDPoP
	f.unusedClientInstance = saved.UnusedClientInstance
	if err := f.restoreKeyCustody(header.Version, raw, *current); err != nil {
		return nil, err
	}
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
	if f.dpop == nil && f.stage != ended && !f.hasUnusedInitialKeys() && (f.stage != offered || f.requestContext.Known || header.Version < 3) {
		if c.options.DPoP == DPoPPolicyRequired {
			return nil, fmt.Errorf("%w: captured continuation has no DPoP key", wallet.ErrConfig)
		}
		if f.stage == offered || f.stage == authorizing {
			advertised, err := c.dpopAlgorithms(f.authorization.DPoPAlgorithms)
			if err != nil {
				return nil, err
			}
			if len(advertised) != 0 && c.grantKeys != nil {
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
	if err := f.validateUnusedInitialKeys(); err != nil {
		return nil, err
	}
	if header.Version == admittedCheckpointVersion {
		if err := f.restoreAdmission(admitted); err != nil {
			return nil, err
		}
	}
	if err := f.validateAdmission(); err != nil {
		return nil, err
	}
	if err := f.validatePendingBatchGrant(); err != nil {
		return nil, err
	}
	return f, nil
}

// restoreAdmission takes the saved admission and attaches its gate to the
// receiving Client's issuance operations without calling them: the
// Repository decides at each effect whether the admission still permits it.
func (f *Flow) restoreAdmission(saved checkpointV8) error {
	operations, ok := f.client.issuances.(admissionOperations)
	if !ok {
		return fmt.Errorf("%w: oid4vci: the issuance operations do not decide admissions", wallet.ErrConfig)
	}
	if err := saved.Admission.Validate(); err != nil {
		return fmt.Errorf("%w: checkpoint admission: %w", ErrMalformed, err)
	}
	admitted, ref := saved.Admission, saved.Admission.Ref
	f.admission = &admitted
	f.gate = func(ctx context.Context) error {
		_, err := operations.UpdateAdmissionStatus(ctx, ref)
		return err
	}
	f.reservedGrant, f.targetAttempt, f.targetDispatch = saved.ReservedGrant, saved.TargetAttempt, saved.TargetDispatch
	return nil
}

// validateAdmission checks that every fact naming an admission names the
// Flow's own, with its deadline: an ordinary Flow has none, and every child,
// terminal record and pending batch of an admitted Flow carries it. An
// initial admission's reserved grant, or the grant a refresh child captured,
// is the only grant its Flow and a pending batch with a grant can name, and a
// granted send belongs to a committed attempt of the current child.
func (f *Flow) validateAdmission() error {
	named := func(what string, admitted *issuance.Admitted) error {
		switch {
		case f.admission == nil && admitted == nil:
			return nil
		case f.admission == nil:
			return fmt.Errorf("%w: checkpoint %s names an admission the Flow lacks", ErrMalformed, what)
		case admitted == nil || admitted.Ref != f.admission.Ref || !admitted.Deadline.Equal(f.admission.Deadline):
			return fmt.Errorf("%w: checkpoint %s differs from the Flow's admission", ErrMalformed, what)
		}
		return nil
	}
	if f.issuance != nil {
		var child *issuance.Admitted
		if admitted, ok := f.issuance.Admission(); ok {
			child = &admitted
		}
		if err := named("issuance", child); err != nil {
			return err
		}
	}
	if f.terminalRecovery != nil {
		if err := named("terminal recovery", f.terminalRecovery.Record.Admission); err != nil {
			return err
		}
	}
	if f.pendingBatch != nil {
		var batch *issuance.Admitted
		if ref := f.pendingBatch.Admission; ref != nil {
			batch = &issuance.Admitted{Ref: *ref}
			if f.admission != nil {
				batch.Deadline = f.admission.Deadline
			}
		}
		if err := named("pending batch", batch); err != nil {
			return err
		}
	}
	if f.admission == nil {
		if f.reservedGrant != "" || f.targetAttempt != 0 || f.targetDispatch != "" {
			return fmt.Errorf("%w: admission state without an admission", ErrMalformed)
		}
		return nil
	}
	// fixed is the only grant ID the Flow can write: the one the initial
	// admission reserved, or the one the refresh child captured.
	fixed := f.reservedGrant
	if f.view.Grant == refreshToken {
		if f.reservedGrant != "" {
			return fmt.Errorf("%w: a refresh admission reserves no grant", ErrMalformed)
		}
		// validateRefresh already holds the Flow's grant to the child's.
		fixed = f.grantID
	} else if !isExactText(f.reservedGrant) {
		return fmt.Errorf("%w: an initial admission has no reserved grant", ErrMalformed)
	}
	if f.grantID != "" && f.grantID != fixed || f.pendingBatch != nil && f.pendingBatch.GrantID != "" && f.pendingBatch.GrantID != fixed {
		return fmt.Errorf("%w: the grant differs from the admission's fixed grant", ErrMalformed)
	}
	if f.pendingBatch != nil && f.pendingBatch.Grant != nil && (!isExactText(fixed) || f.grantID != fixed || f.pendingBatch.GrantID != fixed) {
		return fmt.Errorf("%w: the pending grant lost the admission's fixed grant", ErrMalformed)
	}
	if f.targetDispatch != "" && (f.issuance == nil || f.targetAttempt == 0 || !isExactText(f.targetDispatch)) {
		return fmt.Errorf("%w: invalid admitted target attempt", ErrMalformed)
	}
	return nil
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

// restoreKeyCustody restores the flow's allocation identity. A version 7
// checkpoint carries it. An older one predates allocations: its held keys are
// legacy keys deleted by ID, and its flow ID derives from the checkpoint's
// RFC 8785 form with every number kept as written, so a host that changes only
// whitespace, member order or string escapes names the same allocations.
// RFC 8785 alone would round integers past 2^53, such as GrantVersion.
func (f *Flow) restoreKeyCustody(version int, raw []byte, saved checkpointV7) error {
	if version < 7 {
		canonical := jsontext.Value(slices.Clone(raw))
		if err := canonical.Canonicalize(jsontext.CanonicalizeRawInts(false), jsontext.CanonicalizeRawFloats(false)); err != nil {
			return fmt.Errorf("%w: checkpoint: %w", ErrMalformed, err)
		}
		sum := sha256.Sum256(canonical)
		f.id = "checkpoint-" + base64.RawURLEncoding.EncodeToString(sum[:])
		if f.dpop != nil {
			f.legacyKeys = append(f.legacyKeys, f.dpop.ID)
		}
		if f.attestation != nil && f.attestation.WalletManaged {
			f.legacyKeys = append(f.legacyKeys, f.attestation.Instance.ID)
		}
		return nil
	}
	if !isExactText(saved.FlowID) {
		return fmt.Errorf("%w: checkpoint has no flow ID", ErrMalformed)
	}
	f.id = saved.FlowID
	for n, use := range saved.RequestedKeys {
		if use != key.UseDPoP && use != key.UseClientInstance || slices.Contains(saved.RequestedKeys[:n], use) {
			return fmt.Errorf("%w: invalid requested grant key", ErrMalformed)
		}
		if use == key.UseDPoP && f.dpop != nil || use == key.UseClientInstance && f.attestation != nil && f.attestation.WalletManaged {
			return fmt.Errorf("%w: requested grant key is already held", ErrMalformed)
		}
	}
	f.requestedKeys = saved.RequestedKeys
	for n, id := range saved.LegacyKeys {
		held := f.dpop != nil && f.dpop.ID == id || f.attestation != nil && f.attestation.WalletManaged && f.attestation.Instance.ID == id
		if !held || slices.Contains(saved.LegacyKeys[:n], id) {
			return fmt.Errorf("%w: legacy grant key is not held by this flow", ErrMalformed)
		}
	}
	f.legacyKeys = saved.LegacyKeys
	return nil
}
