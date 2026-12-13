package oid4vci

import (
	"bytes"
	"context"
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

const (
	checkpointVersion  = "1.0.0"
	checkpointOrdinary = "ordinary"
	checkpointAdmitted = "admitted"
)

type checkpointToken tokenResponse

type checkpoint struct {
	GrantID            string
	Refresh            *refreshGrant      `json:",omitempty"`
	Attestation        *walletAttestation `json:",omitempty"`
	AuthorizationState authorizationState

	PendingBatch         *wallet.Batch   `json:",omitempty"`
	TransactionID        string          `json:",omitempty"`
	NotificationID       string          `json:",omitempty"`
	Notified             map[string]bool `json:",omitempty"`
	ClientID             string
	TokenExpiresAt       time.Time
	Version              string `json:"version"`
	Mode                 string
	Stage                stage
	Issuance             *issuance.Record
	View                 OfferView
	Grants               map[string]offerGrant
	Metadata             issuerMetadata
	Authorization        authorizationMetadata
	Snapshots            map[string]credential.IssuanceSnapshot
	Token                checkpointToken
	DPoP                 *key.Ref
	Nonces               map[string]string
	Targets              []credentialTarget
	TargetIndex          int
	UnusedDPoP           *unusedDPoPKey        `json:",omitempty"`
	PendingToken         *pendingTokenResponse `json:",omitempty"`
	RequestContext       *tokenRequestContext
	TokenExpiry          string
	GrantVersion         uint64
	TerminalRecovery     *terminalRecovery
	Registration         *registrationBinding `json:",omitempty"`
	UnusedClientInstance bool                 `json:",omitzero"`
	FlowID               string
	RequestedKeys        []key.Use `json:",omitempty"`
}

type admittedCheckpoint struct {
	checkpoint
	Admission      issuance.Admitted
	ReservedGrant  string
	TargetAttempt  uint64
	TargetDispatch string
}

// Checkpoint encodes the flow, including any codes, tokens, and pending raw
// credentials. The host must protect the bytes and enforce one-time use.
func (f *Flow) Checkpoint() ([]byte, error) {
	if err := f.validateSaved(); err != nil {
		return nil, err
	}
	rec := checkpoint{
		GrantID: f.grantID, Refresh: f.refresh, Attestation: f.attestation,
		AuthorizationState: f.authorizationState, PendingBatch: f.pendingBatch,
		TransactionID: f.transactionID, NotificationID: f.notificationID, Notified: f.notified,
		ClientID: f.clientID, TokenExpiresAt: f.tokenExpiresAt, Version: checkpointVersion, Mode: checkpointOrdinary,
		Stage: f.stage, View: f.view, Grants: f.grants, Metadata: f.metadata,
		Authorization: f.authorization, Snapshots: f.snapshots, Token: checkpointToken(f.token),
		DPoP: f.dpop, Nonces: f.nonces, Targets: f.targets, TargetIndex: f.targetIndex,
		UnusedDPoP: f.unusedDPoP, PendingToken: f.pendingToken, RequestContext: &f.requestContext,
		TokenExpiry: f.tokenExpiry, GrantVersion: f.grantVersion, TerminalRecovery: f.terminalRecovery,
		Registration: f.registration, UnusedClientInstance: f.unusedClientInstance,
		FlowID: f.id, RequestedKeys: f.requestedKeys,
	}
	if f.issuance != nil {
		is := f.issuance.Record()
		rec.Issuance = &is
	}
	var saved any = rec
	if f.admission != nil {
		rec.Mode = checkpointAdmitted
		saved = admittedCheckpoint{
			checkpoint: rec, Admission: *f.admission, ReservedGrant: f.reservedGrant,
			TargetAttempt: f.targetAttempt, TargetDispatch: f.targetDispatch,
		}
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

// Restore rebuilds a Flow from [Flow.Checkpoint] without network or storage
// access. The host must verify integrity and prevent replay. A restored
// admission is checked with the repository before each external effect.
func (c *Client) Restore(raw []byte) (*Flow, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	var header struct {
		Version string `json:"version"`
		Mode    string
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, fmt.Errorf("%w: checkpoint header: %w", ErrMalformed, err)
	}
	if header.Version != checkpointVersion {
		return nil, fmt.Errorf("%w: checkpoint version %q", credential.ErrSchema, header.Version)
	}
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, err
	}
	for _, name := range []string{"RequestContext", "TokenExpiry", "GrantVersion", "FlowID"} {
		if len(members[name]) == 0 || bytes.Equal(members[name], []byte("null")) {
			return nil, fmt.Errorf("%w: missing checkpoint %s", ErrMalformed, name)
		}
	}
	if len(members["TerminalRecovery"]) == 0 {
		return nil, fmt.Errorf("%w: missing checkpoint TerminalRecovery", ErrMalformed)
	}
	if bytes.Equal(members["Registration"], []byte("null")) {
		return nil, fmt.Errorf("%w: null checkpoint registration", ErrMalformed)
	}
	var rec checkpoint
	var admitted admittedCheckpoint
	var destination any = &rec
	switch header.Mode {
	case checkpointOrdinary:
	case checkpointAdmitted:
		for _, name := range []string{"Admission", "ReservedGrant", "TargetAttempt", "TargetDispatch"} {
			if len(members[name]) == 0 || bytes.Equal(members[name], []byte("null")) {
				return nil, fmt.Errorf("%w: missing checkpoint %s", ErrMalformed, name)
			}
		}
		destination = &admitted
	default:
		return nil, fmt.Errorf("%w: unknown checkpoint mode %q", ErrMalformed, header.Mode)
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
	if header.Mode == checkpointAdmitted {
		rec = admitted.checkpoint
	}
	if err := c.validateRegistrationBinding(rec.Registration); err != nil {
		return nil, err
	}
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
	if rec.PendingBatch != nil && (rec.Stage != authorized || rec.Issuance == nil || rec.Issuance.State != issuance.StateStarted && rec.TerminalRecovery == nil || len(rec.PendingBatch.Credentials) == 0) {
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
		if rec.Attestation.WalletManaged && !rec.Attestation.Generated {
			return nil, fmt.Errorf("%w: invalid client instance key custody", ErrMalformed)
		}
		if (rec.Stage == offered || rec.Stage == authorizing) && c.attestationKeys(rec.Attestation) == nil {
			return nil, fmt.Errorf("%w: wallet attestation requires a key store", wallet.ErrConfig)
		}
	}
	f := &Flow{registration: rec.Registration, grantID: rec.GrantID, refresh: rec.Refresh, attestation: rec.Attestation, authorizationState: rec.AuthorizationState, pendingBatch: rec.PendingBatch, clientID: rec.ClientID, tokenExpiresAt: rec.TokenExpiresAt, client: c, stage: rec.Stage, view: rec.View, grants: rec.Grants, metadata: rec.Metadata, authorization: rec.Authorization, snapshots: rec.Snapshots, token: tokenResponse(rec.Token), dpop: rec.DPoP, nonces: rec.Nonces, targets: rec.Targets, targetIndex: rec.TargetIndex}
	f.transactionID, f.notificationID, f.notified = rec.TransactionID, rec.NotificationID, rec.Notified
	f.unusedDPoP = rec.UnusedDPoP
	f.unusedClientInstance = rec.UnusedClientInstance
	if err := f.restoreKeyCustody(rec); err != nil {
		return nil, err
	}
	f.terminalRecovery = rec.TerminalRecovery
	f.pendingToken, f.requestContext, f.tokenExpiry, f.grantVersion = rec.PendingToken, *rec.RequestContext, rec.TokenExpiry, rec.GrantVersion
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
	if f.dpop == nil && f.stage != ended && !f.hasUnusedInitialKeys() && (f.stage != offered || f.requestContext.Known) {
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
	if header.Mode == checkpointAdmitted {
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
func (f *Flow) restoreAdmission(saved admittedCheckpoint) error {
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

func (f *Flow) restoreKeyCustody(saved checkpoint) error {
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
	return nil
}
