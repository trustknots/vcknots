package oid4vci

import (
	"context"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/issuance"
)

// RequestCredentials requests the remaining authorized datasets in order.
// Each completed batch is committed separately and remains stored if a later batch fails.
// The flow retries processing a pending credential response before requesting another batch.
// A deferred response pauses the flow for [Flow.RequestDeferredCredential].
//
// A call that recovers a token or reconciles an already committed batch can return nil
// before requesting the remaining datasets. Call RequestCredentials again to continue
// after that recovery or after completing a deferred batch if targets remain.
// After completion or refusal with pending DPoP key cleanup, the call only retries that deletion.
func (f *Flow) RequestCredentials(ctx context.Context) error {
	if f != nil && f.unusedDPoP != nil {
		return f.deleteUnusedDPoP(ctx)
	}
	if f != nil && f.pendingToken != nil && f.pendingToken.Disposition != "current" && f.pendingToken.Disposition != "initial_authorized" {
		if err := f.validate(); err != nil {
			return err
		}
		if err := f.client.validate(); err != nil {
			return err
		}
		if err := f.validatePendingToken(); err != nil {
			return err
		}
		return f.recoverToken(ctx)
	}
	if f != nil && f.pendingBatch != nil {
		if err := f.validate(); err != nil {
			return err
		}
		if err := f.client.validate(); err != nil {
			return err
		}
		recovered, err := f.receiveBatch(ctx)
		if err != nil || recovered || f.stage == ended {
			return err
		}
	}
	if err := f.requireStep(credentialRequestStep); err != nil {
		return err
	}
	if err := f.client.validate(); err != nil {
		return err
	}
	if err := f.accessTokenError(); err != nil {
		return err
	}
	if f.token.AccessToken == "" || len(f.targets) == 0 {
		return fmt.Errorf("%w: access token has no credential grant", ErrMalformed)
	}
	for f.targetIndex < len(f.targets) {
		target := f.targets[f.targetIndex]
		config := f.metadata.Configurations[target.ConfigurationID]
		if f.issuance == nil {
			is, err := f.client.issuances.Begin(f.metadata.CredentialIssuer, nil)
			if err != nil {
				return err
			}
			f.issuance = is
		}
		proof, capacity, err := f.bindKeys(ctx, config)
		if err != nil {
			return err
		}
		recovered, err := f.requestCredentialBatch(ctx, target, config, proof, capacity)
		if err != nil || recovered {
			return err
		}
		if f.issuance != nil && f.issuance.State() == issuance.StateDeferred {
			return nil
		}
	}
	f.stage = ended
	return nil
}

func (f *Flow) requestCredentialBatch(ctx context.Context, target credentialTarget, config configuration, proof *keyProof, capacity int) (recovered bool, err error) {
	grant := credentialGrant{BatchSize: capacity}
	for _, detail := range f.token.Details {
		if detail.ConfigurationID == target.ConfigurationID {
			grant.Identifiers = append(grant.Identifiers, detail.Identifiers...)
		}
	}

	if err := verifyCredentialRequest(credentialRequest{Identifier: target.Identifier, ProofCount: len(f.issuance.BoundKeys())}, grant); err != nil {
		return false, err
	}
	for attempt := 0; ; attempt++ {
		nonce, err := f.requestNonce(ctx)
		if err != nil {
			return false, err
		}
		proofs, err := f.signProofs(ctx, config, nonce, proof)
		if err != nil {
			return false, err
		}
		request := map[string]any{}
		if target.Identifier != "" {
			request["credential_identifier"] = target.Identifier
		} else {
			request["credential_configuration_id"] = target.ConfigurationID
		}
		if len(proofs) != 0 {
			request["proofs"] = proofs
		}
		raw, contentType, encryption, err := f.encodeCredentialRequest(request)
		if err != nil {
			return false, err
		}
		resp, err := f.post(ctx, f.metadata.CredentialEndpoint, contentType, raw, resourceRequest)
		if err != nil {
			var failure *endpointError
			if errors.As(err, &failure) && failure.Code == "invalid_nonce" {
				f.stage = authorized
				if attempt == 0 {
					continue
				}
				return false, f.refuse(ctx, err)
			}
			if errors.Is(err, ErrRefused) {
				return false, f.refuse(ctx, err)
			}
			return false, err
		}
		return f.receiveCredentialResponse(ctx, resp, target, config, encryption, "")
	}
}

func (f *Flow) receiveBatch(ctx context.Context) (recovered bool, err error) {
	if f.issuance == nil || f.pendingBatch == nil {
		return false, fmt.Errorf("%w: missing pending issuance", ErrMalformed)
	}
	if err := f.validateTerminalRecovery(); err != nil {
		return false, err
	}
	prior := f.issuance.Record()
	if f.terminalRecovery != nil {
		prior = f.terminalRecovery.Record
	}
	next, err := issuance.Restore(f.issuance.Record())
	if err != nil {
		return false, err
	}
	result, err := f.client.issuances.ReceiveIssuedBatch(ctx, next, *f.pendingBatch)
	if result.GrantVersion != 0 {
		f.grantVersion = result.GrantVersion
	}
	unknownGrantVersion := f.refresh == nil && f.token.RefreshToken != "" && f.targetIndex+1 < len(f.targets) && f.grantVersion == 0
	// The original Add acknowledgment remains required after a new terminal decision.
	if result.Terminal != nil && (!result.Terminal.NewDecision || result.Terminal.State == issuance.StateCompleted && unknownGrantVersion) {
		end := *result.Terminal
		if end.Mode != issuance.EndModeReconcile || len(end.HolderKeys)+len(end.GrantKeys) != 0 {
			return false, errors.Join(err, issuance.ErrTransition)
		}
		if end.State == issuance.StateCompleted && len(prior.Issued) == 0 {
			return false, errors.Join(err, fmt.Errorf("%w: original verified issuance record is missing", wallet.ErrUnavailable))
		}
		if next.State() != end.State || next.ID() != end.ID || end.Dataset != next.Dataset(prior.CredentialIdentifier) {
			return false, errors.Join(err, wallet.ErrConflict)
		}
		if end.State == issuance.StateFailed {
			f.issuance = next
			f.pendingBatch, f.terminalRecovery, f.transactionID, f.notificationID = nil, nil, "", ""
			f.stage = ended
			return false, err
		}
		if match := f.validateTerminalBatch(prior); match != nil {
			return false, errors.Join(err, match)
		}
		if len(end.CredentialIDs) != len(prior.Issued) {
			return false, errors.Join(err, wallet.ErrConflict)
		}
		for n, id := range end.CredentialIDs {
			if id != prior.Issued[n].ID {
				return false, errors.Join(err, wallet.ErrConflict)
			}
		}
		f.issuance = next
		f.terminalRecovery = &terminalRecovery{TargetIndex: f.targetIndex, Record: prior}
		if unknownGrantVersion {
			return false, errors.Join(err, fmt.Errorf("%w: original Add grant version is unknown", wallet.ErrUnavailable))
		}
		return true, f.advanceTerminal(ctx, next)
	}
	if f.terminalRecovery != nil {
		return false, errors.Join(err, issuance.ErrTransition)
	}
	f.issuance = next
	if result.Failed != nil {
		f.pendingBatch, f.transactionID = nil, ""
		f.stage = ended
		f.notify(ctx, *result.Failed)
		return false, f.refuse(ctx, err)
	}
	if len(result.Events) > 0 {
		event := issuance.Completed{ID: f.issuance.ID()}
		f.notify(ctx, event)
		return false, f.advanceTerminal(ctx, next)
	}
	f.stage = authorized
	return false, err
}
