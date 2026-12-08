package oid4vci

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/trustknots/vcknots/wallet/key"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
)

type terminalRecovery struct {
	TargetIndex int
	Record      issuance.Record
}

func (f *Flow) validateTerminalBatch(record issuance.Record) error {
	is, err := issuance.Restore(record)
	if err != nil {
		return err
	}
	if f.pendingBatch == nil || is.State() != issuance.StateStarted || len(record.Issued) == 0 || f.targetIndex < 0 || f.targetIndex >= len(f.targets) {
		return fmt.Errorf("%w: incomplete terminal continuation", ErrMalformed)
	}
	batch, target := f.pendingBatch, f.targets[f.targetIndex]
	if record.CredentialIssuer != f.metadata.CredentialIssuer || batch.CredentialIdentifier != record.CredentialIdentifier || target.Identifier != batch.CredentialIdentifier || target.ConfigurationID != batch.ConfigurationID || len(batch.Credentials) != len(record.Issued) {
		return fmt.Errorf("%w: terminal batch identity differs", wallet.ErrConflict)
	}
	if record.Refresh != nil && (record.Refresh.ConfigurationID != target.ConfigurationID || f.refresh == nil) || record.Refresh == nil && f.refresh != nil {
		return fmt.Errorf("%w: terminal refresh identity differs", wallet.ErrConflict)
	}
	for n, raw := range batch.Credentials {
		sum := sha256.Sum256(raw)
		if credential.ID(base64.RawURLEncoding.EncodeToString(sum[:])) != record.Issued[n].ID {
			return fmt.Errorf("%w: terminal batch bytes differ", wallet.ErrConflict)
		}
	}
	return nil
}

func (f *Flow) validateTerminalRecovery() error {
	if f.terminalRecovery == nil {
		return nil
	}
	slot := f.terminalRecovery
	if f.stage != authorized || f.hasUnusedInitialKeys() || f.issuance == nil || slot.TargetIndex != f.targetIndex {
		return fmt.Errorf("%w: terminal recovery cursor differs", ErrMalformed)
	}
	if err := f.validateTerminalBatch(slot.Record); err != nil {
		return err
	}
	outer, prior := f.issuance.Record(), slot.Record
	if outer.State != issuance.StateCompleted && outer.State != issuance.StateFailed {
		return fmt.Errorf("%w: terminal recovery has no terminal projection", ErrMalformed)
	}
	if outer.State == issuance.StateCompleted && (!slices.Equal(outer.Issued, prior.Issued) || outer.CredentialIdentifier != prior.CredentialIdentifier) {
		return fmt.Errorf("%w: terminal recovery result differs", ErrMalformed)
	}
	outer.State, outer.Issued, outer.CredentialIdentifier, outer.NotBefore = prior.State, prior.Issued, prior.CredentialIdentifier, prior.NotBefore
	if !reflect.DeepEqual(outer, prior) {
		return fmt.Errorf("%w: terminal recovery issuance differs", ErrMalformed)
	}
	return nil
}

func (f *Flow) advanceTerminal(ctx context.Context, is *issuance.Issuance) error {
	next := *f
	next.pendingBatch, next.terminalRecovery, next.transactionID, next.notificationID = nil, nil, "", ""
	next.targetIndex++
	next.stage = authorized
	next.issuance = nil
	if next.targetIndex == len(next.targets) {
		next.stage, next.issuance = ended, is
		if next.refresh == nil && next.token.RefreshToken == "" {
			next.markUnusedInitialKeys()
		}
	}
	if err := next.validateSaved(); err != nil {
		return err
	}
	if err := f.advanceTarget(ctx, is.ID()); err != nil {
		return err
	}
	*f = next
	if f.hasUnusedInitialKeys() {
		return f.deleteUnusedInitialKeys(context.WithoutCancel(ctx))
	}
	return nil
}

func (f *Flow) refuse(ctx context.Context, cause error) error {
	if f.pendingBatch != nil {
		return cause
	}
	if f.issuance != nil && f.issuance.State() != issuance.StateFailed && f.issuance.State() != issuance.StateCompleted {
		next, err := issuance.Restore(f.issuance.Record())
		if err != nil {
			return errors.Join(cause, err)
		}
		event, err := f.client.issuances.Fail(context.WithoutCancel(ctx), next, cause)
		if err != nil {
			return errors.Join(cause, err)
		}
		f.issuance = next
		if event.ID != "" {
			f.notify(ctx, event)
		}
	}
	f.stage = ended
	f.authorizationState = authorizationState{}
	f.pendingBatch, f.terminalRecovery, f.transactionID = nil, nil, ""
	if (f.pendingToken == nil || f.pendingToken.Origin == "initial" && f.pendingToken.Disposition == "initial_authorized") &&
		f.refresh == nil && f.grantVersion == 0 && (f.token.RefreshToken == "" || f.targetIndex == 0) &&
		(f.issuance == nil || f.issuance.State() == issuance.StateFailed) {
		f.markUnusedInitialKeys()
	}
	if f.hasUnusedInitialKeys() {
		cause = errors.Join(cause, f.deleteUnusedInitialKeys(context.WithoutCancel(ctx)))
	}
	return errors.Join(cause, f.abandonRequestedKeys(context.WithoutCancel(ctx)))
}

// allocateGrantKey requests the flow's key for spec.Use. The use stays
// requested until the flow holds the key, so its end can abandon it.
func (f *Flow) allocateGrantKey(ctx context.Context, spec key.Spec) (key.Ref, error) {
	if err := f.gate.checkBeforeEffect(ctx); err != nil {
		return key.Ref{}, err
	}
	if !slices.Contains(f.requestedKeys, spec.Use) {
		f.requestedKeys = append(f.requestedKeys, spec.Use)
	}
	ref, err := f.client.issuances.AllocateGrantKey(ctx, f.id, spec)
	if err != nil {
		return key.Ref{}, err
	}
	if ref.ID == "" || ref.Algorithm != spec.Algorithm {
		return key.Ref{}, fmt.Errorf("%w: invalid %v key", ErrMalformed, spec.Use)
	}
	return ref, nil
}

// held records that the flow now holds its key for use.
func (f *Flow) held(use key.Use) {
	f.requestedKeys = slices.DeleteFunc(f.requestedKeys, func(u key.Use) bool { return u == use })
}

// abandonRequestedKeys releases keys the flow requested but never held.
func (f *Flow) abandonRequestedKeys(ctx context.Context) error {
	var errs []error
	for _, use := range slices.Clone(f.requestedKeys) {
		if err := f.client.issuances.AbandonGrantKey(ctx, f.id, use, ""); err != nil {
			errs = append(errs, fmt.Errorf("abandon requested %v key: %w", use, err))
			continue
		}
		f.held(use)
	}
	return errors.Join(errs...)
}

// discardGrantKey removes an unused key the flow holds: by its allocation,
// or by ID when a version 1 to 6 checkpoint named it.
func (f *Flow) discardGrantKey(ctx context.Context, use key.Use, id string) error {
	if slices.Contains(f.legacyKeys, id) {
		return f.client.issuances.DeleteUnallocatedGrantKey(ctx, id)
	}
	return f.client.issuances.AbandonGrantKey(ctx, f.id, use, id)
}

func (f *Flow) hasUnusedInitialKeys() bool {
	return f != nil && (f.unusedDPoP != nil || f.unusedClientInstance)
}

func (f *Flow) markUnusedInitialKeys() {
	if f.dpop != nil {
		f.unusedDPoP = &unusedDPoPKey{ID: f.dpop.ID}
	}
	f.unusedClientInstance = f.attestation != nil && f.attestation.WalletManaged
	if f.hasUnusedInitialKeys() {
		f.pendingToken = nil
		f.stage = outcomeUnknown
	}
}

func (f *Flow) validateUnusedInitialKeys() error {
	if !f.hasUnusedInitialKeys() {
		return nil
	}
	if f.pendingToken != nil || f.stage != outcomeUnknown || f.refresh != nil || f.view.Grant == refreshToken || f.pendingBatch != nil || f.terminalRecovery != nil || f.transactionID != "" {
		return fmt.Errorf("%w: unused keys outside terminal initial issuance", ErrMalformed)
	}
	if f.issuance != nil && f.issuance.State() == issuance.StateCompleted {
		if len(f.targets) == 0 || f.targetIndex != len(f.targets) || f.token.RefreshToken != "" || f.grantID != "" || f.grantVersion != 0 {
			return fmt.Errorf("%w: completed issuance still needs its grant keys", ErrMalformed)
		}
	} else if f.targetIndex > 0 && f.token.RefreshToken != "" || f.issuance != nil && f.issuance.State() != issuance.StateFailed {
		return fmt.Errorf("%w: unused keys outside initial refusal", ErrMalformed)
	}
	if f.unusedClientInstance && (f.attestation == nil || !f.attestation.Generated || !f.attestation.WalletManaged || f.grantVersion != 0) {
		return fmt.Errorf("%w: unused client instance key is not held by this flow", ErrMalformed)
	}
	if f.unusedDPoP == nil {
		return nil
	}
	if f.dpop == nil || f.unusedDPoP.ID == "" || f.unusedDPoP.ID != f.dpop.ID || f.dpop.Algorithm.SignatureSize() == 0 {
		return fmt.Errorf("%w: unused DPoP key reference mismatch", ErrMalformed)
	}
	if _, err := f.dpop.Public.Thumbprint(); err != nil {
		return fmt.Errorf("%w: unused DPoP key: %w", ErrMalformed, err)
	}
	return nil
}

func (f *Flow) deleteUnusedInitialKeys(ctx context.Context) error {
	if err := f.validateUnusedInitialKeys(); err != nil {
		return err
	}
	if f.client == nil || f.client.issuances == nil {
		return fmt.Errorf("%w: unused keys require issuance operations", wallet.ErrConfig)
	}
	if f.client.grantKeys == nil {
		return fmt.Errorf("%w: unused keys require a key store", wallet.ErrConfig)
	}
	if f.unusedDPoP != nil {
		if err := f.discardGrantKey(ctx, key.UseDPoP, f.unusedDPoP.ID); err != nil {
			return fmt.Errorf("delete unused issuance keys: %w", err)
		}
	}
	if f.unusedClientInstance {
		if err := f.discardGrantKey(ctx, key.UseClientInstance, f.attestation.Instance.ID); err != nil {
			return fmt.Errorf("delete unused issuance keys: %w", err)
		}
	}
	if f.unusedDPoP != nil {
		f.unusedDPoP, f.dpop = nil, nil
	}
	if f.unusedClientInstance {
		f.unusedClientInstance, f.attestation = false, nil
	}
	f.stage = ended
	f.token = tokenResponse{}
	return nil
}
