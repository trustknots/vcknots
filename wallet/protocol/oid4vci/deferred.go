package oid4vci

import (
	"context"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet/issuance"
)

// RequestDeferredCredential polls the saved transaction when [Flow.NextAttemptAt] is due.
// If a response is already pending, it retries processing that batch instead of polling.
// After the batch completes, call [Flow.RequestCredentials] to request any remaining datasets.
func (f *Flow) RequestDeferredCredential(ctx context.Context) error {
	if f != nil && f.unusedDPoP != nil && f.issuance != nil && f.issuance.State() == issuance.StateCompleted {
		return f.deleteUnusedDPoP(ctx)
	}
	if f != nil && f.pendingBatch != nil {
		if err := f.validate(); err != nil {
			return err
		}
		if err := f.client.validate(); err != nil {
			return err
		}
		_, err := f.receiveBatch(ctx)
		return err
	}
	if err := f.requireStep(deferredCredentialRequest); err != nil {
		return err
	}
	if err := f.client.validate(); err != nil {
		return err
	}
	if f.transactionID == "" || f.metadata.DeferredEndpoint == "" || f.targetIndex >= len(f.targets) {
		return fmt.Errorf("%w: no deferred transaction", ErrMalformed)
	}
	if err := f.accessTokenError(); err != nil {
		return err
	}
	next, err := issuance.Restore(f.issuance.Record())
	if err != nil {
		return err
	}
	if err := f.client.issuances.Resume(next); err != nil {
		return err
	}
	raw, contentType, encryption, err := f.encodeCredentialRequest(map[string]any{"transaction_id": f.transactionID})
	if err != nil {
		return err
	}
	previous := f.issuance
	f.issuance = next
	resp, err := f.post(ctx, f.metadata.DeferredEndpoint, contentType, raw, resourceRequest)
	if err != nil {
		if errors.Is(err, ErrRefused) {
			return f.refuse(ctx, err)
		}
		if f.stage == authorized {
			f.issuance = previous
		}
		return err
	}
	target := f.targets[f.targetIndex]
	_, err = f.receiveCredentialResponse(ctx, resp, target, f.metadata.Configurations[target.ConfigurationID], encryption, f.transactionID)
	return err
}
