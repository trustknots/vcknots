package oid4vci

import (
	"context"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/encryption"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/wire"
)

// RequestCredentials requests the remaining authorized datasets in order.
// Each completed batch is committed separately and remains stored if a later batch fails.
// The flow retries processing a pending credential response before requesting another batch.
// A deferred response pauses the flow for [Flow.RequestDeferredCredential].
//
// A call that recovers a token or reconciles an already committed batch can return nil
// before requesting the remaining datasets. Call RequestCredentials again to continue
// after that recovery or after completing a deferred batch if targets remain.
// After completion or refusal with unused keys, the call retries their deletion.
func (f *Flow) RequestCredentials(ctx context.Context) error {
	if handled, err := f.resumeTarget(ctx, wallet.EntryRequest); handled || err != nil {
		return err
	}
	if f.hasUnusedInitialKeys() {
		return f.deleteUnusedInitialKeys(ctx)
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
	if err := f.pinRefreshFormat(ctx); err != nil {
		return err
	}
	for f.targetIndex < len(f.targets) {
		target := f.targets[f.targetIndex]
		config := f.metadata.Configurations[target.ConfigurationID]
		if f.issuance == nil {
			var types []string
			if config.Format == "mso_mdoc" {
				types = []string{config.DocType}
			}
			is, err := f.beginChild(ctx, types)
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
		if f.admission != nil && f.targetIndex < len(f.targets) {
			if handled, err := f.resumeTarget(ctx, wallet.EntryRequest); handled || err != nil {
				return err
			}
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
		nonce, err := f.requestCredentialNonce(ctx)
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
		raw, contentType, responseKey, err := encryption.EncodeRequest(request, f.metadata.RequestEncryption, f.metadata.ResponseEncryption)
		if err != nil {
			return false, err
		}
		f.sending = wallet.OperationRequest
		resp, err := f.post(ctx, f.metadata.CredentialEndpoint, contentType, raw, resourceRequest)
		f.sending = 0
		if err != nil {
			var failure *endpointError
			if errors.As(err, &failure) && failure.Code == "invalid_nonce" {
				f.stage = authorized
				if attempt == 0 {
					if err := f.answer(ctx, wallet.TargetOutcome{Kind: wallet.OutcomeRetry}); err != nil {
						return false, err
					}
					continue
				}
				return false, f.refuse(ctx, err)
			}
			if errors.Is(err, ErrRefused) {
				return false, f.refuse(ctx, err)
			}
			return false, err
		}
		return f.receiveCredentialResponse(ctx, resp, target, config, responseKey, "")
	}
}

func (f *Flow) requestCredentialNonce(ctx context.Context) (string, error) {
	if f.metadata.NonceEndpoint == "" {
		return "", nil
	}
	resp, err := f.post(ctx, f.metadata.NonceEndpoint, "application/json", nil, unauthenticatedRequest)
	if err != nil {
		return "", err
	}
	var nonce struct {
		Value string `json:"c_nonce"`
	}
	if err := wire.DecodeJSONResponse(resp, &nonce); err != nil {
		return "", err
	}
	if nonce.Value == "" {
		return "", fmt.Errorf("%w: empty c_nonce", ErrMalformed)
	}
	return nonce.Value, nil
}

// RequestDeferredCredential polls the saved transaction when [Flow.NextAttemptAt] is due.
// If a response is already pending, it retries processing that batch instead of polling.
// After the batch completes, call [Flow.RequestCredentials] to request any remaining datasets.
func (f *Flow) RequestDeferredCredential(ctx context.Context) error {
	if handled, err := f.resumeTarget(ctx, wallet.EntryDeferred); handled || err != nil {
		return err
	}
	if f.hasUnusedInitialKeys() && f.issuance != nil && f.issuance.State() == issuance.StateCompleted {
		return f.deleteUnusedInitialKeys(ctx)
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
	if err := f.pinRefreshFormat(ctx); err != nil {
		return err
	}
	next, err := issuance.Restore(f.issuance.Record())
	if err != nil {
		return err
	}
	if err := f.client.issuances.Resume(next); err != nil {
		return err
	}
	raw, contentType, responseKey, err := encryption.EncodeRequest(map[string]any{"transaction_id": f.transactionID}, f.metadata.RequestEncryption, f.metadata.ResponseEncryption)
	if err != nil {
		return err
	}
	previous := f.issuance
	f.issuance = next
	f.sending = wallet.OperationPoll
	resp, err := f.post(ctx, f.metadata.DeferredEndpoint, contentType, raw, resourceRequest)
	f.sending = 0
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
	_, err = f.receiveCredentialResponse(ctx, resp, target, f.metadata.Configurations[target.ConfigurationID], responseKey, f.transactionID)
	return err
}

func (f *Flow) batchSize() (count, capacity int, err error) {
	capacity = 1
	if f.metadata.Batch != nil {
		capacity = f.metadata.Batch.Size
	}
	capacity = min(capacity, f.client.options.MaxBatchSize)
	count = max(1, f.client.options.BatchSize)
	if count > capacity {
		return 0, capacity, fmt.Errorf("%w: requested batch exceeds issuer or wallet limit", ErrMalformed)
	}
	return count, capacity, nil
}
