package oid4vci

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"reflect"
	"slices"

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
	if f.stage != authorized || f.unusedDPoP != nil || f.issuance == nil || slot.TargetIndex != f.targetIndex {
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
		if next.dpop != nil && next.refresh == nil && next.token.RefreshToken == "" {
			next.pendingToken = nil
			next.unusedDPoP = &unusedDPoPKey{ID: next.dpop.ID}
			next.stage = outcomeUnknown
		}
	}
	if _, err := next.Checkpoint(); err != nil {
		return err
	}
	*f = next
	if f.unusedDPoP != nil {
		return f.deleteUnusedDPoP(context.WithoutCancel(ctx))
	}
	return nil
}
