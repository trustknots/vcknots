package issuanceflow

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// BatchResult distinguishes a newly emitted event from a stored decision.
type BatchResult struct {
	Events       []credential.StorageEvent
	Failed       *issuance.Failed
	GrantVersion uint64
	Terminal     *storage.IssuanceEnd
}

// ReceiveIssuedBatch verifies and records a batch under the fixed issuance policy and its authoritative terminal decision.
// Persist the issuance after errors and retry with the same batch; observed decisions never replay events.
func (s Service) ReceiveIssuedBatch(ctx context.Context, is *issuance.Issuance, batch issuance.Batch) (BatchResult, error) {
	next, err := workingCopy(is)
	if err != nil {
		return BatchResult{}, err
	}
	_, ok, err := s.Repository.LookupIssuanceEnd(ctx, next.ID())
	if err != nil {
		return BatchResult{}, fmt.Errorf("lookup issuance end: %w", err)
	}
	if ok {
		result, err := s.receiveOutcome(ctx, is, TerminalRequest{})
		if result.Terminal != nil && result.Terminal.Mode == issuance.EndModeReconcile && result.Terminal.State == issuance.StateFailed && len(result.Terminal.HolderKeys)+len(result.Terminal.GrantKeys) == 0 {
			err = EndFailure(result.Terminal.Failure)
		}
		return result, err
	}
	if next.State() != issuance.StateStarted {
		return BatchResult{}, fmt.Errorf("%w: Receive requires a started issuance", issuance.ErrTransition)
	}
	prior := next.Record()
	if prior.Refresh != nil && batch.ConfigurationID != prior.Refresh.ConfigurationID {
		return BatchResult{}, fmt.Errorf("%w: refresh batch configuration ID changed", issuance.ErrMalformed)
	}
	s.deferGrantCleanup(ctx)
	if prior.Refresh != nil && batch.Grant == nil {
		return BatchResult{}, fmt.Errorf("%w: refresh batch requires a grant", issuance.ErrMalformed)
	}
	if len(prior.Issued) > 0 {
		if len(batch.Credentials) != len(prior.Issued) || batch.CredentialIdentifier != prior.CredentialIdentifier {
			return BatchResult{}, fmt.Errorf("issuances: retry differs from the verified batch")
		}
		for n, raw := range batch.Credentials {
			if credential.IDFromRaw(raw) != prior.Issued[n].ID {
				return BatchResult{}, fmt.Errorf("issuances: retry differs from the verified batch")
			}
		}
		rec := next.Record()
		rec.Issued, rec.CredentialIdentifier = nil, ""
		next, err = issuance.Restore(rec)
		if err != nil {
			return BatchResult{}, err
		}
	}
	p := next.Policy()
	tm := credential.VerificationTime{Now: s.Now(), ClockSkew: p.ClockSkew}
	e := credential.Expectation{Dataset: next.Dataset(batch.CredentialIdentifier), Types: next.Types(), BoundKeys: next.BoundKeys(), Issuance: credential.IssuanceSnapshot{CredentialIssuer: next.CredentialIssuer(), ConfigurationID: batch.ConfigurationID}}
	accepted := make([]credential.Credential, len(batch.Credentials))
	records := make([]credential.Record, len(batch.Credentials))
	for n, raw := range batch.Credentials {
		accepted[n], err = s.VerifyCredential(ctx, raw, batch.Format, e, p, tm)
		if err != nil {
			result, err := s.receiveOutcome(ctx, is, TerminalRequest{Cause: err})
			return result, err
		}
		records[n] = accepted[n].Record()
	}
	if err := next.Add(batch.CredentialIdentifier, accepted); err != nil {
		result, err := s.receiveOutcome(ctx, is, TerminalRequest{Cause: err})
		return result, err
	}

	grant := storage.GrantWrite{ID: batch.GrantID, KeyID: batch.GrantKeyID, Value: batch.Grant, JoinVersion: batch.GrantJoinVersion}
	if batch.Grant != nil && grant.ID == "" {
		grant.ID = string(next.ID())
	}
	if prior.Refresh != nil && batch.Grant != nil {
		if batch.GrantID != prior.Refresh.GrantID {
			return BatchResult{}, fmt.Errorf("%w: refresh batch grant ID changed", issuance.ErrMalformed)
		}
		grant.Expect = prior.Refresh.Version
		grant.ID = prior.Refresh.GrantID
		current, ok, err := s.Repository.LookupGrant(ctx, prior.Refresh.Dataset)
		if err != nil {
			return BatchResult{}, fmt.Errorf("lookup acknowledged refresh: %w", err)
		}
		if !ok || current.ID != grant.ID || current.Version != grant.Expect || current.KeyID != grant.KeyID || !bytes.Equal(current.Value, grant.Value) {
			return BatchResult{}, fmt.Errorf("%w: refresh batch differs from acknowledged grant", storage.ErrConflict)
		}
		grant.ReferenceOnly, grant.Value, grant.JoinVersion = true, nil, 0
	} else if batch.Grant != nil {
		previous, _, err := s.Repository.LookupGrant(ctx, e.Dataset)
		if err != nil {
			return BatchResult{}, fmt.Errorf("lookup issuance grant: %w", err)
		}
		grant.Expect = previous.Version
	}
	// Retain the verified batch and its keys while a store outcome is unknown.
	*is = *next
	version, err := s.Repository.Add(ctx, records, grant, next.ID())
	if err == nil {
		result, err := s.receiveOutcome(ctx, is, TerminalRequest{})
		result.GrantVersion = version
		return result, err
	}
	if errors.Is(err, issuance.ErrBoundKey) {
		err = fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	result, err := s.receiveOutcome(ctx, is, TerminalRequest{Cause: err})
	return result, err
}

func (s Service) receiveOutcome(ctx context.Context, is *issuance.Issuance, request TerminalRequest) (BatchResult, error) {
	outcome, err := s.Settle(ctx, is, request)
	result := BatchResult{Terminal: outcome.End}
	if outcome.End != nil && outcome.End.NewDecision {
		s.deferGrantCleanup(ctx)
	}
	if outcome.Failed.ID != "" {
		result.Failed = &outcome.Failed
		return result, outcome.Failed.Reason
	}
	if err != nil {
		return result, err
	}
	result.Events = make([]credential.StorageEvent, len(outcome.Completed.CredentialIDs))
	for n, id := range outcome.Completed.CredentialIDs {
		result.Events[n] = credential.StorageEvent{ID: id, Dataset: outcome.Completed.Dataset}
	}
	return result, nil
}
