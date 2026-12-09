package issuance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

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
// It leaves the shared cleanup queue to explicit reconciliation.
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
	admitted, isAdmitted := next.Admission()
	switch {
	case isAdmitted && (batch.Admission == nil || *batch.Admission != admitted.Ref):
		return BatchResult{}, fmt.Errorf("%w: the batch was not received under this issuance's admission", issuance.ErrMalformed)
	case !isAdmitted && batch.Admission != nil:
		return BatchResult{}, fmt.Errorf("%w: an admitted batch for an issuance without admission", issuance.ErrMalformed)
	}
	// Verification may fetch issuer keys and status: an admitted issuance
	// starts it only under an active admission, and an expired one keeps its
	// batch, keys and evidence for recovery.
	var admission storage.Admission
	if isAdmitted {
		result, err := s.UpdateAdmissionStatus(ctx, admitted.Ref)
		if err != nil {
			return BatchResult{}, err
		}
		admission = result.Admission
	}
	if err := s.PinRefreshFormat(ctx, next); err != nil {
		return BatchResult{}, err
	}
	prior := next.Record()
	terminal := TerminalRequest{}
	if prior.Refresh == nil && batch.Grant != nil && batch.GrantJoinVersion == 0 {
		for _, keyID := range []string{batch.GrantKeyID, batch.GrantClientInstanceKeyID} {
			if keyID != "" {
				terminal.CandidateGrantKeys = append(terminal.CandidateGrantKeys, keyID)
			}
		}
		slices.Sort(terminal.CandidateGrantKeys)
		terminal.CandidateGrantKeys = slices.Compact(terminal.CandidateGrantKeys)
		if len(terminal.CandidateGrantKeys) > 0 {
			terminal.CandidateKeyFlow = batch.GrantKeyFlow
		}
	}
	if refresh := prior.Refresh; refresh != nil &&
		(batch.ConfigurationID != refresh.ConfigurationID || refresh.Format != "" && batch.Format != refresh.Format) {
		return BatchResult{}, fmt.Errorf("%w: refresh batch credential configuration changed", issuance.ErrMalformed)
	}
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
			terminal.Cause = err
			result, err := s.receiveOutcome(ctx, is, terminal)
			return result, err
		}
		records[n] = accepted[n].Record()
	}
	if err := next.Add(batch.CredentialIdentifier, accepted); err != nil {
		terminal.Cause = err
		result, err := s.receiveOutcome(ctx, is, terminal)
		return result, err
	}

	grant := storage.GrantWrite{
		ID: batch.GrantID, KeyID: batch.GrantKeyID, ClientInstanceKeyID: batch.GrantClientInstanceKeyID,
		KeyFlow: batch.GrantKeyFlow, Value: batch.Grant, JoinVersion: batch.GrantJoinVersion,
	}
	if batch.Grant != nil && grant.ID == "" {
		// An admitted issuance writes only its admission's reserved grant.
		grant.ID = string(next.ID())
		if isAdmitted {
			grant.ID = admission.GrantID
		}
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
		if !ok || current.ID != grant.ID || current.Version != grant.Expect || current.KeyID != grant.KeyID ||
			current.ClientInstanceKeyID != grant.ClientInstanceKeyID || !bytes.Equal(current.Value, grant.Value) {
			return BatchResult{}, fmt.Errorf("%w: refresh batch differs from acknowledged grant", storage.ErrConflict)
		}
		grant.ReferenceOnly, grant.Value, grant.JoinVersion, grant.KeyFlow = true, nil, 0, ""
	} else if batch.Grant != nil {
		previous, _, err := s.Repository.LookupGrant(ctx, e.Dataset)
		if err != nil {
			return BatchResult{}, fmt.Errorf("lookup issuance grant: %w", err)
		}
		grant.Expect = previous.Version
	}
	// Retain the verified batch and its keys while a store outcome is unknown.
	*is = *next
	version, err := s.add(ctx, next, records, grant)
	if errors.Is(err, storage.ErrAdmissionExpired) {
		return BatchResult{}, err
	}
	if err == nil {
		result, err := s.receiveOutcome(ctx, is, TerminalRequest{})
		result.GrantVersion = version
		return result, err
	}
	if errors.Is(err, issuance.ErrBoundKey) {
		err = fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	terminal.Cause = err
	result, err := s.receiveOutcome(ctx, is, terminal)
	return result, err
}

func (s Service) receiveOutcome(ctx context.Context, is *issuance.Issuance, request TerminalRequest) (BatchResult, error) {
	outcome, err := s.Settle(ctx, is, request)
	result := BatchResult{Terminal: outcome.End}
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

// add writes the batch under the issuance's admission when it has one.
func (s Service) add(ctx context.Context, is *issuance.Issuance, records []credential.Record, grant storage.GrantWrite) (uint64, error) {
	admitted, ok := is.Admission()
	if !ok {
		return s.Repository.Add(ctx, records, grant, is.ID())
	}
	a, err := s.admissions()
	if err != nil {
		return 0, err
	}
	return a.AddAdmitted(ctx, admitted.Ref, records, grant, is.ID())
}
