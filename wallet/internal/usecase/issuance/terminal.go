package issuance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// Repository stores issuance batches, terminal decisions and refresh grants.
type Repository interface {
	keycleanup.AllocationRepository
	keycleanup.RetirementRepository
	List(context.Context) ([]credential.Record, error)
	Add(context.Context, []credential.Record, storage.GrantWrite, issuance.ID) (uint64, error)
	LookupGrant(context.Context, credential.DatasetID) (storage.Grant, bool, error)
	PutGrant(context.Context, storage.GrantUpdate) (uint64, error)
	DeleteGrant(context.Context, credential.DatasetID, uint64) error
	LookupIssuanceEnd(context.Context, issuance.ID) (storage.IssuanceEnd, bool, error)
	PutIssuanceEnd(context.Context, storage.IssuanceEndRequest) (storage.IssuanceEnd, error)
	AcknowledgeIssuanceKeyDeletions(context.Context, storage.IssuanceKeyDeletions) error
}

// Keys supports issuance key allocation, cleanup, and proof signing.
type Keys interface {
	keycleanup.Keys
	key.Signer
}

// Service coordinates durable issuance decisions with the host key store.
type Service struct {
	Repository        Repository
	GrantMembers      GrantMembers
	Keys              Keys
	Policy            credential.Policy
	RestoreCredential func(context.Context, credential.Record) (credential.Credential, error)
	VerifyCredential  func(context.Context, []byte, string, credential.Expectation, credential.Policy, credential.VerificationTime) (credential.Credential, error)
	Now               func() time.Time
	NewID             func() string
}

// TerminalRequest describes a requested decision and how to treat its cause.
type TerminalRequest struct {
	Cause              error
	Abort              bool
	ByUser             bool
	CandidateGrantKeys []string
	CandidateKeyFlow   string
}

// Outcome holds the observed decision and any newly committed event.
type Outcome struct {
	Completed issuance.Completed
	Failed    issuance.Failed
	End       *storage.IssuanceEnd
}

// Settle persists or observes the decision and acknowledges any pending key cleanup.
func (s Service) Settle(ctx context.Context, is *issuance.Issuance, request TerminalRequest) (Outcome, error) {
	next, err := workingCopy(is)
	if err != nil {
		return Outcome{}, err
	}
	mode := issuance.EndModeReconcile
	if request.Abort {
		mode = issuance.EndModeFail
		if request.ByUser {
			mode = issuance.EndModeFailByUser
		}
	}
	input := storage.IssuanceEndRequest{Record: next.Record(), Mode: mode, HasCause: request.Cause != nil, CandidateGrantKeys: request.CandidateGrantKeys, CandidateKeyFlow: request.CandidateKeyFlow}
	if err := input.Validate(); err != nil {
		return Outcome{}, err
	}
	if !request.Abort && retryableCause(request.Cause) {
		observed, ok, err := s.Repository.LookupIssuanceEnd(ctx, next.ID())
		if err != nil {
			return Outcome{}, errors.Join(request.Cause, err)
		}
		if !ok {
			return Outcome{}, request.Cause
		}
		if observed.Mode != mode {
			return Outcome{}, errors.Join(request.Cause, issuance.ErrTransition)
		}
	}
	end, err := s.putEnd(ctx, next, input)
	if err != nil && !errors.Is(err, issuance.ErrTransition) {
		return Outcome{}, errors.Join(request.Cause, fmt.Errorf("end issuance: %w", err))
	}
	if end.ID != next.ID() {
		if err == nil {
			err = fmt.Errorf("%w: terminal result ID differs", credential.ErrSchema)
		}
		return Outcome{}, errors.Join(request.Cause, err)
	}
	if schemaErr := storage.ValidateIssuanceEnd(end); schemaErr != nil {
		return Outcome{}, errors.Join(request.Cause, schemaErr)
	}
	result := Outcome{End: &end}
	if err != nil {
		if len(end.HolderKeys)+len(end.GrantKeys) == 0 {
			// The decision stands; a release it owes is retried here too.
			if releaseErr := s.deleteTerminalKeys(ctx, end); releaseErr != nil {
				return Outcome{}, errors.Join(request.Cause, releaseErr)
			}
			projectIssuanceEnd(is, end)
		}
		return result, err
	}
	if err := s.deleteTerminalKeys(ctx, end); err != nil {
		return Outcome{}, errors.Join(request.Cause, err)
	}
	end.HolderKeys, end.GrantKeys = nil, nil
	result.End = &end
	projectIssuanceEnd(is, end)
	cause := request.Cause
	if cause == nil {
		cause = EndFailure(end.Failure)
	}
	if end.NewDecision {
		if end.State == issuance.StateCompleted {
			result.Completed = issuance.Completed{ID: end.ID, Dataset: end.Dataset, CredentialIDs: end.CredentialIDs}
		} else {
			result.Failed = issuance.Failed{ID: end.ID, Reason: cause, ByUser: end.ByUser}
		}
	} else if end.State == issuance.StateFailed {
		return result, cause
	}
	return result, nil
}

// EndFailure maps the persisted failure class to the error returned to a caller.
func EndFailure(failure issuance.EndFailure) error {
	switch failure {
	case issuance.EndFailureNone:
		return nil
	case issuance.EndFailureMissingBatch:
		return fmt.Errorf("%w: issuance batch is incomplete", storage.ErrNotFound)
	case issuance.EndFailureDifferentRecord:
		return fmt.Errorf("%w: stored credential differs from issuance", storage.ErrConflict)
	default:
		return fmt.Errorf("%w: recorded issuance failure has no retained cause", issuance.ErrTransition)
	}
}

func projectIssuanceEnd(is *issuance.Issuance, end storage.IssuanceEnd) {
	if is.ID() != end.ID || len(end.HolderKeys)+len(end.GrantKeys) != 0 {
		return
	}
	rec := is.Record()
	if end.State == issuance.StateCompleted {
		if is.Dataset(rec.CredentialIdentifier) != end.Dataset || len(rec.Issued) != len(end.CredentialIDs) {
			return
		}
		for n, id := range end.CredentialIDs {
			if rec.Issued[n].ID != id {
				return
			}
		}
	} else {
		if is.Dataset(rec.CredentialIdentifier) != end.Dataset {
			return
		}
		rec.Issued, rec.CredentialIdentifier, rec.NotBefore = nil, "", time.Time{}
	}
	rec.State = end.State
	if next, err := issuance.Restore(rec); err == nil {
		*is = *next
	}
}

// deleteTerminalKeys removes the decision's retired keys, then releases the
// issuance's holder allocation when the decision aborted it, which covers an
// allocation whose keys were never recorded.
func (s Service) deleteTerminalKeys(ctx context.Context, end storage.IssuanceEnd) error {
	if err := s.retireTerminalKeys(ctx, end); err != nil {
		return err
	}
	if s.Keys == nil {
		return nil
	}
	if err := keycleanup.ReleaseAllocation(ctx, s.Repository, s.Keys, HolderAllocation(end.ID)); err != nil {
		return fmt.Errorf("terminal key: %w", err)
	}
	return nil
}

func (s Service) retireTerminalKeys(ctx context.Context, end storage.IssuanceEnd) error {
	if len(end.HolderKeys)+len(end.GrantKeys) == 0 {
		return nil
	}
	if s.Keys == nil {
		return fmt.Errorf("%w: terminal keys require a key store", errconfig.ErrConfig)
	}

	ids := slices.Concat(end.HolderKeys, end.GrantKeys)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	for _, id := range ids {
		release, err := s.Repository.ReserveKeyCleanup(ctx, id)
		if err != nil {
			return fmt.Errorf("reserve terminal key: %w", err)
		}
		defer release()
	}
	current, found, err := s.Repository.LookupIssuanceEnd(ctx, end.ID)
	if err != nil {
		return fmt.Errorf("read pending terminal keys: %w", err)
	}
	if !found {
		return storage.ErrNotFound
	}
	// A grant key can be retired again after the initial terminal read.
	notReserved := func(id string) bool { return !slices.Contains(ids, id) }
	current.GrantKeys = slices.DeleteFunc(current.GrantKeys, notReserved)
	current.HolderKeys = slices.DeleteFunc(current.HolderKeys, notReserved)
	if len(current.HolderKeys)+len(current.GrantKeys) == 0 {
		return nil
	}
	pending := slices.Concat(current.HolderKeys, current.GrantKeys)
	slices.Sort(pending)
	if err := keycleanup.RetireKeys(ctx, s.Repository, s.Keys, slices.Compact(pending), ids); err != nil {
		return fmt.Errorf("terminal key: %w", err)
	}
	if err := s.Repository.AcknowledgeIssuanceKeyDeletions(context.WithoutCancel(ctx), storage.IssuanceKeyDeletions{
		ID: end.ID, HolderKeys: current.HolderKeys, GrantKeys: current.GrantKeys,
	}); err != nil {
		return fmt.Errorf("acknowledge terminal keys: %w", err)
	}
	return nil
}

func retryableCause(cause error) bool {
	return !errors.Is(cause, errconfig.ErrConfig) && (errors.Is(cause, porterr.ErrUnavailable) || errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded))
}
