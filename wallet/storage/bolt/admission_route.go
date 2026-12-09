//go:build !wasip1

package bolt

import (
	"context"
	"errors"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
)

// admissionRoute is the AdmissionRepository on a successor image. Open never
// returns one: tests in this package build it, and only a candidate build
// exports a constructor.
type admissionRoute struct {
	*Repository
	clock func() time.Time
}

// unfenced is the writer generation of a store without a writer fence.
const unfenced = 0

var _ storage.AdmissionRepository = admissionRoute{}

func (f admissionRoute) AdmissionNamespace(ctx context.Context) (string, error) {
	return f.namespace(ctx)
}

func (f admissionRoute) AllocateAdmission(ctx context.Context, request storage.CreationRequest, policy storage.AdmissionPolicy) (storage.AdmissionResult, error) {
	result, _, err := f.AllocateAdmissionOutcome(ctx, request, policy)
	return result, err
}

// AllocateAdmissionOutcome is AllocateAdmission that also reports whether an
// identical earlier request created the admission, for a host's wire.
func (f admissionRoute) AllocateAdmissionOutcome(ctx context.Context, request storage.CreationRequest, policy storage.AdmissionPolicy) (storage.AdmissionResult, bool, error) {
	decision, outcome, err := f.allocateAdmission(ctx, f.clock, unfenced, request, policy)
	return decision.Result(), outcome == repository.CreationIdentical, err
}

func (f admissionRoute) UpdateAdmissionStatus(ctx context.Context, ref issuance.AdmissionRef) (storage.AdmissionResult, error) {
	decision, err := f.updateAdmissionStatus(ctx, f.clock, unfenced, ref)
	return decision.Result(), err
}

func (f admissionRoute) GetAdmission(ctx context.Context, ref issuance.AdmissionRef) (storage.AdmissionObservation, error) {
	observation, err := f.getAdmission(ctx, ref)
	return storage.AdmissionObservation(observation), err
}

func (f admissionRoute) LookupAddReceipt(ctx context.Context, ref issuance.AdmissionRef, child issuance.ID) (storage.AddReceipt, bool, error) {
	return f.lookupAddReceipt(ctx, ref, child)
}

func (f admissionRoute) AddAdmitted(ctx context.Context, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, error) {
	version, _, err := f.AddAdmittedOutcome(ctx, ref, records, grant, id)
	return version, err
}

// AddAdmittedOutcome is AddAdmitted that also reports whether the Add
// replayed this child's receipt without writing, for a host's wire.
func (f admissionRoute) AddAdmittedOutcome(ctx context.Context, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, bool, error) {
	clock := f.clock
	if repository.GrantFree(ref, grant, id) {
		clock = nil
	}
	result, err := f.addAdmitted(ctx, clock, unfenced, ref, records, grant, id)
	version, err := repository.AdmittedVersion(result, err)
	return version, err == nil && result.Outcome == repository.AddReplayed, err
}

func (f admissionRoute) PutAdmittedRefreshGrant(ctx context.Context, ref issuance.AdmissionRef, update storage.GrantUpdate) (uint64, error) {
	return f.putAdmittedRefreshGrant(ctx, nil, unfenced, ref, update)
}

func (f admissionRoute) PutIssuanceEndAdmitted(ctx context.Context, ref issuance.AdmissionRef, request storage.IssuanceEndRequest) (storage.IssuanceEnd, error) {
	if err := f.Repository.validate(); err != nil {
		return storage.IssuanceEnd{}, err
	}
	if err := storage.ValidateAdmittedEnd(request); err != nil {
		return storage.IssuanceEnd{}, err
	}
	var outcome repository.EndOutcome
	var end storage.IssuanceEnd
	err := f.transactAdmission(ctx, f.clock, unfenced, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (repository.AdmittedChange, error) {
		var change repository.AdmittedChange
		var err error
		outcome, end, change, err = repository.PutIssuanceEndAdmitted(a, s, ref, request, txn)
		return change, err
	})
	if err != nil && !errors.Is(err, issuance.ErrTransition) {
		return storage.IssuanceEnd{}, err
	}
	return repository.EndResult(outcome, end, err)
}

func (f admissionRoute) ReserveTarget(ctx context.Context, request storage.TargetRequest) (storage.TargetDecision, error) {
	return f.reserveTarget(ctx, f.clock, unfenced, request)
}

func (f admissionRoute) ClaimTargetDispatch(ctx context.Context, ref issuance.AdmissionRef, at storage.TargetAt, observed uint64, operation storage.TargetOperation, dispatch string) (storage.ClaimOutcome, storage.TargetSlot, error) {
	return f.claimTargetDispatch(ctx, f.clock, unfenced, ref, at, observed, operation, dispatch)
}

// RecordTargetOutcome reads no clock.
func (f admissionRoute) RecordTargetOutcome(ctx context.Context, ref issuance.AdmissionRef, at storage.TargetAt, attempt uint64, dispatch string, outcome storage.TargetOutcome) (storage.TargetSlot, error) {
	return f.recordTargetOutcome(ctx, unfenced, ref, at, attempt, dispatch, outcome)
}

func (f admissionRoute) AdvanceTarget(ctx context.Context, ref issuance.AdmissionRef, at storage.TargetAt, next *issuance.Record) (storage.TargetDecision, error) {
	return f.advanceTarget(ctx, f.clock, unfenced, ref, at, next)
}
