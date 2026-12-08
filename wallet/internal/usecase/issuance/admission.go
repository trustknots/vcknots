package issuance

import (
	"context"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// Admissions is the admission capability an admitted issuance needs from its
// Repository: the decisions run in the same transaction as the writes they
// permit, and the Repository reads the clock.
type Admissions interface {
	AllocateAdmission(context.Context, storage.CreationRequest, storage.AdmissionPolicy) (storage.AdmissionResult, error)
	UpdateAdmissionStatus(context.Context, issuance.AdmissionRef) (storage.AdmissionResult, error)
	GetAdmission(context.Context, issuance.AdmissionRef) (storage.AdmissionObservation, error)
	LookupAddReceipt(context.Context, issuance.AdmissionRef, issuance.ID) (storage.AddReceipt, bool, error)
	AddAdmitted(context.Context, issuance.AdmissionRef, []credential.Record, storage.GrantWrite, issuance.ID) (uint64, error)
	PutIssuanceEndAdmitted(context.Context, issuance.AdmissionRef, storage.IssuanceEndRequest) (storage.IssuanceEnd, error)
	PutAdmittedRefreshGrant(context.Context, issuance.AdmissionRef, storage.GrantUpdate) (uint64, error)
	ReserveTarget(context.Context, storage.TargetRequest) (storage.TargetDecision, error)
	ClaimTargetDispatch(context.Context, issuance.AdmissionRef, storage.TargetAt, uint64, storage.TargetOperation, string) (storage.ClaimOutcome, storage.TargetSlot, error)
	RecordTargetOutcome(context.Context, issuance.AdmissionRef, storage.TargetAt, uint64, string, storage.TargetOutcome) (storage.TargetSlot, error)
	AdvanceTarget(context.Context, issuance.AdmissionRef, storage.TargetAt, *issuance.Record) (storage.TargetDecision, error)
}

// admissions returns the Repository's admission capability, or ErrConfig on
// a Repository without one.
func (s Service) admissions() (Admissions, error) {
	if a, ok := s.Repository.(Admissions); ok {
		return a, nil
	}
	return nil, fmt.Errorf("%w: the repository does not decide admissions", errconfig.ErrConfig)
}

// AllocateAdmission creates, or returns after a lost reply, the admission of
// one immutable creation request.
func (s Service) AllocateAdmission(ctx context.Context, request storage.CreationRequest, policy storage.AdmissionPolicy) (storage.AdmissionResult, error) {
	a, err := s.admissions()
	if err != nil {
		return storage.AdmissionResult{}, err
	}
	return a.AllocateAdmission(ctx, request, policy)
}

// BeginAdmitted begins an issuance under an active initial admission. It
// carries the admission's ref and fixed deadline in the Issuance.
func (s Service) BeginAdmitted(ctx context.Context, ref issuance.AdmissionRef, credentialIssuer string, types []string) (*issuance.Issuance, error) {
	result, err := s.UpdateAdmissionStatus(ctx, ref)
	if err != nil {
		return nil, err
	}
	if result.Admission.Kind != storage.AdmissionInitial {
		return nil, fmt.Errorf("%w: BeginAdmitted requires an initial admission", issuance.ErrTransition)
	}
	return issuance.BeginAdmitted(issuance.ID(s.NewID()), credentialIssuer, types, s.Policy, issuance.Admitted{Ref: ref, Deadline: result.Admission.Deadline})
}

// UpdateAdmissionStatus checks an admission before an external effect: it reports the
// active admission, or ErrAdmissionExpired once the Repository committed the
// expiry. A caller still rechecks inside the write the effect leads to.
func (s Service) UpdateAdmissionStatus(ctx context.Context, ref issuance.AdmissionRef) (storage.AdmissionResult, error) {
	a, err := s.admissions()
	if err != nil {
		return storage.AdmissionResult{}, err
	}
	result, err := a.UpdateAdmissionStatus(ctx, ref)
	if err != nil {
		return storage.AdmissionResult{}, err
	}
	if result.Status != storage.AdmissionActive {
		return storage.AdmissionResult{}, storage.ErrAdmissionExpired
	}
	return result, nil
}

// GetAdmission reads an admission without a clock or a write.
func (s Service) GetAdmission(ctx context.Context, ref issuance.AdmissionRef) (storage.AdmissionObservation, error) {
	a, err := s.admissions()
	if err != nil {
		return storage.AdmissionObservation{}, err
	}
	return a.GetAdmission(ctx, ref)
}

// LookupAddReceipt reads a child's committed Add receipt without a clock.
func (s Service) LookupAddReceipt(ctx context.Context, ref issuance.AdmissionRef, child issuance.ID) (storage.AddReceipt, bool, error) {
	a, err := s.admissions()
	if err != nil {
		return storage.AddReceipt{}, false, err
	}
	return a.LookupAddReceipt(ctx, ref, child)
}

// putEnd writes the End through the admitted decision when the issuance
// began under an admission, and through PutIssuanceEnd otherwise.
func (s Service) putEnd(ctx context.Context, is *issuance.Issuance, request storage.IssuanceEndRequest) (storage.IssuanceEnd, error) {
	admitted, ok := is.Admission()
	if !ok {
		return s.Repository.PutIssuanceEnd(ctx, request)
	}
	a, err := s.admissions()
	if err != nil {
		return storage.IssuanceEnd{}, err
	}
	return a.PutIssuanceEndAdmitted(ctx, admitted.Ref, request)
}

// PutAdmittedRefreshGrant settles a refresh admission's captured grant update at
// its original CAS. It reads no clock, so recovery after the deadline can
// finish a rotation the issuer already answered; only the receipt's writer
// can replay its version.
func (s Service) PutAdmittedRefreshGrant(ctx context.Context, ref issuance.AdmissionRef, update storage.GrantUpdate) (uint64, error) {
	a, err := s.admissions()
	if err != nil {
		return 0, err
	}
	return a.PutAdmittedRefreshGrant(ctx, ref, update)
}

// ReserveTarget asks the Repository to reserve the current target for an admitted Flow.
func (s Service) ReserveTarget(ctx context.Context, request storage.TargetRequest) (storage.TargetDecision, error) {
	a, err := s.admissions()
	if err != nil {
		return storage.TargetDecision{}, err
	}
	return a.ReserveTarget(ctx, request)
}

// ClaimTargetDispatch fences one send for the current child.
func (s Service) ClaimTargetDispatch(ctx context.Context, ref issuance.AdmissionRef, at storage.TargetAt, observed uint64, operation storage.TargetOperation, dispatch string) (storage.ClaimOutcome, storage.TargetSlot, error) {
	a, err := s.admissions()
	if err != nil {
		return 0, storage.TargetSlot{}, err
	}
	return a.ClaimTargetDispatch(ctx, ref, at, observed, operation, dispatch)
}

// RecordTargetOutcome keeps the evidence of an answer without a clock.
func (s Service) RecordTargetOutcome(ctx context.Context, ref issuance.AdmissionRef, at storage.TargetAt, attempt uint64, dispatch string, outcome storage.TargetOutcome) (storage.TargetSlot, error) {
	a, err := s.admissions()
	if err != nil {
		return storage.TargetSlot{}, err
	}
	return a.RecordTargetOutcome(ctx, ref, at, attempt, dispatch, outcome)
}

// AdvanceTarget moves past a child whose End is durable.
func (s Service) AdvanceTarget(ctx context.Context, ref issuance.AdmissionRef, at storage.TargetAt, next *issuance.Record) (storage.TargetDecision, error) {
	a, err := s.admissions()
	if err != nil {
		return storage.TargetDecision{}, err
	}
	return a.AdvanceTarget(ctx, ref, at, next)
}

// BeginRefreshAdmitted begins a refresh under an active refresh admission.
// The grant the admission captured must still be the Dataset's grant at the
// same version and membership; the issuance carries the admission.
func (s Service) BeginRefreshAdmitted(ctx context.Context, ref issuance.AdmissionRef) (*issuance.Issuance, storage.RefreshGrant, error) {
	result, err := s.UpdateAdmissionStatus(ctx, ref)
	if err != nil {
		return nil, storage.RefreshGrant{}, err
	}
	admission := result.Admission
	if admission.Kind != storage.AdmissionRefresh {
		return nil, storage.RefreshGrant{}, fmt.Errorf("%w: BeginRefreshAdmitted requires a refresh admission", issuance.ErrTransition)
	}
	is, captured, err := s.beginRefresh(ctx, admission.Dataset, &admission)
	if err != nil {
		return nil, storage.RefreshGrant{}, err
	}
	rec := is.Record()
	rec.Admission = &issuance.Admitted{Ref: ref, Deadline: admission.Deadline}
	is, err = issuance.Restore(rec)
	if err != nil {
		return nil, storage.RefreshGrant{}, err
	}
	return is, captured, nil
}

// RecoverTargetEnd records the success proved by the original Add.
func (s Service) RecoverTargetEnd(ctx context.Context, ref issuance.AdmissionRef, child issuance.Record) (storage.IssuanceEnd, error) {
	a, err := s.admissions()
	if err != nil {
		return storage.IssuanceEnd{}, err
	}
	return a.PutIssuanceEndAdmitted(ctx, ref, storage.IssuanceEndRequest{
		Record: child, Mode: storage.EndModeRecoverTarget,
	})
}
