package abi

import (
	"context"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/keyreservation"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// admissionRepository is the Repository proxy at a candidate revision. Its
// ordinary calls and its admission decisions go to one host Repository at
// that revision, which decides each in its own transaction with the state
// the decision reads and writes. The Wallet discovers the capability by the
// type alone; only a candidate open builds one.
type admissionRepository struct {
	repositoryProxy
	wire admissionWire
}

var _ storage.AdmissionRepository = (*admissionRepository)(nil)

// unfencedWriter preserves the candidate wire value. The callback's bound
// Repository accepts or refuses writes using its own writer identity.
const unfencedWriter = 0

func newAdmissionRepository(host HostFunc, version string) (*admissionRepository, error) {
	w, err := newAdmissionWire(version)
	if err != nil {
		return nil, err
	}
	return &admissionRepository{repositoryProxy: repositoryProxy{host: host, holderKeys: new(keyreservation.Set), version: version}, wire: w}, nil
}

// decide runs one candidate call after the revision check, with the
// cancellation mapping of the ordinary calls.
func (p *admissionRepository) decide(ctx context.Context, call func() error) error {
	err := p.capabilities(ctx)
	if err == nil {
		err = call()
	}
	var cancellation *cancellationError
	if errors.As(err, &cancellation) {
		return fmt.Errorf("%w: %w", wallet.ErrUnavailable, err)
	}
	return err
}

func (p *admissionRepository) AdmissionNamespace(ctx context.Context) (namespace string, err error) {
	err = p.decide(ctx, func() (err error) {
		namespace, err = p.wire.namespace(ctx, p.host)
		return err
	})
	return namespace, err
}

func (p *admissionRepository) AllocateAdmission(ctx context.Context, request storage.CreationRequest, policy storage.AdmissionPolicy) (storage.AdmissionResult, error) {
	result, _, err := p.AllocateAdmissionOutcome(ctx, request, policy)
	return result, err
}

// The proxy passes on the host's replay outcomes, so a Go host can serve
// another host's wire.
var _ hostRepository = (*admissionRepository)(nil)

func (p *admissionRepository) AllocateAdmissionOutcome(ctx context.Context, request storage.CreationRequest, policy storage.AdmissionPolicy) (result storage.AdmissionResult, replay bool, err error) {
	var creation admissionCreation
	err = p.decide(ctx, func() (err error) {
		result, creation, err = p.wire.allocate(ctx, p.host, request, policy, unfencedWriter)
		return err
	})
	if err == nil && (result.Admission.Kind != request.Kind || result.Admission.Ref.Namespace != request.Namespace || result.Admission.Dataset != request.Dataset) {
		return storage.AdmissionResult{}, false, fmt.Errorf("%w: an allocation for another request", credential.ErrSchema)
	}
	return result, creation == admissionReplayed, err
}

func (p *admissionRepository) UpdateAdmissionStatus(ctx context.Context, ref issuance.AdmissionRef) (result storage.AdmissionResult, err error) {
	err = p.decide(ctx, func() (err error) {
		result, err = p.wire.updateAdmissionStatus(ctx, p.host, ref, unfencedWriter)
		return err
	})
	if err == nil && result.Admission.Ref != ref {
		return storage.AdmissionResult{}, fmt.Errorf("%w: a decision for another admission", credential.ErrSchema)
	}
	return result, err
}

func (p *admissionRepository) GetAdmission(ctx context.Context, ref issuance.AdmissionRef) (observation storage.AdmissionObservation, err error) {
	err = p.decide(ctx, func() error {
		seen, err := p.wire.getAdmission(ctx, p.host, ref)
		observation = storage.AdmissionObservation(seen)
		return err
	})
	if err == nil && observation.Admission.Ref != ref {
		return storage.AdmissionObservation{}, fmt.Errorf("%w: a lookup of another admission", credential.ErrSchema)
	}
	return observation, err
}

func (p *admissionRepository) LookupAddReceipt(ctx context.Context, ref issuance.AdmissionRef, child issuance.ID) (receipt storage.AddReceipt, ok bool, err error) {
	err = p.decide(ctx, func() (err error) {
		receipt, ok, err = p.wire.lookupAddReceipt(ctx, p.host, ref, child)
		return err
	})
	if err == nil && ok && receipt.Issuance != child {
		return storage.AddReceipt{}, false, fmt.Errorf("%w: another child's receipt", credential.ErrSchema)
	}
	return receipt, ok, err
}

func (p *admissionRepository) AddAdmitted(ctx context.Context, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, error) {
	version, _, err := p.AddAdmittedOutcome(ctx, ref, records, grant, id)
	return version, err
}

func (p *admissionRepository) AddAdmittedOutcome(ctx context.Context, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, bool, error) {
	if ref.IsZero() && id == "" && grant.Value == nil && !grant.ReferenceOnly {
		// A grant-free import is Add under Add's rules.
		version, err := p.Add(ctx, records, grant, id)
		return version, false, err
	}
	var add admittedAdd
	err := p.decide(ctx, func() (err error) {
		add, err = p.wire.addAdmitted(ctx, p.host, ref, records, grant, id, unfencedWriter)
		return err
	})
	if err != nil {
		return 0, false, err
	}
	if add.Outcome == admittedAddExpired {
		return 0, false, storage.ErrAdmissionExpired
	}
	return add.GrantVersion, add.Outcome == admittedAddReplayed, nil
}

func (p *admissionRepository) PutIssuanceEndAdmitted(ctx context.Context, ref issuance.AdmissionRef, request storage.IssuanceEndRequest) (end storage.IssuanceEnd, err error) {
	err = p.decide(ctx, func() (err error) {
		end, err = p.wire.putEndAdmitted(ctx, p.host, ref, request, unfencedWriter)
		return err
	})
	return end, err
}

func (p *admissionRepository) PutAdmittedRefreshGrant(ctx context.Context, ref issuance.AdmissionRef, update storage.GrantUpdate) (version uint64, err error) {
	err = p.decide(ctx, func() (err error) {
		version, err = p.wire.putAdmittedRefreshGrant(ctx, p.host, ref, update, unfencedWriter)
		return err
	})
	return version, err
}

func (p *admissionRepository) ReserveTarget(ctx context.Context, request storage.TargetRequest) (resolution storage.TargetDecision, err error) {
	err = p.decide(ctx, func() (err error) {
		resolution, err = p.wire.reserveTarget(ctx, p.host, request, unfencedWriter)
		return err
	})
	return resolution, err
}

func (p *admissionRepository) ClaimTargetDispatch(ctx context.Context, ref issuance.AdmissionRef, at storage.TargetAt, observed uint64, operation storage.TargetOperation, dispatch string) (outcome storage.ClaimOutcome, slot storage.TargetSlot, err error) {
	err = p.decide(ctx, func() (err error) {
		outcome, slot, err = p.wire.claimTarget(ctx, p.host, ref, at, observed, operation, dispatch, unfencedWriter)
		return err
	})
	return outcome, slot, err
}

func (p *admissionRepository) RecordTargetOutcome(ctx context.Context, ref issuance.AdmissionRef, at storage.TargetAt, attempt uint64, dispatch string, outcome storage.TargetOutcome) (slot storage.TargetSlot, err error) {
	err = p.decide(ctx, func() (err error) {
		slot, err = p.wire.recordTargetOutcome(ctx, p.host, ref, at, attempt, dispatch, outcome)
		return err
	})
	return slot, err
}

func (p *admissionRepository) AdvanceTarget(ctx context.Context, ref issuance.AdmissionRef, at storage.TargetAt, next *issuance.Record) (resolution storage.TargetDecision, err error) {
	err = p.decide(ctx, func() (err error) {
		resolution, err = p.wire.advanceTarget(ctx, p.host, ref, at, next, unfencedWriter)
		return err
	})
	return resolution, err
}
