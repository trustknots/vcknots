package mem

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
)

// The admission route below is private until the public Repository contract
// switches; existing methods neither read nor write admission state.

// admissionState returns the stored admission state, first fixing a fresh
// namespace for this repository. The namespace is the repository's identity,
// not part of any decision, so it stays fixed even when the decision fails.
func (r *Repository) admissionState() (repository.AdmissionState, error) {
	if r.admission == nil {
		namespace := make([]byte, 16)
		if _, err := rand.Read(namespace); err != nil {
			return repository.AdmissionState{}, fmt.Errorf("%w: mem: namespace: %w", porterr.ErrUnavailable, err)
		}
		r.admission = &repository.AdmissionState{Namespace: hex.EncodeToString(namespace)}
	}
	return cloneAdmissionState(*r.admission), nil
}

// admit samples the clock, decides and applies under the mutex. Cancellation
// is checked before and after taking it, and again just before the clock. Every
// conversion and the validation of the resulting state happen on staged
// copies; the repository changes only after all of them succeed. A nil Store
// keeps the data version. A decision without error, a first expiry included,
// commits before its result reaches the caller.
func (r *Repository) transactAdmission(ctx context.Context, clock func() time.Time, generation uint64, decide func(repository.AdmissionState, repository.State, repository.Txn) (repository.AdmittedChange, error)) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// A call canceled while it waited for the mutex decides and writes nothing.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	if err := r.checkWriter(ctx); err != nil {
		return err
	}
	s, err := r.state()
	if err != nil {
		return err
	}
	a, err := r.admissionState()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	// A route without a clock decides with a zero sample, which every timed
	// decision refuses as unavailable.
	txn := repository.Txn{Generation: generation}
	if clock != nil {
		txn.Sample = clock()
	}
	change, err := decide(a, s, txn)
	if err != nil {
		return err
	}
	if change.Store == nil && change.Admission.Empty() {
		return nil
	}
	staged, next := r.tables, s
	if change.Store != nil {
		encoded, err := r.encode(*change.Store)
		if err != nil {
			return err
		}
		staged = r.clone()
		staged.apply(encoded)
		if next, err = staged.state(); err != nil {
			return err
		}
	}
	admitted, err := applyAdmission(a, change.Admission)
	if err != nil {
		return err
	}
	if err := repository.ValidateAdmissionState(admitted, next); err != nil {
		return err
	}
	r.tables, r.admission = staged, &admitted
	return nil
}

// observe reads the store and admission state under the mutex.
func (r *Repository) observe(ctx context.Context, read func(repository.AdmissionState, repository.State) error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// A call canceled while it waited for the mutex decides and writes nothing.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	s, err := r.state()
	if err != nil {
		return err
	}
	a, err := r.admissionState()
	if err != nil {
		return err
	}
	if err := repository.ValidateAdmissionState(a, s); err != nil {
		return err
	}
	return read(a, s)
}

// clone copies the maps a write replaces entries in; entry values are never
// modified in place.
func (r *tables) clone() tables {
	return tables{
		records: maps.Clone(r.records), payloadA: maps.Clone(r.payloadA), payloadB: maps.Clone(r.payloadB),
		grants: maps.Clone(r.grants), version: r.version, grantKeys: maps.Clone(r.grantKeys),
		ends: maps.Clone(r.ends), allocations: maps.Clone(r.allocations),
		retirements: maps.Clone(r.retirements), histories: maps.Clone(r.histories),
	}
}

// applyAdmission returns a copy of a with change applied. The allocator and
// high time never move backwards.
func applyAdmission(a repository.AdmissionState, change repository.AdmissionChange) (repository.AdmissionState, error) {
	if change.Allocator != 0 && change.Allocator <= a.Allocator || !change.HighTime.IsZero() && !change.HighTime.After(a.HighTime) {
		return repository.AdmissionState{}, fmt.Errorf("%w: mem: admission allocator or high time moves backwards", credential.ErrSchema)
	}
	next := cloneAdmissionState(a)
	for id, row := range change.Admissions {
		if row == nil {
			delete(next.Admissions, id)
		} else {
			next.Admissions[id] = repository.CloneRow(*row)
		}
	}
	for id, memo := range change.Creations {
		if memo == nil {
			delete(next.Creations, id)
		} else {
			next.Creations[id] = *memo
		}
	}
	for id, reservation := range change.Reservations {
		if reservation == nil {
			delete(next.Reservations, id)
		} else {
			next.Reservations[id] = *reservation
		}
	}
	if change.Allocator != 0 {
		next.Allocator = change.Allocator
	}
	if !change.HighTime.IsZero() {
		next.HighTime = change.HighTime
	}
	return next, nil
}

func cloneAdmissionState(a repository.AdmissionState) repository.AdmissionState {
	clone := a
	clone.Admissions = make(map[string]repository.AdmissionRow, len(a.Admissions))
	for id, row := range a.Admissions {
		clone.Admissions[id] = repository.CloneRow(row)
	}
	clone.Creations = maps.Clone(a.Creations)
	if clone.Creations == nil {
		clone.Creations = make(map[string]repository.CreationMemo)
	}
	clone.Reservations = maps.Clone(a.Reservations)
	if clone.Reservations == nil {
		clone.Reservations = make(map[string]repository.Reservation)
	}
	return clone
}

func (r *Repository) allocateAdmission(ctx context.Context, clock func() time.Time, generation uint64, request storage.CreationRequest, policy storage.AdmissionPolicy) (repository.Decision, repository.CreationOutcome, error) {
	var decision repository.Decision
	var outcome repository.CreationOutcome
	err := r.transactAdmission(ctx, clock, generation, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (repository.AdmittedChange, error) {
		var change repository.AdmittedChange
		var err error
		decision, outcome, change, err = repository.Allocate(a, s, request, policy, txn)
		return change, err
	})
	if err != nil {
		return repository.Decision{}, 0, err
	}
	return decision, outcome, nil
}

func (r *Repository) updateAdmissionStatus(ctx context.Context, clock func() time.Time, generation uint64, ref issuance.AdmissionRef) (repository.Decision, error) {
	var decision repository.Decision
	err := r.transactAdmission(ctx, clock, generation, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (repository.AdmittedChange, error) {
		var change repository.AdmissionChange
		var err error
		decision, change, err = repository.UpdateAdmissionStatus(a, s, ref, txn)
		return repository.AdmittedChange{Admission: change}, err
	})
	if err != nil {
		return repository.Decision{}, err
	}
	return decision, nil
}

func (r *Repository) addAdmitted(ctx context.Context, clock func() time.Time, generation uint64, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (repository.AddResult, error) {
	var result repository.AddResult
	err := r.transactAdmission(ctx, clock, generation, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (repository.AdmittedChange, error) {
		var change repository.AdmittedChange
		var err error
		result, change, err = repository.AddAdmitted(a, s, ref, records, grant, id, txn)
		return change, err
	})
	if err != nil {
		return repository.AddResult{}, err
	}
	return result, nil
}

func (r *Repository) putAdmittedRefreshGrant(ctx context.Context, clock func() time.Time, generation uint64, ref issuance.AdmissionRef, update storage.GrantUpdate) (uint64, error) {
	var version uint64
	err := r.transactAdmission(ctx, clock, generation, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (repository.AdmittedChange, error) {
		var change repository.AdmittedChange
		var err error
		version, change, err = repository.PutAdmittedRefreshGrant(a, s, ref, update, txn)
		return change, err
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}

// The target routes below decide under the same mutex as every admission
// decision, so a reservation commits with the time and expiry it observed.

func (r *Repository) reserveTarget(ctx context.Context, clock func() time.Time, generation uint64, request repository.TargetRequest) (repository.TargetDecision, error) {
	var resolution repository.TargetDecision
	err := r.transactAdmission(ctx, clock, generation, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (repository.AdmittedChange, error) {
		var change repository.AdmissionChange
		var err error
		resolution, change, err = repository.ReserveTarget(a, s, request, txn)
		return repository.AdmittedChange{Admission: change}, err
	})
	if err != nil {
		return repository.TargetDecision{}, err
	}
	return resolution, nil
}

func (r *Repository) claimTargetDispatch(ctx context.Context, clock func() time.Time, generation uint64, ref issuance.AdmissionRef, at repository.TargetAt, observed uint64, operation repository.TargetOperation, dispatch string) (repository.ClaimOutcome, repository.TargetSlot, error) {
	var outcome repository.ClaimOutcome
	var slot repository.TargetSlot
	err := r.transactAdmission(ctx, clock, generation, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (repository.AdmittedChange, error) {
		var change repository.AdmissionChange
		var err error
		outcome, slot, change, err = repository.ClaimTargetDispatch(a, s, ref, at, observed, operation, dispatch, txn)
		return repository.AdmittedChange{Admission: change}, err
	})
	if err != nil {
		return 0, repository.TargetSlot{}, err
	}
	return outcome, slot, nil
}

// recordTargetOutcome reads no clock: it keeps evidence and permits nothing.
func (r *Repository) recordTargetOutcome(ctx context.Context, generation uint64, ref issuance.AdmissionRef, at repository.TargetAt, attempt uint64, dispatch string, outcome repository.TargetOutcome) (repository.TargetSlot, error) {
	var slot repository.TargetSlot
	err := r.transactAdmission(ctx, nil, generation, func(a repository.AdmissionState, s repository.State, _ repository.Txn) (repository.AdmittedChange, error) {
		var change repository.AdmissionChange
		var err error
		slot, change, err = repository.RecordTargetOutcome(a, s, ref, at, attempt, dispatch, outcome, generation)
		return repository.AdmittedChange{Admission: change}, err
	})
	if err != nil {
		return repository.TargetSlot{}, err
	}
	return slot, nil
}

func (r *Repository) advanceTarget(ctx context.Context, clock func() time.Time, generation uint64, ref issuance.AdmissionRef, at repository.TargetAt, next *issuance.Record) (repository.TargetDecision, error) {
	var resolution repository.TargetDecision
	err := r.transactAdmission(ctx, clock, generation, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (repository.AdmittedChange, error) {
		var change repository.AdmissionChange
		var err error
		resolution, change, err = repository.AdvanceTarget(a, s, ref, at, next, txn)
		return repository.AdmittedChange{Admission: change}, err
	})
	if err != nil {
		return repository.TargetDecision{}, err
	}
	return resolution, nil
}

func (r *Repository) getAdmission(ctx context.Context, ref issuance.AdmissionRef) (repository.Observation, error) {
	var observation repository.Observation
	err := r.observe(ctx, func(a repository.AdmissionState, s repository.State) error {
		var err error
		observation, err = repository.GetAdmission(a, s, ref)
		return err
	})
	return observation, err
}

func (r *Repository) lookupAddReceipt(ctx context.Context, ref issuance.AdmissionRef, child issuance.ID) (storage.AddReceipt, bool, error) {
	var receipt storage.AddReceipt
	var ok bool
	err := r.observe(ctx, func(a repository.AdmissionState, s repository.State) error {
		var err error
		receipt, ok, err = repository.LookupAddReceipt(a, s, ref, child)
		return err
	})
	return receipt, ok, err
}

// namespace returns the store namespace admission refs must carry.
func (r *Repository) namespace(ctx context.Context) (string, error) {
	var namespace string
	err := r.observe(ctx, func(a repository.AdmissionState, _ repository.State) error {
		namespace = a.Namespace
		return nil
	})
	return namespace, err
}

// The public admission route below is the candidate AdmissionRepository. A mem
// repository's namespace is fresh, so it never holds legacy admission state.
var _ storage.AdmissionRepository = (*Repository)(nil)

func (r *Repository) now() func() time.Time {
	if r.clock != nil {
		return r.clock
	}
	return time.Now
}

func (r *Repository) AdmissionNamespace(ctx context.Context) (string, error) {
	return r.namespace(ctx)
}

func (r *Repository) AllocateAdmission(ctx context.Context, request storage.CreationRequest, policy storage.AdmissionPolicy) (storage.AdmissionResult, error) {
	result, _, err := r.AllocateAdmissionOutcome(ctx, request, policy)
	return result, err
}

// AllocateAdmissionOutcome is AllocateAdmission that also reports whether an
// identical earlier request created the admission, for a host's wire.
func (r *Repository) AllocateAdmissionOutcome(ctx context.Context, request storage.CreationRequest, policy storage.AdmissionPolicy) (storage.AdmissionResult, bool, error) {
	decision, outcome, err := r.allocateAdmission(ctx, r.now(), capturedWriter(ctx).generation, request, policy)
	return decision.Result(), outcome == repository.CreationIdentical, err
}

func (r *Repository) UpdateAdmissionStatus(ctx context.Context, ref issuance.AdmissionRef) (storage.AdmissionResult, error) {
	decision, err := r.updateAdmissionStatus(ctx, r.now(), capturedWriter(ctx).generation, ref)
	return decision.Result(), err
}

func (r *Repository) GetAdmission(ctx context.Context, ref issuance.AdmissionRef) (storage.AdmissionObservation, error) {
	observation, err := r.getAdmission(ctx, ref)
	return storage.AdmissionObservation(observation), err
}

func (r *Repository) LookupAddReceipt(ctx context.Context, ref issuance.AdmissionRef, child issuance.ID) (storage.AddReceipt, bool, error) {
	return r.lookupAddReceipt(ctx, ref, child)
}

func (r *Repository) AddAdmitted(ctx context.Context, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, error) {
	version, _, err := r.AddAdmittedOutcome(ctx, ref, records, grant, id)
	return version, err
}

// AddAdmittedOutcome is AddAdmitted that also reports whether the Add
// replayed this child's receipt without writing, for a host's wire.
func (r *Repository) AddAdmittedOutcome(ctx context.Context, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, bool, error) {
	clock := r.now()
	if repository.GrantFree(ref, grant, id) {
		clock = nil
	}
	result, err := r.addAdmitted(ctx, clock, capturedWriter(ctx).generation, ref, records, grant, id)
	version, err := repository.AdmittedVersion(result, err)
	return version, err == nil && result.Outcome == repository.AddReplayed, err
}

// PutAdmittedRefreshGrant reads no clock: the settlement compares only stored facts.
func (r *Repository) PutAdmittedRefreshGrant(ctx context.Context, ref issuance.AdmissionRef, update storage.GrantUpdate) (uint64, error) {
	return r.putAdmittedRefreshGrant(ctx, nil, capturedWriter(ctx).generation, ref, update)
}

func (r *Repository) PutIssuanceEndAdmitted(ctx context.Context, ref issuance.AdmissionRef, request storage.IssuanceEndRequest) (storage.IssuanceEnd, error) {
	if err := storage.ValidateAdmittedEnd(request); err != nil {
		return storage.IssuanceEnd{}, err
	}
	var outcome repository.EndOutcome
	var end storage.IssuanceEnd
	err := r.transactAdmission(ctx, r.now(), capturedWriter(ctx).generation, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (repository.AdmittedChange, error) {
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

func (r *Repository) ReserveTarget(ctx context.Context, request storage.TargetRequest) (storage.TargetDecision, error) {
	return r.reserveTarget(ctx, r.now(), capturedWriter(ctx).generation, request)
}

func (r *Repository) ClaimTargetDispatch(ctx context.Context, ref issuance.AdmissionRef, at storage.TargetAt, observed uint64, operation storage.TargetOperation, dispatch string) (storage.ClaimOutcome, storage.TargetSlot, error) {
	return r.claimTargetDispatch(ctx, r.now(), capturedWriter(ctx).generation, ref, at, observed, operation, dispatch)
}

// RecordTargetOutcome reads no clock.
func (r *Repository) RecordTargetOutcome(ctx context.Context, ref issuance.AdmissionRef, at storage.TargetAt, attempt uint64, dispatch string, outcome storage.TargetOutcome) (storage.TargetSlot, error) {
	return r.recordTargetOutcome(ctx, capturedWriter(ctx).generation, ref, at, attempt, dispatch, outcome)
}

func (r *Repository) AdvanceTarget(ctx context.Context, ref issuance.AdmissionRef, at storage.TargetAt, next *issuance.Record) (storage.TargetDecision, error) {
	return r.advanceTarget(ctx, r.now(), capturedWriter(ctx).generation, ref, at, next)
}
