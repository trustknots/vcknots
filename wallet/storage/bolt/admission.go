//go:build !wasip1

package bolt

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

// The admission route below is private: only isolated successor images reach
// it, and Open never selects it. Existing methods keep schema 6, so they
// refuse a successor image before writing, as an older binary does.

// createSuccessor creates a successor image at a path that must not exist.
func createSuccessor(ctx context.Context, path string) (*Repository, error) {
	r, err := createFile(ctx, path, func(tx *bbolt.Tx) error {
		for _, name := range boltimage.SchemaBuckets(boltimage.SuccessorSchema) {
			if _, err := tx.CreateBucket([]byte(name)); err != nil {
				return err
			}
		}
		if err := boltimage.PutVersionMetadata(tx, boltimage.SuccessorSchema); err != nil {
			return err
		}
		return boltimage.InitializeAdmission(tx)
	})
	if r != nil {
		r.layout = boltimage.SuccessorSchema
	}
	return r, err
}

// openSuccessor opens an existing successor image and refuses every other
// format unchanged.
func openSuccessor(ctx context.Context, path string) (*Repository, error) {
	r, err := openImage(ctx, path, func(tx *bbolt.Tx) error {
		if err := boltimage.ValidateFormat(tx, boltimage.SuccessorSchema); err != nil {
			return err
		}
		_, _, err := successorState(tx)
		return err
	})
	if r != nil {
		r.layout = boltimage.SuccessorSchema
	}
	return r, err
}

// successorState reads the store and admission state of one transaction and
// validates them together.
func successorState(tx *bbolt.Tx) (repository.State, repository.AdmissionState, error) {
	s, err := state(tx)
	if err != nil {
		return repository.State{}, repository.AdmissionState{}, err
	}
	a, err := boltimage.LoadAdmission(tx)
	if err == nil {
		err = repository.ValidateAdmissionState(a, s)
	}
	if err != nil {
		return repository.State{}, repository.AdmissionState{}, err
	}
	return s, a, nil
}

// admit samples the clock, decides and applies in one Update; cancellation is
// checked again after the state is read, just before the clock. The store and
// admission rows commit together or not at all, and a nil Store keeps the
// data version. A decision that returns no error, a first expiry included,
// commits before its result reaches the caller.
func (r *Repository) transactAdmission(ctx context.Context, clock func() time.Time, generation uint64, decide func(repository.AdmissionState, repository.State, repository.Txn) (repository.AdmittedChange, error)) error {
	if err := r.validate(); err != nil {
		return err
	}
	if err := r.admitting(); err != nil {
		return err
	}
	err := r.update(ctx, func(tx *bbolt.Tx) error {
		s, a, err := successorState(tx)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
		}
		// A route without a clock decides with a zero sample, which every timed
		// decision refuses as unavailable.
		txn := repository.Txn{Generation: generation}
		if r.writer.namespace != "" {
			txn.Generation = r.writer.generation
		}
		if clock != nil {
			txn.Sample = clock()
		}
		change, err := decide(a, s, txn)
		if err != nil {
			return err
		}
		if change.Store == nil && change.Admission.Empty() {
			return errNoWrite
		}
		if change.Store != nil {
			if err := apply(tx, *change.Store); err != nil {
				return err
			}
		}
		if err := boltimage.PutAdmission(tx, a, change.Admission); err != nil {
			return err
		}
		// The image must read back as valid state before it commits.
		_, _, err = successorState(tx)
		return err
	})
	if errors.Is(err, errNoWrite) {
		return nil
	}
	return err
}

// admitting refuses a handle whose layout holds no admission state, before
// any transaction, as the schema check of such a file would.
func (r *Repository) admitting() error {
	if !boltimage.Admitting(r.layout) {
		return fmt.Errorf("%w: bolt: the image holds no admission state", credential.ErrSchema)
	}
	return nil
}

// errNoWrite rolls back the Update of a decision that changes nothing, such as
// an exact retry: it stays serialized with other writers but commits no page.
var errNoWrite = errors.New("bolt: admission decision writes nothing")

// observe reads the store and admission state of one View.
func (r *Repository) observe(ctx context.Context, read func(repository.AdmissionState, repository.State) error) error {
	if err := r.validate(); err != nil {
		return err
	}
	if err := r.admitting(); err != nil {
		return err
	}
	return r.transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		s, a, err := successorState(tx)
		if err != nil {
			return err
		}
		return read(a, s)
	})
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

// The target routes below decide in the same Update as every admission
// decision, so a reservation commits with the time and expiry it observed,
// and reads back from the image before it commits.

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
	err := r.transactAdmission(ctx, nil, generation, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (repository.AdmittedChange, error) {
		var change repository.AdmissionChange
		var err error
		slot, change, err = repository.RecordTargetOutcome(a, s, ref, at, attempt, dispatch, outcome, txn.Generation)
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
