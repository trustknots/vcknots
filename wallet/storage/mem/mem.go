// Package mem supplies a concurrency-safe, volatile wallet repository.
package mem

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/keyreservation"
	"github.com/trustknots/vcknots/wallet/internal/porterr"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
)

// Repository isolates serialized records and grants from caller mutation.
type Repository struct {
	holderKeys keyreservation.Set
	mu         sync.Mutex
	tables
	// admission is nil until an admission route first runs.
	admission *repository.AdmissionState
	sealed    bool
	// clock is read only by timed admission decisions; nil reads time.Now.
	clock func() time.Time
}

// tables holds the stored rows; a write replaces them only after every
// fallible step has succeeded.
type tables struct {
	records            map[credential.ID][]byte
	payloadA, payloadB map[string][]byte
	grants             map[string]storage.Grant
	version            uint64
	grantKeys          map[string]bool
	ends               map[issuance.ID][]byte
	allocations        map[key.AllocationID][]byte
	retirements        map[string][]byte
	histories          map[key.AllocationID][]byte
}

// New returns an empty Repository; its zero value is also usable.
func New(options ...Option) *Repository {
	r := &Repository{}
	for _, option := range options {
		option(r)
	}
	return r
}

// Option configures a Repository.
type Option func(*Repository)

// WithClock sets the clock timed admission decisions read inside the mutex.
func WithClock(clock func() time.Time) Option {
	return func(r *Repository) { r.clock = clock }
}

func (r *tables) readRecord(id credential.ID) (credential.Record, string, error) {
	raw, ok := r.records[id]
	if !ok {
		return credential.Record{}, "", storage.ErrNotFound
	}
	e, record, differ, err := recordcodec.ReadReplicas(id, raw, func(digest string) ([]byte, []byte) {
		return r.payloadA[digest], r.payloadB[digest]
	})
	if differ || e.Version > r.version {
		err = errors.Join(err, fmt.Errorf("%w: mem: copies or high-water differ", credential.ErrSchema))
	}
	if err != nil {
		return credential.Record{}, "", err
	}
	return record, e.PayloadSHA256, nil
}

func (r *tables) state() (repository.State, error) {
	state := repository.State{Records: make(map[credential.ID]credential.Record, len(r.records)), Grants: r.grants, Version: r.version, GrantKeys: r.grantKeys, Ends: make(map[issuance.ID]storage.IssuanceEnd), Allocations: make(map[key.AllocationID]storage.KeyAllocation, len(r.allocations))}
	referenced := make(map[string]bool, len(r.records))
	for id := range r.records {
		record, digest, err := r.readRecord(id)
		if err != nil {
			return repository.State{}, err
		}
		state.Records[id] = record
		referenced[digest] = true
	}
	for _, payloads := range []map[string][]byte{r.payloadA, r.payloadB} {
		for digest := range payloads {
			if !referenced[digest] {
				return repository.State{}, fmt.Errorf("%w: mem: unreferenced payload", credential.ErrSchema)
			}
		}
	}
	for id, raw := range r.ends {
		end, err := repository.UnmarshalEnd(id, raw)
		if err != nil {
			return repository.State{}, err
		}
		state.Ends[id] = end
	}
	for id, raw := range r.allocations {
		a, err := repository.UnmarshalAllocation(id, raw)
		if err != nil {
			return repository.State{}, err
		}
		state.Allocations[id] = a
	}
	state.Members = repository.Members{Retirements: make(map[string]repository.MemberRetirement, len(r.retirements)), Histories: make(map[key.AllocationID]bool, len(r.histories))}
	for keyID, raw := range r.retirements {
		fact, err := repository.UnmarshalMemberRetirement(keyID, raw)
		if err != nil {
			return repository.State{}, err
		}
		state.Members.Retirements[keyID] = fact
	}
	for id, raw := range r.histories {
		if err := repository.ValidateMemberHistory(id, raw); err != nil {
			return repository.State{}, err
		}
		state.Members.Histories[id] = true
	}
	return state, repository.ValidateState(state)
}

func (r *Repository) write(ctx context.Context, decide func(repository.State) (repository.Change, error)) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	if err := r.checkWriter(ctx); err != nil {
		return 0, err
	}
	state, err := r.state()
	if err != nil {
		return 0, err
	}
	change, err := decide(state)
	if err != nil {
		return 0, err
	}
	encoded, err := r.encode(change)
	if err != nil {
		return 0, err
	}
	if r.admission == nil {
		r.apply(encoded)
		return change.Version, nil
	}
	// Once admissions exist, an ordinary write commits only when the admission
	// state stays valid with the store it leaves.
	if err := repository.ValidateAdmissionState(*r.admission, state); err != nil {
		return 0, err
	}
	staged := r.clone()
	staged.apply(encoded)
	next, err := staged.state()
	if err != nil {
		return 0, err
	}
	if err := repository.ValidateAdmissionState(*r.admission, next); err != nil {
		return 0, fmt.Errorf("%w: mem: the write would break an admission: %w", storage.ErrConflict, err)
	}
	r.tables = staged
	return change.Version, nil
}

// encodedChange is a change with every fallible conversion done.
type encodedChange struct {
	change      repository.Change
	records     map[credential.ID]recordcodec.EncodedRecord
	oldDigests  map[credential.ID]string
	ends        map[issuance.ID][]byte
	allocations map[key.AllocationID][]byte
	retirements map[string][]byte
}

func (r *tables) encode(change repository.Change) (encodedChange, error) {
	e := encodedChange{
		change:      change,
		records:     make(map[credential.ID]recordcodec.EncodedRecord, len(change.Records)),
		oldDigests:  make(map[credential.ID]string),
		ends:        make(map[issuance.ID][]byte, len(change.Ends)),
		allocations: make(map[key.AllocationID][]byte, len(change.Allocations)),
		retirements: make(map[string][]byte, len(change.Members.Retirements)),
	}
	for id, record := range change.Records {
		if raw, ok := r.records[id]; ok {
			envelope, err := recordcodec.DecodeEnvelope(id, raw)
			if err != nil {
				return encodedChange{}, err
			}
			e.oldDigests[id] = envelope.PayloadSHA256
		}
		if record == nil {
			continue
		}
		raw, err := recordcodec.EncodeRecord(id, *record)
		if err != nil {
			return encodedChange{}, fmt.Errorf("mem: encode record %s: %w", id, err)
		}
		e.records[id] = raw
	}
	for id, end := range change.Ends {
		raw, err := repository.MarshalEnd(end)
		if err != nil {
			return encodedChange{}, err
		}
		e.ends[id] = raw
	}
	for id, a := range change.Allocations {
		raw, err := repository.MarshalAllocation(a)
		if err != nil {
			return encodedChange{}, err
		}
		e.allocations[id] = raw
	}
	for keyID, fact := range change.Members.Retirements {
		raw, err := repository.MarshalMemberRetirement(keyID, fact)
		if err != nil {
			return encodedChange{}, err
		}
		e.retirements[keyID] = raw
	}
	return e, nil
}

// apply cannot fail.
func (r *tables) apply(e encodedChange) {
	change := e.change
	if r.allocations == nil {
		r.allocations = make(map[key.AllocationID][]byte)
	}
	for id, raw := range e.allocations {
		r.allocations[id] = raw
	}
	// Member facts are never deleted while their allocation row exists.
	if r.retirements == nil {
		r.retirements = make(map[string][]byte)
	}
	for keyID, raw := range e.retirements {
		r.retirements[keyID] = raw
	}
	if r.histories == nil {
		r.histories = make(map[key.AllocationID][]byte)
	}
	for id := range change.Members.Histories {
		r.histories[id] = []byte{repository.MemberHistoryValue}
	}
	if r.ends == nil {
		r.ends = make(map[issuance.ID][]byte)
	}
	for id, raw := range e.ends {
		r.ends[id] = raw
	}
	if r.records == nil {
		r.records = make(map[credential.ID][]byte)
	}
	if r.grants == nil {
		r.grants = make(map[string]storage.Grant)
	}
	if r.payloadA == nil {
		r.payloadA = make(map[string][]byte)
	}
	if r.payloadB == nil {
		r.payloadB = make(map[string][]byte)
	}
	for id, record := range change.Records {
		if old := e.oldDigests[id]; old != "" && (record == nil || old != e.records[id].Digest) {
			delete(r.payloadA, old)
			delete(r.payloadB, old)
		}
		if record == nil {
			delete(r.records, id)
		} else {
			r.records[id] = e.records[id].Envelope
			r.payloadA[e.records[id].Digest] = bytes.Clone(e.records[id].Payload)
			r.payloadB[e.records[id].Digest] = bytes.Clone(e.records[id].Payload)
		}
	}
	for dataset, grant := range change.Grants {
		if grant == nil {
			delete(r.grants, dataset)
		} else {
			stored := *grant
			stored.Value, stored.Datasets = bytes.Clone(grant.Value), slices.Clone(grant.Datasets)
			r.grants[dataset] = stored
		}
	}
	if r.grantKeys == nil {
		r.grantKeys = make(map[string]bool)
	}
	for id, pending := range change.GrantKeys {
		if pending {
			r.grantKeys[id] = true
		} else {
			delete(r.grantKeys, id)
		}
	}
	r.version = change.Version
}

func (r *Repository) Get(ctx context.Context, id credential.ID) (credential.Record, error) {
	if err := ctx.Err(); err != nil {
		return credential.Record{}, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	record, _, err := r.readRecord(id)
	return record, err
}

func (r *Repository) List(ctx context.Context) ([]credential.Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	state, err := r.state()
	if err != nil {
		return nil, err
	}
	ids := make([]credential.ID, 0, len(state.Records))
	for id := range state.Records {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	records := make([]credential.Record, 0, len(ids))
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
		}
		records = append(records, state.Records[id])
	}

	return records, nil
}

func (r *Repository) Add(ctx context.Context, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	batch, err := repository.AcceptAdd(records, grant, id)
	if err != nil || batch == nil {
		return 0, err
	}
	var sharedVersion uint64
	_, err = r.write(ctx, func(state repository.State) (repository.Change, error) {
		change, err := repository.Add(state, *batch)
		sharedVersion = change.GrantVersion
		return change, err
	})
	if err != nil {
		return 0, err
	}
	return sharedVersion, nil
}

func (r *Repository) Put(ctx context.Context, record credential.Record, expect uint64) (uint64, error) {
	return r.write(ctx, func(state repository.State) (repository.Change, error) { return repository.Put(state, record, expect) })
}

// ReserveKeyCleanup exclusively reserves id until the returned function is called.
func (r *Repository) ReserveKeyCleanup(ctx context.Context, id string) (func(), error) {
	return r.holderKeys.Reserve(ctx, id)
}

// ReserveKeyUse keeps cleanup out until the caller releases its use of id.
func (r *Repository) ReserveKeyUse(ctx context.Context, id string) (func(), error) {
	return r.holderKeys.ReserveUse(ctx, id)
}

func (r *Repository) Delete(ctx context.Context, id credential.ID, added uint64) error {
	_, err := r.write(ctx, func(state repository.State) (repository.Change, error) { return repository.Delete(state, id, added) })
	return err
}

// RetireCredential atomically removes a record and queues its unused holder key.
func (r *Repository) RetireCredential(ctx context.Context, id credential.ID, added uint64) error {
	_, err := r.write(ctx, func(state repository.State) (repository.Change, error) {
		return repository.RetireCredential(state, id, added)
	})
	return err
}

func (r *Repository) PutGrant(ctx context.Context, update storage.GrantUpdate) (uint64, error) {
	if err := storage.ValidateGrantUpdate(update); err != nil {
		return 0, err
	}
	return r.write(ctx, func(state repository.State) (repository.Change, error) {
		return repository.PutGrant(state, update)
	})
}

func (r *Repository) LookupGrant(ctx context.Context, dataset credential.DatasetID) (storage.Grant, bool, error) {
	if err := ctx.Err(); err != nil {
		return storage.Grant{}, false, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := storage.ValidateID(string(dataset)); err != nil {
		return storage.Grant{}, false, err
	}
	state, err := r.state()
	if err != nil {
		return storage.Grant{}, false, err
	}
	grant, ok := repository.LookupGrant(state, dataset)
	if ok {
		if err := repository.ValidateGrant(grant); err != nil {
			return storage.Grant{}, false, err
		}
	}
	grant.Value = bytes.Clone(grant.Value)
	grant.Datasets = slices.Clone(grant.Datasets)
	return grant, ok, nil
}

// LookupGrantMembers returns the Dataset's grant and, in credential ID order,
// the records of every Dataset it names, all from one state view. It still
// decodes and checks the whole state, as LookupGrant and List do.
func (r *Repository) LookupGrantMembers(ctx context.Context, dataset credential.DatasetID) (storage.Grant, []credential.Record, bool, error) {
	if err := ctx.Err(); err != nil {
		return storage.Grant{}, nil, false, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	if err := storage.ValidateID(string(dataset)); err != nil {
		return storage.Grant{}, nil, false, err
	}
	state, err := r.read(ctx)
	if err != nil {
		return storage.Grant{}, nil, false, err
	}
	grant, records, ok := repository.GrantMembers(state, dataset)
	if err := ctx.Err(); err != nil {
		return storage.Grant{}, nil, false, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	if !ok {
		return storage.Grant{}, nil, false, nil
	}
	if err := repository.ValidateGrant(grant); err != nil {
		return storage.Grant{}, nil, false, err
	}
	grant.Value = bytes.Clone(grant.Value)
	grant.Datasets = slices.Clone(grant.Datasets)
	return grant, records, true, nil
}

func (r *Repository) DeleteGrant(ctx context.Context, dataset credential.DatasetID, expect uint64) error {
	_, err := r.write(ctx, func(state repository.State) (repository.Change, error) {
		return repository.DeleteGrant(state, dataset, expect)
	})
	return err
}

var _ storage.Repository = (*Repository)(nil)

func (r *Repository) ListPendingKeyDeletions(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0, len(r.grantKeys))
	for id, pending := range r.grantKeys {
		if err := storage.ValidateID(id); err != nil {
			return nil, fmt.Errorf("%w: mem: pending grant key: %w", credential.ErrSchema, err)
		}
		if !pending {
			return nil, credential.ErrSchema
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, nil
}

// RetireUnallocatedKey queues a key no allocation records for deletion when nothing references it.
func (r *Repository) RetireUnallocatedKey(ctx context.Context, id string) error {
	_, err := r.write(ctx, func(state repository.State) (repository.Change, error) {
		return repository.RetireUnallocatedKey(state, id)
	})
	return err
}

func (r *Repository) AcknowledgeKeyDeletion(ctx context.Context, id string) error {
	_, err := r.write(ctx, func(state repository.State) (repository.Change, error) {
		return repository.AcknowledgeKeyDeletion(state, id)
	})
	return err
}

func (r *Repository) PutIssuanceEnd(ctx context.Context, request storage.IssuanceEndRequest) (storage.IssuanceEnd, error) {
	if err := issuance.ValidateEnd(request.Record, request.Mode, request.HasCause); err != nil {
		return storage.IssuanceEnd{}, err
	}
	var end storage.IssuanceEnd
	_, err := r.write(ctx, func(s repository.State) (repository.Change, error) {
		change, result, err := repository.PutIssuanceEnd(s, request)
		end = result
		return change, err
	})
	if err != nil && !errors.Is(err, issuance.ErrTransition) {
		return storage.IssuanceEnd{}, err
	}
	return end, err
}

func (r *Repository) AcknowledgeIssuanceKeyDeletions(ctx context.Context, keys storage.IssuanceKeyDeletions) error {
	if err := storage.ValidateIssuanceKeyDeletions(keys); err != nil {
		return err
	}
	_, err := r.write(ctx, func(s repository.State) (repository.Change, error) {
		return repository.AcknowledgeIssuanceKeyDeletions(s, keys)
	})
	return err
}

func (r *Repository) LookupIssuanceEnd(ctx context.Context, id issuance.ID) (storage.IssuanceEnd, bool, error) {
	if err := storage.ValidateID(string(id)); err != nil {
		return storage.IssuanceEnd{}, false, err
	}
	if err := ctx.Err(); err != nil {
		return storage.IssuanceEnd{}, false, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, err := r.state()
	if err != nil {
		return storage.IssuanceEnd{}, false, err
	}
	end, ok := repository.LookupIssuanceEnd(s, id)
	return end, ok, nil
}

func (r *Repository) BeginKeyAllocation(ctx context.Context, a storage.KeyAllocation) (storage.KeyAllocation, error) {
	return r.allocationWrite(ctx, func(s repository.State) (repository.Change, storage.KeyAllocation, error) {
		return repository.BeginKeyAllocation(s, a)
	})
}

func (r *Repository) RecordAllocatedKeys(ctx context.Context, id key.AllocationID, keys []string) (storage.KeyAllocation, error) {
	return r.allocationWrite(ctx, func(s repository.State) (repository.Change, storage.KeyAllocation, error) {
		return repository.RecordAllocatedKeys(s, id, keys)
	})
}

func (r *Repository) AbortKeyAllocation(ctx context.Context, id key.AllocationID, owner string) (storage.KeyAllocation, error) {
	return r.allocationWrite(ctx, func(s repository.State) (repository.Change, storage.KeyAllocation, error) {
		return repository.AbortKeyAllocation(s, id, owner)
	})
}

// allocationWrite returns the decided allocation, also with issuance.ErrTransition.
func (r *Repository) allocationWrite(ctx context.Context, decide func(repository.State) (repository.Change, storage.KeyAllocation, error)) (storage.KeyAllocation, error) {
	var result storage.KeyAllocation
	_, err := r.write(ctx, func(s repository.State) (repository.Change, error) {
		change, a, err := decide(s)
		result = a
		return change, err
	})
	if err != nil && !errors.Is(err, issuance.ErrTransition) {
		return storage.KeyAllocation{}, err
	}
	return result, err
}

func (r *Repository) LookupKeyAllocation(ctx context.Context, id key.AllocationID) (storage.KeyAllocation, bool, error) {
	if err := storage.ValidateID(string(id)); err != nil {
		return storage.KeyAllocation{}, false, err
	}
	s, err := r.read(ctx)
	if err != nil {
		return storage.KeyAllocation{}, false, err
	}
	a, ok := repository.LookupKeyAllocation(s, id)
	return a, ok, nil
}

func (r *Repository) KeyAllocationOf(ctx context.Context, keyID string) (storage.KeyAllocation, bool, error) {
	if err := storage.ValidateID(keyID); err != nil {
		return storage.KeyAllocation{}, false, err
	}
	s, err := r.read(ctx)
	if err != nil {
		return storage.KeyAllocation{}, false, err
	}
	a, ok := repository.KeyAllocationOf(s, keyID)
	return a, ok, nil
}

// ListKeyReleases lists aborted allocations awaiting an acknowledged Release.
func (r *Repository) ListKeyReleases(ctx context.Context) ([]key.AllocationID, error) {
	s, err := r.read(ctx)
	if err != nil {
		return nil, err
	}
	return repository.ListKeyReleases(s), nil
}

// AcknowledgeKeyRelease records a successful Release of an aborted allocation.
func (r *Repository) AcknowledgeKeyRelease(ctx context.Context, id key.AllocationID) (storage.KeyAllocation, error) {
	return r.allocationWrite(ctx, func(s repository.State) (repository.Change, storage.KeyAllocation, error) {
		return repository.AcknowledgeKeyRelease(s, id)
	})
}

// KeyReferenced reports whether a record or grant references the key or its deletion is pending.
func (r *Repository) KeyReferenced(ctx context.Context, keyID string) (bool, error) {
	if err := storage.ValidateID(keyID); err != nil {
		return false, err
	}
	s, err := r.read(ctx)
	if err != nil {
		return false, err
	}
	return repository.KeyReferenced(s, keyID), nil
}

func (r *Repository) read(ctx context.Context) (repository.State, error) {
	if err := ctx.Err(); err != nil {
		return repository.State{}, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	state, err := r.state()
	if err != nil {
		return repository.State{}, err
	}
	// Writes replace grant values, but mutate these table maps in place.
	state.Grants = maps.Clone(state.Grants)
	state.GrantKeys = maps.Clone(state.GrantKeys)
	return state, nil
}
