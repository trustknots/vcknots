// Package mem supplies a concurrency-safe, volatile wallet repository.
package mem

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/trustknots/vcknots/wallet/internal/keyreservation"
	"github.com/trustknots/vcknots/wallet/internal/porterr"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
)

// Repository isolates serialized records and grants from caller mutation.
type Repository struct {
	holderKeys         keyreservation.Set
	mu                 sync.Mutex
	records            map[credential.ID][]byte
	payloadA, payloadB map[string][]byte
	grants             map[string]storage.Grant
	version            uint64
	grantKeys          map[string]bool
	ends               map[issuance.ID][]byte
}

// New returns an empty Repository; its zero value is also usable.
func New() *Repository { return &Repository{} }

func (r *Repository) record(id credential.ID) (credential.Record, error) {
	raw, ok := r.records[id]
	if !ok {
		return credential.Record{}, storage.ErrNotFound
	}
	e, err := repository.DecodeEnvelope(id, raw)
	if err != nil {
		return credential.Record{}, err
	}
	a, b := r.payloadA[e.PayloadSHA256], r.payloadB[e.PayloadSHA256]
	record, errA := repository.DecodeRecord(id, raw, a)
	_, errB := repository.DecodeRecord(id, raw, b)
	err = errors.Join(errA, errB)
	if !bytes.Equal(a, b) || e.Version > r.version {
		err = errors.Join(err, fmt.Errorf("%w: mem: copies or high-water differ", credential.ErrSchema))
	}
	if err != nil {
		return credential.Record{}, err
	}

	return record, nil
}

func (r *Repository) state() (repository.State, error) {
	state := repository.State{Records: make(map[credential.ID]credential.Record, len(r.records)), Grants: r.grants, Version: r.version, GrantKeys: r.grantKeys, Ends: make(map[issuance.ID]storage.IssuanceEnd)}
	for id := range r.records {
		record, err := r.record(id)
		if err != nil {
			return repository.State{}, err
		}
		state.Records[id] = record
	}
	referenced := make(map[string]bool, len(r.records))
	for id, raw := range r.records {
		e, err := repository.DecodeEnvelope(id, raw)
		if err != nil {
			return repository.State{}, err
		}
		referenced[e.PayloadSHA256] = true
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
	return state, repository.ValidateState(state)
}

func (r *Repository) write(ctx context.Context, decide func(repository.State) (repository.Change, error)) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	state, err := r.state()
	if err != nil {
		return 0, err
	}
	change, err := decide(state)
	if err != nil {
		return 0, err
	}
	encoded := make(map[credential.ID]repository.EncodedRecord, len(change.Records))
	oldDigests := make(map[credential.ID]string)
	for id, record := range change.Records {
		if raw, ok := r.records[id]; ok {
			e, err := repository.DecodeEnvelope(id, raw)
			if err != nil {
				return 0, err
			}
			oldDigests[id] = e.PayloadSHA256
		}
		if record == nil {
			continue
		}
		raw, err := repository.EncodeRecord(id, *record)
		if err != nil {
			return 0, fmt.Errorf("mem: encode record %s: %w", id, err)
		}
		encoded[id] = raw
	}
	ends := make(map[issuance.ID][]byte, len(change.Ends))
	for id, end := range change.Ends {
		raw, err := repository.MarshalEnd(end)
		if err != nil {
			return 0, err
		}
		ends[id] = raw
	}
	if r.ends == nil {
		r.ends = make(map[issuance.ID][]byte)
	}
	for id, raw := range ends {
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
		if old := oldDigests[id]; old != "" && (record == nil || old != encoded[id].Digest) {
			delete(r.payloadA, old)
			delete(r.payloadB, old)
		}
		if record == nil {
			delete(r.records, id)
		} else {
			r.records[id] = encoded[id].Envelope
			r.payloadA[encoded[id].Digest] = bytes.Clone(encoded[id].Payload)
			r.payloadB[encoded[id].Digest] = bytes.Clone(encoded[id].Payload)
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
	return change.Version, nil
}

func (r *Repository) Get(ctx context.Context, id credential.ID) (credential.Record, error) {
	if err := ctx.Err(); err != nil {
		return credential.Record{}, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.record(id)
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
	if err := storage.ValidateGrantKey(string(dataset)); err != nil {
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

func (r *Repository) DeleteGrant(ctx context.Context, dataset credential.DatasetID, expect uint64) error {
	_, err := r.write(ctx, func(state repository.State) (repository.Change, error) {
		return repository.DeleteGrant(state, dataset, expect)
	})
	return err
}

var _ storage.Repository = (*Repository)(nil)

func (r *Repository) ListGrantKeys(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0, len(r.grantKeys))
	for id, pending := range r.grantKeys {
		if err := storage.ValidateGrantKey(id); err != nil {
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

func (r *Repository) DeleteGrantKey(ctx context.Context, id string) error {
	_, err := r.write(ctx, func(state repository.State) (repository.Change, error) { return repository.DeleteGrantKey(state, id) })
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

func (r *Repository) DeleteIssuanceKeys(ctx context.Context, keys storage.IssuanceKeys) error {
	if err := storage.ValidateIssuanceKeys(keys); err != nil {
		return err
	}
	_, err := r.write(ctx, func(s repository.State) (repository.Change, error) { return repository.DeleteIssuanceKeys(s, keys) })
	return err
}

func (r *Repository) LookupIssuanceEnd(ctx context.Context, id issuance.ID) (storage.IssuanceEnd, bool, error) {
	if err := storage.ValidateGrantKey(string(id)); err != nil {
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
