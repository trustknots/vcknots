//go:build !wasip1

// Package bolt supplies a file-backed wallet repository using bbolt.
// It stores credentials and grants without encryption and is unavailable on wasip1.
package bolt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/keyreservation"
	"github.com/trustknots/vcknots/wallet/internal/porterr"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

// ErrOldFormat identifies files written by the legacy credential store.
var ErrOldFormat = errors.New("bolt: file written by the legacy credential store")

// Repository stores versioned credential records in one bbolt file; use Open before calling its methods.
type Repository struct {
	holderKeys keyreservation.Set
	db         *bbolt.DB
	// layout is the stored schema identity every transaction requires; the
	// zero value is SchemaVersion. Only the package's private successor and
	// indexed constructors set another, and Open never does.
	layout string
	writer writerIdentity
}

// Open opens a schema 1.0.0 repository or initializes an empty file. New files
// are created with mode 0600. Close the returned repository to release its
// file lock. Open waits up to one second for that lock.
//
// Open performs no migration or repair. It returns [ErrOldFormat] for files
// from the legacy credential store and [credential.ErrSchema] for unsupported
// bbolt layouts or invalid repository data. Lock timeouts, filesystem path
// errors from bbolt, and repository initialization failures wrap
// [porterr.ErrUnavailable]. Refused legacy and unsupported layouts are left
// unchanged.
func Open(path string) (*Repository, error) {
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	var empty bool
	err = db.View(func(tx *bbolt.Tx) error {
		if tx.Bucket([]byte("CredentialStorage")) != nil {
			return ErrOldFormat
		}
		k, _ := tx.Cursor().First()
		empty = k == nil
		if empty {
			return nil
		}
		if err := boltimage.ValidateFormat(tx, boltimage.SchemaVersion); err != nil {
			return err
		}
		_, err := state(tx)
		return err
	})
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	db.NoFreelistSync = false
	if !empty {
		return &Repository{db: db}, nil
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, name := range boltimage.SchemaBuckets(boltimage.SchemaVersion) {
			if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
				return err
			}
		}
		return putMetadata(tx)
	})
	if err != nil {
		return nil, fmt.Errorf("%w: bolt: initialize: %w", porterr.ErrUnavailable, errors.Join(err, db.Close()))
	}
	return &Repository{db: db}, nil
}

// openDB opens path without committing anything. bbolt otherwise commits an
// unsynced freelist before the format can be inspected.
func openDB(path string) (*bbolt.DB, error) {
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{NoFreelistSync: true, Timeout: time.Second})
	if err != nil {
		var pathErr *fs.PathError
		if errors.Is(err, bolterrors.ErrTimeout) || errors.As(err, &pathErr) {
			return nil, fmt.Errorf("%w: bolt: open: %w", porterr.ErrUnavailable, err)
		}
		return nil, fmt.Errorf("%w: bolt: open: %w", credential.ErrSchema, err)
	}
	return db, nil
}

// Close closes the file and makes this Repository unavailable.
func (r *Repository) Close() error {
	if err := r.validate(); err != nil {
		return err
	}
	return r.db.Close()
}

// transact runs f on a fully validated image of this repository's layout.
func (r *Repository) transact(ctx context.Context, transaction func(func(*bbolt.Tx) error) error, f func(*bbolt.Tx) error) error {
	return transactAt(ctx, func(tx *bbolt.Tx) error { return boltimage.ValidateFormat(tx, r.schema()) }, transaction, f)
}

func (r *Repository) update(ctx context.Context, f func(*bbolt.Tx) error) error {
	return r.transact(ctx, r.db.Update, func(tx *bbolt.Tx) error {
		if err := checkWriter(tx, r.writer); err != nil {
			return err
		}
		return f(tx)
	})
}

// schema is the stored schema identity of this repository's layout.
func (r *Repository) schema() string {
	if r.layout == "" {
		return boltimage.SchemaVersion
	}
	return r.layout
}

// transactAt runs f only on an image that check accepts.
func transactAt(ctx context.Context, check func(*bbolt.Tx) error, transaction func(func(*bbolt.Tx) error) error, f func(*bbolt.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	var operationErr error
	err := transaction(func(tx *bbolt.Tx) error {
		if err := ctx.Err(); err != nil {
			operationErr = fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
		} else if err := check(tx); err != nil {
			operationErr = err
		} else {
			operationErr = f(tx)
		}
		return operationErr
	})
	if err != nil && operationErr == nil {
		return fmt.Errorf("%w: bolt: transaction: %w", porterr.ErrUnavailable, err)
	}
	return err
}

func loadRecord(tx *bbolt.Tx, id credential.ID) (credential.Record, error) {
	stored, _, err := boltimage.LoadRecord(tx, id)
	return stored, err
}

func (r *Repository) Get(ctx context.Context, id credential.ID) (credential.Record, error) {
	if err := r.validate(); err != nil {
		return credential.Record{}, err
	}
	var stored credential.Record
	err := r.transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		var err error
		stored, _, err = boltimage.LoadRecord(tx, id)
		return err
	})
	return stored, err
}

func (r *Repository) List(ctx context.Context) ([]credential.Record, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	var stored []credential.Record
	err := r.transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		var err error
		stored, err = records(ctx, tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	if stored == nil {
		stored = []credential.Record{}
	}
	return stored, nil
}

func records(ctx context.Context, tx *bbolt.Tx) ([]credential.Record, error) {
	snapshot, err := state(tx)
	if err != nil {
		return nil, err
	}
	ids := make([]credential.ID, 0, len(snapshot.Records))
	for id := range snapshot.Records {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	stored := make([]credential.Record, 0, len(ids))
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
		}
		stored = append(stored, snapshot.Records[id])
	}
	return stored, nil
}

func state(tx *bbolt.Tx) (repository.State, error) {
	referenced := make(map[string]bool)
	snapshot, err := loadState(tx, func(tx *bbolt.Tx, id credential.ID) (credential.Record, error) {
		stored, digest, err := boltimage.LoadRecord(tx, id)
		if err == nil {
			referenced[digest] = true
		}
		return stored, err
	})
	if err != nil {
		return repository.State{}, err
	}
	for _, name := range []string{boltimage.PayloadABucket, boltimage.PayloadBBucket} {
		if err := tx.Bucket([]byte(name)).ForEach(func(digest, _ []byte) error {
			if !referenced[string(digest)] {
				return fmt.Errorf("%w: unreferenced payload", credential.ErrSchema)
			}
			return nil
		}); err != nil {
			return repository.State{}, err
		}
	}
	// ValidateFormat admits the index bucket on the indexed layout only.
	if tx.Bucket([]byte(boltimage.DatasetIndexBucket)) != nil {
		if err := boltimage.ValidateDatasetIndex(tx, snapshot); err != nil {
			return repository.State{}, err
		}
	}
	return snapshot, nil
}

func loadState(tx *bbolt.Tx, decode func(*bbolt.Tx, credential.ID) (credential.Record, error)) (repository.State, error) {
	s, err := boltimage.LoadSnapshot(tx, decode)
	if err == nil {
		err = repository.ValidateState(s)
	}
	return s, err
}

func (r *Repository) write(ctx context.Context, decide func(repository.State) (repository.Change, error)) (uint64, error) {
	if err := r.validate(); err != nil {
		return 0, err
	}
	var version uint64
	err := r.update(ctx, func(tx *bbolt.Tx) error {
		read := state
		if boltimage.Admitting(r.layout) {
			read = func(tx *bbolt.Tx) (repository.State, error) {
				s, _, err := successorState(tx)
				return s, err
			}
		}
		snapshot, err := read(tx)
		if err != nil {
			return err
		}
		change, err := decide(snapshot)
		if err != nil {
			return err
		}
		version = change.Version
		if err := apply(tx, change); err != nil {
			return err
		}
		if !boltimage.Admitting(r.layout) {
			return nil
		}
		// An ordinary write on a successor image commits only when the
		// admission state stays valid with the store it leaves.
		if _, _, err := successorState(tx); err != nil {
			return fmt.Errorf("%w: bolt: the write would break an admission: %w", storage.ErrConflict, err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}

// apply writes a decided change and makes its Version the data version. On
// the indexed layout it also writes the Dataset index in the same transaction.
func apply(tx *bbolt.Tx, change repository.Change) error {
	indexed := tx.Bucket([]byte(boltimage.DatasetIndexBucket)) != nil
	index := boltimage.IndexChange{Removed: make(map[credential.ID]credential.DatasetID), Added: make(map[credential.ID]credential.DatasetID), Grants: change.Grants}
	for id, record := range change.Records {
		bucket := tx.Bucket([]byte(boltimage.RecordsBucket))
		var next recordcodec.EncodedRecord
		if record != nil {
			var err error
			next, err = recordcodec.EncodeRecord(id, *record)
			if err != nil {
				return fmt.Errorf("bolt: encode record: %w", err)
			}
		}
		if previous := bucket.Get([]byte(id)); previous != nil {
			e, err := recordcodec.DecodeEnvelope(id, previous)
			if err != nil {
				return err
			}
			index.Removed[id] = e.Dataset
			index.Touch(e.Dataset)
			if record == nil || e.PayloadSHA256 != next.Digest {
				for _, name := range []string{boltimage.PayloadABucket, boltimage.PayloadBBucket} {
					if err := tx.Bucket([]byte(name)).Delete([]byte(e.PayloadSHA256)); err != nil {
						return err
					}
				}
			}
		}
		if record == nil {
			if err := bucket.Delete([]byte(id)); err != nil {
				return err
			}
		} else {
			index.Added[id] = record.Dataset
			index.Touch(record.Dataset)
			if err := bucket.Put([]byte(id), next.Envelope); err != nil {
				return err
			}
			for _, name := range []string{boltimage.PayloadABucket, boltimage.PayloadBBucket} {
				if err := tx.Bucket([]byte(name)).Put([]byte(next.Digest), next.Payload); err != nil {
					return err
				}
			}
		}
	}

	for id, grant := range change.Grants {
		bucket := tx.Bucket([]byte(boltimage.GrantsBucket))
		if indexed {
			previous, _, err := boltimage.GrantByID(tx, id)
			if err != nil {
				return err
			}
			index.Touch(previous.Datasets...)
			if grant != nil {
				index.Touch(grant.Datasets...)
			}
		}
		if grant == nil {
			if err := bucket.Delete([]byte(id)); err != nil {
				return err
			}
		} else {
			if grant.ClientInstanceKeyID != "" {
				// Older binaries must refuse this image before writing a grant
				// whose client instance key they cannot preserve.
				if err := tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.ClientInstanceKeysKey), []byte{1}); err != nil {
					return err
				}
			}
			raw, err := json.Marshal(grant)
			if err != nil {
				return fmt.Errorf("bolt: encode grant: %w", err)
			}
			if err := bucket.Put([]byte(id), raw); err != nil {
				return err
			}
		}
	}
	for id, pending := range change.GrantKeys {
		bucket := tx.Bucket([]byte(boltimage.GrantKeysBucket))
		if pending {
			if err := bucket.Put([]byte(id), []byte{1}); err != nil {
				return err
			}
		} else {
			if err := bucket.Delete([]byte(id)); err != nil {
				return err
			}
		}
	}
	for id, a := range change.Allocations {
		raw, err := repository.MarshalAllocation(a)
		if err != nil {
			return err
		}
		bucket, err := tx.CreateBucketIfNotExists([]byte(boltimage.KeyAllocationsBucket))
		if err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.KeyAllocationsKey), []byte{1}); err != nil {
			return err
		}
		if err := bucket.Put([]byte(id), raw); err != nil {
			return err
		}
	}
	for id, end := range change.Ends {
		raw, err := repository.MarshalEnd(end)
		if err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.EndsBucket)).Put([]byte(id), raw); err != nil {
			return err
		}
	}
	if err := applyMembers(tx, change.Members); err != nil {
		return err
	}
	if indexed {
		if err := boltimage.ApplyDatasetIndex(tx, index); err != nil {
			return err
		}
	}
	return tx.Bucket([]byte(boltimage.MetadataBucket)).SetSequence(change.Version)
}

// applyMembers writes new or advanced member facts. The first one creates
// both member buckets and their marker in the same transaction; facts are
// never deleted.
func applyMembers(tx *bbolt.Tx, members repository.Members) error {
	if len(members.Retirements) == 0 && len(members.Histories) == 0 {
		return nil
	}
	retirements, err := tx.CreateBucketIfNotExists([]byte(boltimage.KeyMemberRetirementsBucket))
	if err != nil {
		return err
	}
	histories, err := tx.CreateBucketIfNotExists([]byte(boltimage.KeyMemberHistoriesBucket))
	if err != nil {
		return err
	}
	if err := tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.KeyMembersKey), []byte{1}); err != nil {
		return err
	}
	for keyID, fact := range members.Retirements {
		raw, err := repository.MarshalMemberRetirement(keyID, fact)
		if err != nil {
			return err
		}
		if err := retirements.Put([]byte(keyID), raw); err != nil {
			return err
		}
	}
	for id := range members.Histories {
		if err := histories.Put([]byte(id), []byte{repository.MemberHistoryValue}); err != nil {
			return err
		}
	}
	return nil
}

func (r *Repository) Add(ctx context.Context, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, error) {
	if err := r.validate(); err != nil {
		return 0, err
	}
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
	if err := r.validate(); err != nil {
		return nil, err
	}
	return r.holderKeys.Reserve(ctx, id)
}

// ReserveKeyUse keeps cleanup out until the caller releases its use of id.
func (r *Repository) ReserveKeyUse(ctx context.Context, id string) (func(), error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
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
	if err := r.validate(); err != nil {
		return 0, err
	}
	if err := storage.ValidateGrantUpdate(update); err != nil {
		return 0, err
	}
	return r.write(ctx, func(state repository.State) (repository.Change, error) {
		return repository.PutGrant(state, update)
	})
}

func (r *Repository) LookupGrant(ctx context.Context, dataset credential.DatasetID) (storage.Grant, bool, error) {
	if err := r.validate(); err != nil {
		return storage.Grant{}, false, err
	}
	var grant storage.Grant
	var ok bool
	err := r.transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		var err error
		if err = storage.ValidateID(string(dataset)); err != nil {
			return err
		}
		snapshot, stateErr := state(tx)
		if stateErr != nil {
			return stateErr
		}
		grant, ok = repository.LookupGrant(snapshot, dataset)
		return err
	})
	return grant, ok, err
}

// LookupGrantMembers returns the Dataset's grant and, in credential ID order,
// the records of every Dataset it names, all from one read transaction. On
// schemas 6 and 7 it loads and checks the whole state, as LookupGrant and
// List do; the indexed layout reads only the selected rows.
func (r *Repository) LookupGrantMembers(ctx context.Context, dataset credential.DatasetID) (storage.Grant, []credential.Record, bool, error) {
	if err := r.validate(); err != nil {
		return storage.Grant{}, nil, false, err
	}
	if r.layout == boltimage.IndexedSchema {
		grant, records, ok, _, err := r.indexedGrantMembers(ctx, dataset)
		return grant, records, ok, err
	}
	var grant storage.Grant
	var records []credential.Record
	var ok bool
	err := r.transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		if err := storage.ValidateID(string(dataset)); err != nil {
			return err
		}
		snapshot, err := state(tx)
		if err != nil {
			return err
		}
		grant, records, ok = repository.GrantMembers(snapshot, dataset)
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
		}
		return nil
	})
	if err != nil || !ok {
		return storage.Grant{}, nil, false, err
	}
	return grant, records, true, nil
}

func (r *Repository) DeleteGrant(ctx context.Context, dataset credential.DatasetID, expect uint64) error {
	_, err := r.write(ctx, func(state repository.State) (repository.Change, error) {
		return repository.DeleteGrant(state, dataset, expect)
	})
	return err
}

var _ storage.Repository = (*Repository)(nil)

func (r *Repository) validate() error {
	if r == nil || r.db == nil {
		return fmt.Errorf("%w: bolt: use Open to configure the repository", errconfig.ErrConfig)
	}
	return nil
}

func (r *Repository) ListPendingKeyDeletions(ctx context.Context) ([]string, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	var ids []string
	err := r.transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(boltimage.GrantKeysBucket)).ForEach(func(id, raw []byte) error {
			if !bytes.Equal(raw, []byte{1}) {
				return credential.ErrSchema
			}
			if err := storage.ValidateID(string(id)); err != nil {
				return fmt.Errorf("%w: bolt: pending grant key: %w", credential.ErrSchema, err)
			}
			ids = append(ids, string(id))
			return nil
		})
	})
	if err != nil {
		return nil, err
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

func putMetadata(tx *bbolt.Tx) error {
	return boltimage.PutVersionMetadata(tx, boltimage.SchemaVersion)
}

func (r *Repository) PutIssuanceEnd(ctx context.Context, request storage.IssuanceEndRequest) (storage.IssuanceEnd, error) {
	if err := r.validate(); err != nil {
		return storage.IssuanceEnd{}, err
	}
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
	if err := r.validate(); err != nil {
		return err
	}
	if err := storage.ValidateIssuanceKeyDeletions(keys); err != nil {
		return err
	}
	_, err := r.write(ctx, func(s repository.State) (repository.Change, error) {
		return repository.AcknowledgeIssuanceKeyDeletions(s, keys)
	})
	return err
}

func (r *Repository) LookupIssuanceEnd(ctx context.Context, id issuance.ID) (storage.IssuanceEnd, bool, error) {
	if err := r.validate(); err != nil {
		return storage.IssuanceEnd{}, false, err
	}
	if err := storage.ValidateID(string(id)); err != nil {
		return storage.IssuanceEnd{}, false, err
	}
	var end storage.IssuanceEnd
	var ok bool
	err := r.transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		s, err := state(tx)
		if err != nil {
			return err
		}
		end, ok = repository.LookupIssuanceEnd(s, id)
		return nil
	})
	return end, ok, err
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
	var transition bool
	_, err := r.write(ctx, func(s repository.State) (repository.Change, error) {
		change, a, err := decide(s)
		result = a
		if errors.Is(err, issuance.ErrTransition) {
			// The stored decision is the answer; the transaction commits nothing.
			transition = true
			return repository.Change{Version: s.Version}, nil
		}
		return change, err
	})
	if err != nil {
		return storage.KeyAllocation{}, err
	}
	if transition {
		return result, issuance.ErrTransition
	}
	return result, nil
}

func (r *Repository) LookupKeyAllocation(ctx context.Context, id key.AllocationID) (storage.KeyAllocation, bool, error) {
	return r.readAllocation(ctx, string(id), func(s repository.State) (storage.KeyAllocation, bool) {
		return repository.LookupKeyAllocation(s, id)
	})
}

func (r *Repository) KeyAllocationOf(ctx context.Context, keyID string) (storage.KeyAllocation, bool, error) {
	return r.readAllocation(ctx, keyID, func(s repository.State) (storage.KeyAllocation, bool) {
		return repository.KeyAllocationOf(s, keyID)
	})
}

// ListKeyReleases lists aborted allocations awaiting an acknowledged Release.
func (r *Repository) ListKeyReleases(ctx context.Context) ([]key.AllocationID, error) {
	var ids []key.AllocationID
	err := r.view(ctx, func(s repository.State) { ids = repository.ListKeyReleases(s) })
	return ids, err
}

// AcknowledgeKeyRelease records a successful Release of an aborted allocation.
func (r *Repository) AcknowledgeKeyRelease(ctx context.Context, id key.AllocationID) (storage.KeyAllocation, error) {
	return r.allocationWrite(ctx, func(s repository.State) (repository.Change, storage.KeyAllocation, error) {
		return repository.AcknowledgeKeyRelease(s, id)
	})
}

// KeyReferenced reports whether a record or grant references the key or its deletion is pending.
func (r *Repository) KeyReferenced(ctx context.Context, keyID string) (bool, error) {
	if err := r.validate(); err != nil {
		return false, err
	}
	if err := storage.ValidateID(keyID); err != nil {
		return false, err
	}
	var referenced bool
	err := r.view(ctx, func(s repository.State) { referenced = repository.KeyReferenced(s, keyID) })
	return referenced, err
}

// view reads one consistent snapshot.
func (r *Repository) view(ctx context.Context, read func(repository.State)) error {
	if err := r.validate(); err != nil {
		return err
	}
	return r.transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		snapshot, err := state(tx)
		if err == nil {
			read(snapshot)
		}
		return err
	})
}

func (r *Repository) readAllocation(ctx context.Context, id string, lookup func(repository.State) (storage.KeyAllocation, bool)) (storage.KeyAllocation, bool, error) {
	if err := r.validate(); err != nil {
		return storage.KeyAllocation{}, false, err
	}
	if err := storage.ValidateID(id); err != nil {
		return storage.KeyAllocation{}, false, err
	}
	var a storage.KeyAllocation
	var ok bool
	err := r.transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		snapshot, err := state(tx)
		if err == nil {
			a, ok = lookup(snapshot)
		}
		return err
	})
	return a, ok, err
}
