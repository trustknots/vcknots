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
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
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
}

// Open opens a schema-6 repository or initializes an empty file. New files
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
	// bbolt otherwise commits an unsynced freelist before the format can be inspected.
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{NoFreelistSync: true, Timeout: time.Second})
	if err != nil {
		var pathErr *fs.PathError
		if errors.Is(err, bolterrors.ErrTimeout) || errors.As(err, &pathErr) {
			return nil, fmt.Errorf("%w: bolt: open: %w", porterr.ErrUnavailable, err)
		}
		return nil, fmt.Errorf("%w: bolt: open: %w", credential.ErrSchema, err)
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

// Close closes the file and makes this Repository unavailable.
func (r *Repository) Close() error {
	if err := r.validate(); err != nil {
		return err
	}
	return r.db.Close()
}

func transact(ctx context.Context, transaction func(func(*bbolt.Tx) error) error, f func(*bbolt.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	var operationErr error
	err := transaction(func(tx *bbolt.Tx) error {
		if err := ctx.Err(); err != nil {
			operationErr = fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
		} else if err := boltimage.ValidateFormat(tx, boltimage.SchemaVersion); err != nil {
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

func record(tx *bbolt.Tx, id credential.ID) (credential.Record, error) {
	raw := tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id))
	if raw == nil {
		if tx.Bucket([]byte(boltimage.RecordsBucket)).Bucket([]byte(id)) != nil {
			return credential.Record{}, credential.ErrSchema
		}
		return credential.Record{}, storage.ErrNotFound
	}
	e, err := repository.DecodeEnvelope(id, raw)
	if err != nil {
		return credential.Record{}, err
	}
	a := tx.Bucket([]byte(boltimage.PayloadABucket)).Get([]byte(e.PayloadSHA256))
	b := tx.Bucket([]byte(boltimage.PayloadBBucket)).Get([]byte(e.PayloadSHA256))
	stored, errA := repository.DecodeRecord(id, raw, a)
	_, errB := repository.DecodeRecord(id, raw, b)
	err = errors.Join(errA, errB)
	if !bytes.Equal(a, b) || e.Version > tx.Bucket([]byte(boltimage.MetadataBucket)).Sequence() {
		err = errors.Join(err, fmt.Errorf("%w: bolt: copies or high-water differ", credential.ErrSchema))
	}
	if err != nil {
		return credential.Record{}, err
	}
	return stored, nil
}

func (r *Repository) Get(ctx context.Context, id credential.ID) (credential.Record, error) {
	if err := r.validate(); err != nil {
		return credential.Record{}, err
	}
	var stored credential.Record
	err := transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		var err error
		stored, err = record(tx, id)
		return err
	})
	return stored, err
}

func (r *Repository) List(ctx context.Context) ([]credential.Record, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	var stored []credential.Record
	err := transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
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
	snapshot, err := loadState(tx, record)
	if err != nil {
		return repository.State{}, err
	}
	referenced := make(map[string]bool, len(snapshot.Records))
	for id := range snapshot.Records {
		e, err := repository.DecodeEnvelope(id, tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id)))
		if err != nil {
			return repository.State{}, err
		}
		referenced[e.PayloadSHA256] = true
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
	err := transact(ctx, r.db.Update, func(tx *bbolt.Tx) error {
		snapshot, err := state(tx)
		if err != nil {
			return err
		}
		change, err := decide(snapshot)
		if err != nil {
			return err
		}
		for id, record := range change.Records {
			bucket := tx.Bucket([]byte(boltimage.RecordsBucket))
			var next repository.EncodedRecord
			if record != nil {
				next, err = repository.EncodeRecord(id, *record)
				if err != nil {
					return fmt.Errorf("bolt: encode record: %w", err)
				}
			}
			if previous := bucket.Get([]byte(id)); previous != nil {
				e, err := repository.DecodeEnvelope(id, previous)
				if err != nil {
					return err
				}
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
			if grant == nil {
				if err := bucket.Delete([]byte(id)); err != nil {
					return err
				}
			} else {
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
		for id, end := range change.Ends {
			raw, err := repository.MarshalEnd(end)
			if err != nil {
				return err
			}
			if err := tx.Bucket([]byte(boltimage.EndsBucket)).Put([]byte(id), raw); err != nil {
				return err
			}
		}
		version = change.Version
		return tx.Bucket([]byte(boltimage.MetadataBucket)).SetSequence(version)
	})
	if err != nil {
		return 0, err
	}
	return version, nil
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
	err := transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		var err error
		if err = storage.ValidateGrantKey(string(dataset)); err != nil {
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

func (r *Repository) ListGrantKeys(ctx context.Context) ([]string, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	var ids []string
	err := transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(boltimage.GrantKeysBucket)).ForEach(func(id, raw []byte) error {
			if !bytes.Equal(raw, []byte{1}) {
				return credential.ErrSchema
			}
			if err := storage.ValidateGrantKey(string(id)); err != nil {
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

func (r *Repository) DeleteGrantKey(ctx context.Context, id string) error {
	_, err := r.write(ctx, func(state repository.State) (repository.Change, error) { return repository.DeleteGrantKey(state, id) })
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

func (r *Repository) DeleteIssuanceKeys(ctx context.Context, keys storage.IssuanceKeys) error {
	if err := r.validate(); err != nil {
		return err
	}
	if err := storage.ValidateIssuanceKeys(keys); err != nil {
		return err
	}
	_, err := r.write(ctx, func(s repository.State) (repository.Change, error) { return repository.DeleteIssuanceKeys(s, keys) })
	return err
}

func (r *Repository) LookupIssuanceEnd(ctx context.Context, id issuance.ID) (storage.IssuanceEnd, bool, error) {
	if err := r.validate(); err != nil {
		return storage.IssuanceEnd{}, false, err
	}
	if err := storage.ValidateGrantKey(string(id)); err != nil {
		return storage.IssuanceEnd{}, false, err
	}
	var end storage.IssuanceEnd
	var ok bool
	err := transact(ctx, r.db.View, func(tx *bbolt.Tx) error {
		s, err := state(tx)
		if err != nil {
			return err
		}
		end, ok = repository.LookupIssuanceEnd(s, id)
		return nil
	})
	return end, ok, err
}
