//go:build !wasip1

package bolt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"

	"go.etcd.io/bbolt"
)

// createIndexed creates an indexed image at a path that must not exist.
func createIndexed(ctx context.Context, path string) (*Repository, error) {
	r, err := createFile(ctx, path, func(tx *bbolt.Tx) error {
		for _, name := range boltimage.SchemaBuckets(boltimage.IndexedSchema) {
			if _, err := tx.CreateBucket([]byte(name)); err != nil {
				return err
			}
		}
		if err := boltimage.PutVersionMetadata(tx, boltimage.IndexedSchema); err != nil {
			return err
		}
		return boltimage.InitializeAdmission(tx)
	})
	if r != nil {
		r.layout = boltimage.IndexedSchema
	}
	return r, err
}

// openIndexed opens an existing indexed image after checking its whole
// state, index parity included, and refuses every other format unchanged.
func openIndexed(ctx context.Context, path string) (*Repository, error) {
	r, err := openImage(ctx, path, func(tx *bbolt.Tx) error {
		if err := boltimage.ValidateFormat(tx, boltimage.IndexedSchema); err != nil {
			return err
		}
		if writerPhase(tx) != "" {
			return credential.ErrSchema
		}
		_, _, err := successorState(tx)
		return err
	})
	if r != nil {
		r.layout = boltimage.IndexedSchema
	}
	return r, err
}

// Each indexed read error names the damage it found; all are schema errors.
var (
	errIndexHeader   = fmt.Errorf("%w: bolt: dataset index header is missing or names another grant", credential.ErrSchema)
	errIndexCount    = fmt.Errorf("%w: bolt: dataset index count differs from its members", credential.ErrSchema)
	errIndexDangling = fmt.Errorf("%w: bolt: dataset index member has no record of its Dataset", credential.ErrSchema)
	errIndexGrant    = fmt.Errorf("%w: bolt: dataset index grant differs from the grant rows", credential.ErrSchema)
)

// indexVisits counts the rows one indexed read touched.
type indexVisits struct {
	// Index counts header reads and cursor positions in the index bucket.
	Index int
	// Grants counts grant rows read by key; GrantScan counts the rows of the
	// grants-only scan that confirms an absence.
	Grants, GrantScan int
	// Records lists the credential rows read, each with its payload copies.
	Records []credential.ID
}

// indexedGrantMembers answers LookupGrantMembers from one View on the
// indexed layout. The View checks the schema but not every row: open, each
// write and the conversion seal check the whole state and index parity.
// Here each selected header, member, grant and record is checked, and a
// Dataset without an owning grant is confirmed by scanning grants only.
func (r *Repository) indexedGrantMembers(ctx context.Context, dataset credential.DatasetID) (storage.Grant, []credential.Record, bool, indexVisits, error) {
	var grant storage.Grant
	var records []credential.Record
	var ok bool
	var visits indexVisits
	if err := storage.ValidateID(string(dataset)); err != nil {
		return storage.Grant{}, nil, false, visits, err
	}
	check := func(tx *bbolt.Tx) error { return boltimage.ValidateSchema(tx, boltimage.IndexedSchema) }
	err := transactAt(ctx, check, r.db.View, func(tx *bbolt.Tx) error {
		read := indexedRead{tx: tx, index: tx.Bucket([]byte(boltimage.DatasetIndexBucket)), visits: &visits}
		var err error
		grant, records, ok, err = read.members(ctx, dataset)
		if err == nil {
			err = callerStopped(ctx)
		}
		return err
	})
	if err != nil || !ok {
		return storage.Grant{}, nil, false, visits, err
	}
	return grant, records, true, visits, nil
}

type indexedRead struct {
	tx     *bbolt.Tx
	index  *bbolt.Bucket
	visits *indexVisits
}

// step counts one cursor position.
func (r indexedRead) step(k, v []byte) ([]byte, []byte) {
	r.visits.Index++
	return k, v
}

func (r indexedRead) header(dataset credential.DatasetID) (boltimage.DatasetHeader, bool, error) {
	r.visits.Index++
	raw := r.index.Get(boltimage.HeaderKey(dataset))
	if raw == nil {
		return boltimage.DatasetHeader{}, false, nil
	}
	h, err := boltimage.DecodeHeader(dataset, raw)
	return h, err == nil, err
}

func (r indexedRead) members(ctx context.Context, dataset credential.DatasetID) (storage.Grant, []credential.Record, bool, error) {
	h, found, err := r.header(dataset)
	if err != nil {
		return storage.Grant{}, nil, false, err
	}
	if !found || h.Grant == "" {
		return storage.Grant{}, nil, false, r.absent(ctx, dataset, found)
	}
	r.visits.Grants++
	grant, exists, err := boltimage.GrantByID(r.tx, h.Grant)
	if err != nil {
		return storage.Grant{}, nil, false, err
	}
	if !exists || !slices.Contains(grant.Datasets, dataset) {
		return storage.Grant{}, nil, false, errIndexGrant
	}
	stored := make(map[credential.ID]credential.Record)
	for _, d := range grant.Datasets {
		h, found, err := r.header(d)
		if err != nil {
			return storage.Grant{}, nil, false, err
		}
		if !found || h.Grant != grant.ID {
			return storage.Grant{}, nil, false, errIndexHeader
		}
		n := uint64(0)
		prefix := boltimage.MemberPrefix(d)
		cursor := r.index.Cursor()
		for k, v := r.step(cursor.Seek(prefix)); k != nil && bytes.HasPrefix(k, prefix); k, v = r.step(cursor.Next()) {
			if err := callerStopped(ctx); err != nil {
				return storage.Grant{}, nil, false, err
			}
			id, err := boltimage.MemberID(prefix, k, v)
			if err != nil {
				return storage.Grant{}, nil, false, err
			}
			r.visits.Records = append(r.visits.Records, id)
			member, err := loadRecord(r.tx, id)
			if errors.Is(err, storage.ErrNotFound) || err == nil && member.Dataset != d {
				return storage.Grant{}, nil, false, errIndexDangling
			}
			if err != nil {
				return storage.Grant{}, nil, false, err
			}
			stored[id] = member
			n++
		}
		if n != h.Count {
			return storage.Grant{}, nil, false, errIndexCount
		}
	}
	records := make([]credential.Record, 0, len(stored))
	for _, id := range slices.Sorted(maps.Keys(stored)) {
		records = append(records, stored[id])
	}
	return grant, records, true, nil
}

// absent confirms that no grant names dataset. A Dataset with members has a
// header; without one, a member row or an owning grant is damage. The scan
// reads grants only, never a credential row.
func (r indexedRead) absent(ctx context.Context, dataset credential.DatasetID, headed bool) error {
	if !headed {
		prefix := boltimage.MemberPrefix(dataset)
		if k, _ := r.step(r.index.Cursor().Seek(prefix)); k != nil && bytes.HasPrefix(k, prefix) {
			return errIndexHeader
		}
	}
	err := r.tx.Bucket([]byte(boltimage.GrantsBucket)).ForEach(func(id, _ []byte) error {
		r.visits.GrantScan++
		grant, _, err := boltimage.GrantByID(r.tx, string(id))
		if err != nil {
			return err
		}
		if slices.Contains(grant.Datasets, dataset) {
			if headed {
				return errIndexGrant
			}
			return errIndexHeader
		}
		return nil
	})
	if err != nil {
		return err
	}
	return callerStopped(ctx)
}

// convertIndexed publishes an indexed copy of a admission candidate source at a new
// target, rebuilding the index from the copied canonical rows. The source is
// opened read-only and stays admission candidate. The seal reopens the target, checks
// its whole state and index, and requires the store and admission state and
// every bucket sequence to equal the source's.
func convertIndexed(source, target string) error {
	return convertIndexedImage(source, target, false)
}

func convertIndexedImage(source, target string, protect bool) (resultErr error) {
	defer func() {
		if resultErr != nil && !errors.Is(resultErr, credential.ErrSchema) && !errors.Is(resultErr, errconfig.ErrConfig) && !errors.Is(resultErr, storage.ErrConflict) {
			resultErr = fmt.Errorf("%w: conversion: %w", porterr.ErrUnavailable, resultErr)
		}
	}()
	if err := boltimage.ValidatePaths(source, target); err != nil {
		return err
	}
	db, _, info, err := boltimage.OpenMaintenance(source, false)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, db.Close()) }()
	return db.View(func(read *bbolt.Tx) (resultErr error) {
		if err := boltimage.ValidateFormat(read, boltimage.SuccessorSchema); err != nil {
			return err
		}
		s, a, err := successorState(read)
		if err != nil {
			return err
		}
		stage, err := boltimage.NewStage(source, target)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, stage.Close()) }()
		err = stage.DB.Update(func(write *bbolt.Tx) error {
			err := read.ForEach(func(name []byte, original *bbolt.Bucket) error {
				bucket, err := write.CreateBucket(name)
				if err != nil {
					return err
				}
				if err := original.ForEach(func(k, v []byte) error { return bucket.Put(k, v) }); err != nil {
					return err
				}
				return bucket.SetSequence(original.Sequence())
			})
			if err != nil {
				return err
			}
			if err := write.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.SchemaKey), []byte(boltimage.IndexedSchema)); err != nil {
				return err
			}
			if _, err := write.CreateBucket([]byte(boltimage.DatasetIndexBucket)); err != nil {
				return err
			}
			if protect {
				if err := sealNext(write, writerIdentity{a.Namespace, a.Generation}); err != nil {
					return err
				}
			}
			return boltimage.WriteDatasetIndex(write, s)
		})
		if err == nil {
			err = stage.Seal(func(tx *bbolt.Tx) error {
				if err := boltimage.ValidateFormat(tx, boltimage.IndexedSchema); err != nil {
					return err
				}
				copiedState, copiedAdmission, err := successorState(tx)
				if err != nil {
					return err
				}
				if protect {
					if writerPhase(tx) != "sealed" || copiedAdmission.Generation != a.Generation+1 {
						return credential.ErrSchema
					}
					copiedAdmission.Generation = a.Generation
				}
				if !reflect.DeepEqual(s, copiedState) || !reflect.DeepEqual(a, copiedAdmission) {
					return fmt.Errorf("%w: conversion facts differ", credential.ErrSchema)
				}
				return read.ForEach(func(name []byte, original *bbolt.Bucket) error {
					if original.Sequence() != tx.Bucket(name).Sequence() {
						return fmt.Errorf("%w: conversion sequence differs", credential.ErrSchema)
					}
					return nil
				})
			})
		}
		if err != nil {
			return fmt.Errorf("bolt: convert to the indexed layout: %w", err)
		}
		return stage.Publish(func() error { return boltimage.SamePath(source, info) })
	})
}
