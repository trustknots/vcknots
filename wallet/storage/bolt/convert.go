//go:build !wasip1

package bolt

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/storage"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

// ConversionOptions names a retained schema-3/4 source and a new schema-5 target.
type ConversionOptions struct{ Source, Target string }

func legacyRecord(tx *bbolt.Tx, id credential.ID) (repository.Record2, error) {
	var stored repository.Record2
	raw := tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id))
	if err := json.Unmarshal(raw, &stored); err != nil {
		return repository.Record2{}, fmt.Errorf("%w: legacy record: %w", credential.ErrSchema, err)
	}
	if err := errors.Join(repository.ValidateRecord2(stored), stored.Validate()); err != nil {
		return repository.Record2{}, fmt.Errorf("%w: legacy record: %w", credential.ErrSchema, err)
	}
	if repository.ID(stored.Raw) != id {
		return repository.Record2{}, fmt.Errorf("%w: legacy record key differs", credential.ErrSchema)
	}
	return stored, nil
}

// WriteConversion publishes a validated offline schema-5 copy without replacing either path.
// Deployment writer exclusion and installation remain the operator's responsibility.
func WriteConversion(options ConversionOptions) (resultErr error) {
	defer func() {
		if resultErr != nil && !errors.Is(resultErr, credential.ErrSchema) && !errors.Is(resultErr, errconfig.ErrConfig) && !errors.Is(resultErr, storage.ErrConflict) {
			resultErr = fmt.Errorf("%w: conversion: %w", porterr.ErrUnavailable, resultErr)
		}
	}()
	if err := boltimage.ValidatePaths(options.Source, options.Target); err != nil {
		return err
	}
	source, _, info, err := boltimage.OpenMaintenance(options.Source, false)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, source.Close()) }()
	return source.View(func(read *bbolt.Tx) (resultErr error) {
		metadata := read.Bucket([]byte(boltimage.MetadataBucket))
		if metadata == nil {
			return credential.ErrSchema
		}
		version := string(metadata.Get([]byte(boltimage.SchemaKey)))
		if version != "3" && version != "4" {
			return credential.ErrSchema
		}
		if err := boltimage.ValidateFormat(read, version); err != nil {
			return err
		}
		snapshot, err := boltimage.LoadLegacyState(read, legacyRecord)
		if err != nil {
			return err
		}
		stage, err := boltimage.NewStage(options.Source, options.Target)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, stage.Close()) }()
		target := stage.DB
		err = target.Update(func(write *bbolt.Tx) error {
			for _, name := range boltimage.SchemaBuckets("5") {
				bucket, err := write.CreateBucket([]byte(name))
				if err != nil {
					return err
				}
				original := read.Bucket([]byte(name))
				if original == nil {
					continue
				}
				if name != boltimage.RecordsBucket {
					if err := original.ForEach(func(k, v []byte) error { return bucket.Put(k, v) }); err != nil {
						return err
					}
				}
				if err := bucket.SetSequence(original.Sequence()); err != nil {
					return err
				}
			}
			for id, record := range snapshot.Records {
				encoded, err := repository.EncodeLegacyRecord(id, record)
				if err != nil {
					return err
				}
				if err := write.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(id), encoded.Envelope); err != nil {
					return err
				}
				for _, name := range []string{boltimage.PayloadABucket, boltimage.PayloadBBucket} {
					if err := write.Bucket([]byte(name)).Put([]byte(encoded.Digest), encoded.Payload); err != nil {
						return err
					}
				}
			}
			return boltimage.PutVersionMetadata(write, "5")
		})
		if err == nil {
			err = stage.Seal(func(tx *bbolt.Tx) error {
				if err := boltimage.ValidateFormat(tx, "5"); err != nil {
					return err
				}
				copied, err := boltimage.HistoricalState(tx)
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(snapshot, copied) {
					return fmt.Errorf("%w: conversion facts differ", credential.ErrSchema)
				}
				for _, name := range boltimage.SchemaBuckets(version) {
					if read.Bucket([]byte(name)).Sequence() != tx.Bucket([]byte(name)).Sequence() {
						return fmt.Errorf("%w: conversion sequence differs", credential.ErrSchema)
					}
				}
				return nil
			})
		}
		if err != nil {
			return fmt.Errorf("bolt: convert: %w", err)
		}
		return stage.Publish(func() error { return boltimage.SamePath(options.Source, info) })
	})
}
