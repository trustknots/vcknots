//go:build !wasip1

package boltimage

import (
	"errors"
	"fmt"
	"reflect"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"

	"go.etcd.io/bbolt"
)

// ConvertLegacy publishes a validated schema-5 copy of an offline schema-3 or schema-4 image.
func ConvertLegacy(sourcePath, targetPath string) (resultErr error) {
	defer func() {
		if resultErr != nil && !errors.Is(resultErr, credential.ErrSchema) && !errors.Is(resultErr, errconfig.ErrConfig) && !errors.Is(resultErr, storage.ErrConflict) {
			resultErr = fmt.Errorf("%w: conversion: %w", porterr.ErrUnavailable, resultErr)
		}
	}()
	if err := ValidatePaths(sourcePath, targetPath); err != nil {
		return err
	}
	source, _, info, err := OpenMaintenance(sourcePath, false)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, source.Close()) }()
	return source.View(func(read *bbolt.Tx) (resultErr error) {
		metadata := read.Bucket([]byte(MetadataBucket))
		if metadata == nil {
			return credential.ErrSchema
		}
		version := string(metadata.Get([]byte(SchemaKey)))
		if version != "3" && version != "4" {
			return credential.ErrSchema
		}
		if err := ValidateFormat(read, version); err != nil {
			return err
		}
		snapshot, err := InlineLegacyState(read)
		if err != nil {
			return err
		}
		stage, err := NewStage(sourcePath, targetPath)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, stage.Close()) }()
		target := stage.DB
		err = target.Update(func(write *bbolt.Tx) error {
			for _, name := range SchemaBuckets(SchemaV5) {
				bucket, err := write.CreateBucket([]byte(name))
				if err != nil {
					return err
				}
				original := read.Bucket([]byte(name))
				if original == nil {
					continue
				}
				if name != RecordsBucket {
					if err := original.ForEach(func(k, v []byte) error { return bucket.Put(k, v) }); err != nil {
						return err
					}
				}
				if err := bucket.SetSequence(original.Sequence()); err != nil {
					return err
				}
			}
			for id, record := range snapshot.Records {
				encoded, err := recordcodec.EncodeLegacyRecord(id, record)
				if err != nil {
					return err
				}
				if err := write.Bucket([]byte(RecordsBucket)).Put([]byte(id), encoded.Envelope); err != nil {
					return err
				}
				for _, name := range []string{PayloadABucket, PayloadBBucket} {
					if err := write.Bucket([]byte(name)).Put([]byte(encoded.Digest), encoded.Payload); err != nil {
						return err
					}
				}
			}
			return PutVersionMetadata(write, SchemaV5)
		})
		if err == nil {
			err = stage.Seal(func(tx *bbolt.Tx) error {
				if err := ValidateFormat(tx, SchemaV5); err != nil {
					return err
				}
				copied, err := HistoricalState(tx)
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(snapshot, copied) {
					return fmt.Errorf("%w: conversion facts differ", credential.ErrSchema)
				}
				for _, name := range SchemaBuckets(version) {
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
		return stage.Publish(func() error { return SamePath(sourcePath, info) })
	})
}
