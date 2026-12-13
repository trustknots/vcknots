//go:build !wasip1

package boltimage

import (
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"

	"go.etcd.io/bbolt"
)

// LoadRecord returns the record and payload digest after validating both copies.
func LoadRecord(tx *bbolt.Tx, id credential.ID) (credential.Record, string, error) {
	raw := tx.Bucket([]byte(RecordsBucket)).Get([]byte(id))
	if raw == nil {
		if tx.Bucket([]byte(RecordsBucket)).Bucket([]byte(id)) != nil {
			return credential.Record{}, "", credential.ErrSchema
		}
		return credential.Record{}, "", storage.ErrNotFound
	}
	e, stored, differ, err := recordcodec.ReadReplicas(id, raw, func(digest string) ([]byte, []byte) {
		return tx.Bucket([]byte(PayloadABucket)).Get([]byte(digest)),
			tx.Bucket([]byte(PayloadBBucket)).Get([]byte(digest))
	})
	if differ || e.Version > tx.Bucket([]byte(MetadataBucket)).Sequence() {
		err = errors.Join(err, fmt.Errorf("%w: bolt: copies or high-water differ", credential.ErrSchema))
	}
	if err != nil {
		return credential.Record{}, "", err
	}
	return stored, e.PayloadSHA256, nil
}
