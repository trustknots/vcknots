//go:build !wasip1

package bolt

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

func FuzzStoredRecord(f *testing.F) {
	sample := credential.Record{Schema: credential.RecordSchema, Raw: []byte("credential"), Dataset: "dataset", Version: 1, AddedVersion: 1, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
	id := repository.ID(sample.Raw)
	encoded, err := recordcodec.EncodeRecord(id, sample)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(encoded.Envelope, encoded.Payload)
	f.Add([]byte("null"), []byte("{"))
	repo, err := Open(filepath.Join(f.TempDir(), "record.db"))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() {
		if err := repo.Close(); err != nil {
			f.Error(err)
		}
	})
	f.Fuzz(func(t *testing.T, envelope, payload []byte) {
		err := repo.db.Update(func(tx *bbolt.Tx) error {
			if err := tx.Bucket([]byte(boltimage.MetadataBucket)).SetSequence(1); err != nil {
				return err
			}
			if err := tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(id), envelope); err != nil {
				return err
			}
			for _, name := range []string{boltimage.PayloadABucket, boltimage.PayloadBBucket} {
				if err := tx.Bucket([]byte(name)).Put([]byte(encoded.Digest), payload); err != nil {
					return err
				}
			}
			stored, _, err := boltimage.LoadRecord(tx, id)
			if err != nil {
				if !errors.Is(err, credential.ErrSchema) {
					t.Fatalf("unclassified stored record: %v", err)
				}
				return nil
			}
			again, err := recordcodec.EncodeRecord(id, stored)
			if err != nil {
				return err
			}
			restored, err := recordcodec.DecodeRecord(id, again.Envelope, again.Payload)
			if err != nil || !reflect.DeepEqual(stored, restored) {
				t.Fatalf("round trip differs: %v", err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzStoredGrant(f *testing.F) {
	f.Add([]byte(`{"ID":"grant","KeyID":"key","Datasets":["dataset"],"Value":"Z3JhbnQ=","Version":1}`))
	f.Add([]byte(`{"ID":"grant","KeyID":"key","ClientInstanceKeyID":"client","Datasets":["dataset"],"Value":"Z3JhbnQ=","Version":1}`))
	f.Add([]byte(`{"Version":0}`))
	f.Add([]byte(`null`))
	db, err := bbolt.Open(filepath.Join(f.TempDir(), "fuzz.db"), 0o600, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() {
		if err := db.Close(); err != nil {
			f.Error(err)
		}
	})
	f.Fuzz(func(t *testing.T, raw []byte) {
		err := db.Update(func(tx *bbolt.Tx) error {
			bucket, err := tx.CreateBucketIfNotExists([]byte(boltimage.GrantsBucket))
			if err != nil {
				return err
			}
			if err := bucket.Put([]byte("grant"), raw); err != nil {
				return err
			}
			grant, ok, err := boltimage.GrantByID(tx, "grant")
			if err != nil {
				if !errors.Is(err, credential.ErrSchema) {
					t.Fatalf("unclassified stored grant error: %v", err)
				}
				return nil
			}
			if !ok || grant.Version == 0 {
				t.Fatal("stored grant accepted without version")
			}
			encoded, err := json.Marshal(grant)
			if err != nil {
				return err
			}
			if err := bucket.Put([]byte("grant"), encoded); err != nil {
				return err
			}
			again, ok, err := boltimage.GrantByID(tx, "grant")
			if err != nil || !ok || !reflect.DeepEqual(grant, again) {
				t.Fatalf("stored grant round trip differs: %v", err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}
