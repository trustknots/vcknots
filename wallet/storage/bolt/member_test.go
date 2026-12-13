//go:build !wasip1

package bolt

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/trustknots/vcknots/wallet/storage/bolt/maintenance"

	"go.etcd.io/bbolt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
)

func openMembers(t *testing.T, path string) *Repository {
	t.Helper()
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func closeMembers(t *testing.T, r *Repository) {
	t.Helper()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}

func rawUpdate(t *testing.T, path string, update func(*bbolt.Tx) error) {
	t.Helper()
	db, err := bbolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(db.Update(update), db.Close()); err != nil {
		t.Fatal(err)
	}
}

// memberLayout reports whether the marker and each member bucket exist.
func memberLayout(t *testing.T, path string) (marker, retirements, histories bool) {
	t.Helper()
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB(t, db)
	err = db.View(func(tx *bbolt.Tx) error {
		marker = tx.Bucket([]byte(boltimage.MetadataBucket)).Get([]byte(boltimage.KeyMembersKey)) != nil
		retirements = tx.Bucket([]byte(boltimage.KeyMemberRetirementsBucket)) != nil
		histories = tx.Bucket([]byte(boltimage.KeyMemberHistoriesBucket)) != nil
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return marker, retirements, histories
}

var dpopAllocation = storage.KeyAllocation{ID: "d", Owner: storage.FlowKeyOwner("f"), Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseDPoP}}

// memberFile writes a file holding an Adopted DPoP allocation d of d0 and d1
// whose d0 is the live grant g of Dataset ds1. Without complete history it
// drops the member buckets and their marker, which is the file a binary from
// before member facts leaves.
func memberFile(t *testing.T, tracked bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wallet.db")
	r := openMembers(t, path)
	if _, err := r.BeginKeyAllocation(t.Context(), dpopAllocation); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RecordAllocatedKeys(t.Context(), "d", []string{"d0", "d1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Add(t.Context(), []credential.Record{rec("one", "ds1", "")}, storage.GrantWrite{ID: "g", KeyID: "d0", Value: []byte("token"), KeyFlow: "f"}, ""); err != nil {
		t.Fatal(err)
	}
	closeMembers(t, r)
	if marker, retirements, histories := memberLayout(t, path); !marker || !retirements || !histories {
		t.Fatalf("after a new Prepare: marker %t, retirements %t, histories %t; want all", marker, retirements, histories)
	}
	if !tracked {
		rawUpdate(t, path, func(tx *bbolt.Tx) error {
			return errors.Join(
				tx.DeleteBucket([]byte(boltimage.KeyMemberRetirementsBucket)),
				tx.DeleteBucket([]byte(boltimage.KeyMemberHistoriesBucket)),
				tx.Bucket([]byte(boltimage.MetadataBucket)).Delete([]byte(boltimage.KeyMembersKey)),
			)
		})
	}
	if err := maintenance.Verify(path); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return path
}

func TestUnrelatedWriteCreatesNoMemberBuckets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.db")
	r := openMembers(t, path)
	if _, err := r.Add(t.Context(), []credential.Record{rec("one", "ds1", "")}, storage.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	closeMembers(t, r)
	if marker, retirements, histories := memberLayout(t, path); marker || retirements || histories {
		t.Fatalf("marker %t, retirements %t, histories %t; want none", marker, retirements, histories)
	}
	if err := maintenance.Verify(path); err != nil {
		t.Fatal(err)
	}
}

// TestMemberFormatRefusals checks that Open and Verify refuse a file whose
// marker and member buckets disagree or whose facts are invalid.
func TestMemberFormatRefusals(t *testing.T) {
	put := func(bucket, k string, v []byte) func(*bbolt.Tx) error {
		return func(tx *bbolt.Tx) error { return tx.Bucket([]byte(bucket)).Put([]byte(k), v) }
	}
	del := func(bucket string) func(*bbolt.Tx) error {
		return func(tx *bbolt.Tx) error { return tx.DeleteBucket([]byte(bucket)) }
	}
	for name, damage := range map[string]func(*bbolt.Tx) error{
		"marker without retirements": del(boltimage.KeyMemberRetirementsBucket),
		"marker without histories":   del(boltimage.KeyMemberHistoriesBucket),
		"buckets without marker": func(tx *bbolt.Tx) error {
			return tx.Bucket([]byte(boltimage.MetadataBucket)).Delete([]byte(boltimage.KeyMembersKey))
		},
		"bad marker value":                   put(boltimage.MetadataBucket, boltimage.KeyMembersKey, []byte{2}),
		"bad history value":                  put(boltimage.KeyMemberHistoriesBucket, "d", []byte{2}),
		"history of no allocation":           put(boltimage.KeyMemberHistoriesBucket, "missing", []byte{1}),
		"unknown fact member":                put(boltimage.KeyMemberRetirementsBucket, "d1", []byte(`{"allocation":"d","phase":"acknowledged","extra":1}`)),
		"unknown phase":                      put(boltimage.KeyMemberRetirementsBucket, "d1", []byte(`{"allocation":"d","phase":"gone"}`)),
		"fact of another allocation":         put(boltimage.KeyMemberRetirementsBucket, "d1", []byte(`{"allocation":"other","phase":"acknowledged"}`)),
		"fact of a referenced key":           put(boltimage.KeyMemberRetirementsBucket, "d0", []byte(`{"allocation":"d","phase":"acknowledged"}`)),
		"pending fact without work":          put(boltimage.KeyMemberRetirementsBucket, "d1", []byte(`{"allocation":"d","phase":"pending"}`)),
		"queued tracked member without fact": put(boltimage.GrantKeysBucket, "d1", []byte{1}),
	} {
		t.Run(name, func(t *testing.T) {
			path := memberFile(t, true)
			rawUpdate(t, path, damage)
			if r, err := Open(path); !errors.Is(err, credential.ErrSchema) {
				if r != nil {
					err = errors.Join(err, r.Close())
				}
				t.Fatalf("Open = %v; want ErrSchema", err)
			}
			if err := maintenance.Verify(path); err == nil {
				t.Fatal("Verify accepted the damaged file")
			}
		})
	}
}
