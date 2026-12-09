//go:build !wasip1

package bolt

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"

	"go.etcd.io/bbolt"
)

// costFixture adds the selected grant over one record in Dataset target,
// then unrelated records spread over eight Datasets, each with a grant.
func costFixture(t *testing.T, r *Repository, unrelated int) credential.ID {
	t.Helper()
	ctx := t.Context()
	target := rec("target", "target", "")
	if _, err := r.Add(ctx, []credential.Record{target}, storage.GrantWrite{ID: "grant", Value: []byte("fixture")}, ""); err != nil {
		t.Fatal(err)
	}
	for k := range 8 {
		var records []credential.Record
		for i := k; i < unrelated; i += 8 {
			records = append(records, rec(fmt.Sprintf("unrelated-%d", i), credential.DatasetID(fmt.Sprintf("unrelated-%d", k)), ""))
		}
		if len(records) == 0 {
			continue
		}
		if _, err := r.Add(ctx, records, storage.GrantWrite{ID: fmt.Sprintf("unrelated-grant-%d", k), Value: []byte("fixture")}, ""); err != nil {
			t.Fatal(err)
		}
	}
	return idOf(t, r, target)
}

// The indexed read visits the same index rows, grant rows and credential
// rows whatever the number of unrelated records, and reads only the
// selected grant's members; an absence scans grant rows only.
func TestIndexedReadVisitsNoUnrelatedRows(t *testing.T) {
	var positive, absent []indexVisits
	sizes := []int{0, 128, 1024}
	for _, n := range sizes {
		r, _ := newIndexed(t)
		target := costFixture(t, r, n)
		grant, records, ok, visits, err := r.indexedGrantMembers(t.Context(), "target")
		if err != nil || !ok || grant.ID != "grant" || len(records) != 1 || !slices.Equal(visits.Records, []credential.ID{target}) {
			t.Fatalf("%d unrelated: %v %d %t %+v %v", n, grant, len(records), ok, visits, err)
		}
		positive = append(positive, visits)
		_, _, ok, visits, err = r.indexedGrantMembers(t.Context(), "absent")
		grants := 1 + min(n, 8)
		if err != nil || ok || len(visits.Records) != 0 || visits.Grants != 0 || visits.GrantScan != grants {
			t.Fatalf("%d unrelated, absent: %t %+v %v; want a scan of %d grants", n, ok, visits, err, grants)
		}
		absent = append(absent, visits)
		t.Logf("%4d unrelated: selected %+v; absent %+v", n, positive[len(positive)-1], visits)
	}
	for i := range sizes {
		if !reflect.DeepEqual(positive[i], positive[0]) || absent[i].Index != absent[0].Index {
			t.Fatalf("visits grew with unrelated records: %+v %+v", positive, absent)
		}
	}
}

// TestMeasureIndexedRefreshCost repeats the vw-67j.425 baseline sizes on a
// admission candidate image and an indexed image of the same records. It measures only
// when WALLET_REFRESH_COST is set.
func TestMeasureIndexedRefreshCost(t *testing.T) {
	if os.Getenv("WALLET_REFRESH_COST") == "" {
		t.Skip("set WALLET_REFRESH_COST to measure")
	}
	for _, n := range []int{0, 128, 1024} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			successor, err := createSuccessor(t.Context(), filepath.Join(t.TempDir(), "successor.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closeDB(t, successor.db) })
			indexed, path := newIndexed(t)
			costFixture(t, successor, n)
			target := costFixture(t, indexed, n)
			rows, bytes := indexSize(t, indexed)
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("indexed image %d bytes; index %d rows, %d key and value bytes", info.Size(), rows, bytes)
			for _, c := range []struct {
				name string
				run  func() error
			}{
				{"admission candidate LookupGrantMembers", func() error { _, _, _, err := successor.LookupGrantMembers(t.Context(), "target"); return err }},
				{"indexed LookupGrantMembers", func() error { _, _, _, err := indexed.LookupGrantMembers(t.Context(), "target"); return err }},
				{"indexed absent LookupGrantMembers", func() error { _, _, _, err := indexed.LookupGrantMembers(t.Context(), "absent"); return err }},
				{"admission candidate Get control", func() error { _, err := successor.Get(t.Context(), target); return err }},
				{"admission candidate Put", put(t, successor, target)},
				{"indexed Put", put(t, indexed, target)},
			} {
				result := testing.Benchmark(func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						if err := c.run(); err != nil {
							b.Fatal(err)
						}
					}
				})
				t.Logf("%s: %s %s", c.name, result.String(), result.MemString())
			}
		})
	}
}

// put rewrites the target record at its current version.
func put(t *testing.T, r *Repository, id credential.ID) func() error {
	return func() error {
		record, err := r.Get(t.Context(), id)
		if err != nil {
			return err
		}
		_, err = r.Put(t.Context(), record, record.Version)
		return err
	}
}

func indexSize(t *testing.T, r *Repository) (rows, size int) {
	t.Helper()
	err := r.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(boltimage.DatasetIndexBucket)).ForEach(func(k, v []byte) error {
			rows++
			size += len(k) + len(v)
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	return rows, size
}
