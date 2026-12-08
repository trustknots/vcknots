//go:build !wasip1

package bolt

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/storage/bolt/maintenance"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"

	"go.etcd.io/bbolt"
)

// indexedFixture holds a grant G over Datasets sel (two records) and sib, a
// grant H over u, and a Dataset plain with a record and no grant.
type indexedFixture struct {
	path                   string
	sel1, sel2, sib, u, pl credential.ID
}

func populate(t *testing.T, r *Repository) indexedFixture {
	t.Helper()
	ctx := t.Context()
	sel1, sel2, sib, u, pl := rec("sel-1", "sel", ""), rec("sel-2", "sel", ""), rec("sib", "sib", ""), rec("u", "u", ""), rec("plain", "plain", "")
	version, err := r.Add(ctx, []credential.Record{sel1, sel2}, storage.GrantWrite{ID: "G", Value: []byte("g")}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Add(ctx, []credential.Record{sib}, storage.GrantWrite{ID: "G", Value: []byte("g"), JoinVersion: version}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Add(ctx, []credential.Record{u}, storage.GrantWrite{ID: "H", Value: []byte("h")}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Add(ctx, []credential.Record{pl}, storage.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	ids := func(c credential.Record) credential.ID { return idOf(t, r, c) }
	return indexedFixture{sel1: ids(sel1), sel2: ids(sel2), sib: ids(sib), u: ids(u), pl: ids(pl)}
}

// idOf finds the stored ID of the record with c's Raw.
func idOf(t *testing.T, r *Repository, c credential.Record) credential.ID {
	t.Helper()
	for id, record := range stored(t, r).Records {
		if string(record.Raw) == string(c.Raw) {
			return id
		}
	}
	t.Fatalf("no record %q", c.Raw)
	return ""
}

func populatedIndexed(t *testing.T) indexedFixture {
	t.Helper()
	r, path := newIndexed(t)
	f := populate(t, r)
	f.path = path
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	return f
}

func copyFile(t *testing.T, from string) string {
	t.Helper()
	raw, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(t.TempDir(), "copy.db")
	if err := os.WriteFile(to, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return to
}

func header(count uint64, grant string, dataset credential.DatasetID) []byte {
	raw := binary.BigEndian.AppendUint64(nil, count)
	raw = binary.BigEndian.AppendUint32(raw, uint32(len(grant)))
	return append(append(raw, grant...), dataset...)
}

func member(dataset credential.DatasetID, id credential.ID) []byte {
	return append(boltimage.MemberPrefix(dataset), id...)
}

// online reads path as an indexed handle that has passed open, so only the
// read's own checks stand between damage and its answer.
func online(t *testing.T, path string, dataset credential.DatasetID) (storage.Grant, []credential.Record, bool, error) {
	t.Helper()
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB(t, db)
	return (&Repository{db: db, layout: boltimage.IndexedSchema}).LookupGrantMembers(t.Context(), dataset)
}

// Each kind of index damage is refused by the read that touches it with its
// own error, true absence stays an absence, and a reopen refuses all damage,
// including a coordinated rewrite of a member row and its count that the
// online read cannot see.
func TestIndexedReadRefusesDamage(t *testing.T) {
	f := populatedIndexed(t)
	for _, dataset := range []credential.DatasetID{"plain", "never"} {
		if grant, records, ok, err := online(t, f.path, dataset); ok || err != nil || records != nil || !reflect.DeepEqual(grant, storage.Grant{}) {
			t.Fatalf("true absence of %s = %v %v %t %v", dataset, grant, records, ok, err)
		}
	}
	if grant, records, ok, err := online(t, f.path, "sib"); !ok || err != nil || grant.ID != "G" || len(records) != 3 {
		t.Fatalf("control read = %v %d %t %v", grant, len(records), ok, err)
	}
	cases := []struct {
		name    string
		dataset credential.DatasetID
		damage  func(*bbolt.Bucket) error
		want    error
	}{
		{"lost member", "sel", func(b *bbolt.Bucket) error { return b.Delete(member("sel", f.sel2)) }, errIndexCount},
		{"lost sibling header", "sel", func(b *bbolt.Bucket) error { return b.Delete(boltimage.HeaderKey("sib")) }, errIndexHeader},
		{"lost header with members", "sel", func(b *bbolt.Bucket) error { return b.Delete(boltimage.HeaderKey("sel")) }, errIndexHeader},
		{"lost header and members of a granted Dataset", "sel", func(b *bbolt.Bucket) error {
			return errors.Join(b.Delete(boltimage.HeaderKey("sel")), b.Delete(member("sel", f.sel1)), b.Delete(member("sel", f.sel2)))
		}, errIndexHeader},
		{"lost header of an ungranted Dataset", "plain", func(b *bbolt.Bucket) error { return b.Delete(boltimage.HeaderKey("plain")) }, errIndexHeader},
		{"header names another grant", "sel", func(b *bbolt.Bucket) error { return b.Put(boltimage.HeaderKey("sel"), header(2, "H", "sel")) }, errIndexGrant},
		{"header names a missing grant", "sel", func(b *bbolt.Bucket) error { return b.Put(boltimage.HeaderKey("sel"), header(2, "missing", "sel")) }, errIndexGrant},
		{"header lost its grant", "sel", func(b *bbolt.Bucket) error { return b.Put(boltimage.HeaderKey("sel"), header(2, "", "sel")) }, errIndexGrant},
		{"header names another Dataset", "sel", func(b *bbolt.Bucket) error { return b.Put(boltimage.HeaderKey("sel"), header(2, "G", "sib")) }, credential.ErrSchema},
		{"dangling member", "sel", func(b *bbolt.Bucket) error {
			return errors.Join(b.Put(member("sel", "missing"), []byte{1}), b.Put(boltimage.HeaderKey("sel"), header(3, "G", "sel")))
		}, errIndexDangling},
		{"member of another Dataset", "sel", func(b *bbolt.Bucket) error {
			return errors.Join(b.Put(member("sel", f.u), []byte{1}), b.Put(boltimage.HeaderKey("sel"), header(3, "G", "sel")))
		}, errIndexDangling},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := copyFile(t, f.path)
			rawUpdate(t, path, func(tx *bbolt.Tx) error { return c.damage(tx.Bucket([]byte(boltimage.DatasetIndexBucket))) })
			if _, _, ok, err := online(t, path, c.dataset); ok || !errors.Is(err, c.want) {
				t.Fatalf("online read = %t, %v; want %v", ok, err, c.want)
			}
			refusedOnReopen(t, path)
		})
	}
	t.Run("coordinated member and count rewrite", func(t *testing.T) {
		path := copyFile(t, f.path)
		rawUpdate(t, path, func(tx *bbolt.Tx) error {
			b := tx.Bucket([]byte(boltimage.DatasetIndexBucket))
			return errors.Join(b.Delete(member("sel", f.sel2)), b.Put(boltimage.HeaderKey("sel"), header(1, "G", "sel")))
		})
		// Outside the read guarantee: the online read cannot tell.
		if _, records, ok, err := online(t, path, "sel"); !ok || err != nil || len(records) != 2 {
			t.Fatalf("online read of a coordinated rewrite = %d, %t, %v", len(records), ok, err)
		}
		refusedOnReopen(t, path)
	})
}

func refusedOnReopen(t *testing.T, path string) {
	t.Helper()
	hash := fileHash(t, path)
	if _, err := openIndexed(t.Context(), path); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("reopen of a damaged index = %v", err)
	}
	if fileHash(t, path) != hash {
		t.Fatal("a refused reopen changed the file")
	}
}

// Every schema 6 or 7 entry, maintenance included, refuses an indexed image
// before writing, and the indexed route refuses schema 6, schema 7 and a
// schema 7 image relabelled as indexed, all unchanged.
func TestIndexedAndOlderFormatsRefuseEachOther(t *testing.T) {
	ctx := t.Context()
	f := populatedIndexed(t)
	hash := fileHash(t, f.path)
	unchanged := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, credential.ErrSchema) {
			t.Fatalf("%s on an indexed image = %v", name, err)
		}
		if fileHash(t, f.path) != hash {
			t.Fatalf("%s changed an indexed image", name)
		}
	}
	_, err := Open(f.path)
	unchanged("Open", err)
	_, err = openSuccessor(ctx, f.path)
	unchanged("openSuccessor", err)
	unchanged("Verify", maintenance.Verify(f.path))
	_, err = maintenance.Inspect(f.path, filepath.Join(t.TempDir(), "evidence"))
	unchanged("Inspect", err)
	unchanged("WriteConversion", WriteConversion(ConversionOptions{Source: f.path, Target: filepath.Join(t.TempDir(), "target.db")}))
	unchanged("convertIndexed", convertIndexed(f.path, filepath.Join(t.TempDir(), "target.db")))

	db, err := bbolt.Open(f.path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, older := range []*Repository{{db: db}, {db: db, layout: boltimage.SuccessorSchema}} {
		_, err := older.List(ctx)
		unchanged("an older handle's List", err)
		_, err = older.Add(ctx, []credential.Record{rec("new", "new", "")}, storage.GrantWrite{}, "")
		unchanged("an older handle's Add", err)
	}
	_, err = admissionRoute{Repository: &Repository{db: db}}.AdmissionNamespace(ctx)
	unchanged("admission on a schema 6 handle", err)
	closeDB(t, db)
	hash = fileHash(t, f.path)

	dir := t.TempDir()
	current, successor := filepath.Join(dir, "current.db"), filepath.Join(dir, "successor.db")
	repo, err := Open(current)
	if err != nil {
		t.Fatal(err)
	}
	populate(t, repo)
	closeDB(t, repo.db)
	s, err := createSuccessor(ctx, successor)
	if err != nil {
		t.Fatal(err)
	}
	populate(t, s)
	closeDB(t, s.db)
	relabelled := copyFile(t, successor)
	rawUpdate(t, relabelled, func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucket([]byte(boltimage.DatasetIndexBucket)); err != nil {
			return err
		}
		return tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.SchemaKey), []byte(boltimage.IndexedSchema))
	})
	for _, path := range []string{current, successor, relabelled} {
		before := fileHash(t, path)
		if _, err := openIndexed(ctx, path); !errors.Is(err, credential.ErrSchema) {
			t.Fatalf("openIndexed(%s) = %v", filepath.Base(path), err)
		}
		if _, err := createIndexed(ctx, path); !errors.Is(err, errconfig.ErrConfig) {
			t.Fatalf("createIndexed(%s) = %v", filepath.Base(path), err)
		}
		if fileHash(t, path) != before {
			t.Fatalf("%s changed", filepath.Base(path))
		}
	}
	if _, err := openIndexed(ctx, f.path); err != nil || fileHash(t, f.path) != hash {
		t.Fatalf("the indexed image after refusals = %v", err)
	}
}

// A schema 7 image with admitted grants, an outstanding admission, a
// recorded key allocation and an adopted one without member history copies
// to an indexed target with equal store and admission state; the source
// stays byte for byte and keeps opening as schema 7.
func TestConvertIndexedFromSuccessor(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	source, target := filepath.Join(dir, "successor.db"), filepath.Join(dir, "indexed.db")
	r, err := createSuccessor(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	populate(t, r)
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
	if _, err := r.addAdmitted(ctx, at(epoch.Add(time.Minute)), 0, admission.Ref, []credential.Record{rec("admitted", "admitted", "")}, storage.GrantWrite{ID: admission.GrantID, Value: []byte("a")}, "child-1"); err != nil {
		t.Fatal(err)
	}
	allocate(t, r, initial(t, r, 2, epoch.Add(hour)), epoch.Add(2*time.Minute))
	for n, owner := range []string{storage.IssuanceKeyOwner("adopted"), storage.IssuanceKeyOwner("recorded")} {
		id := key.AllocationID(owner + "/keys")
		if _, err := r.BeginKeyAllocation(ctx, storage.KeyAllocation{ID: id, Owner: owner, Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding}}); err != nil {
			t.Fatal(err)
		}
		if _, err := r.RecordAllocatedKeys(ctx, id, []string{owner + "/k"}); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			if _, err := r.Add(ctx, []credential.Record{rec("bound", "bound", owner+"/k")}, storage.GrantWrite{}, "adopted"); err != nil {
				t.Fatal(err)
			}
		}
	}
	closeDB(t, r.db)
	// A file from before member facts has an adopted allocation with no
	// history row: its history is incomplete.
	adopted := key.AllocationID(storage.IssuanceKeyOwner("adopted") + "/keys")
	rawUpdate(t, source, func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(boltimage.KeyMemberHistoriesBucket)).Delete([]byte(adopted))
	})
	r = mustOpenSuccessor(t, source)
	wantState, wantAdmission := snapshot(t, r)
	if len(wantAdmission.Reservations) == 0 || len(wantState.Allocations) != 2 || wantState.Allocations[adopted].State != storage.KeyAllocationAdopted || wantState.Members.Histories[adopted] {
		t.Fatalf("the source lacks outstanding work or an incomplete history: %+v %+v %+v", wantAdmission.Reservations, wantState.Allocations, wantState.Members)
	}
	closeDB(t, r.db)
	hash := fileHash(t, source)

	if err := convertIndexed(source, target); err != nil {
		t.Fatal(err)
	}
	if fileHash(t, source) != hash {
		t.Fatal("conversion changed its source")
	}
	if err := convertIndexed(source, target); !errors.Is(err, errconfig.ErrConfig) {
		t.Fatalf("conversion onto an existing target = %v", err)
	}
	indexed, err := openIndexed(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB(t, indexed.db)
	s, a := snapshot(t, indexed)
	if !reflect.DeepEqual(s, wantState) || !reflect.DeepEqual(a, wantAdmission) {
		t.Fatal("the indexed copy differs from its source")
	}
	checkProjection(t, indexed, []credential.DatasetID{"sel", "sib", "u", "plain", "admitted", "bound", "never"})
	again := mustOpenSuccessor(t, source)
	defer closeDB(t, again.db)
	for _, dataset := range []credential.DatasetID{"sel", "admitted", "plain"} {
		g1, r1, ok1, err1 := again.LookupGrantMembers(ctx, dataset)
		g2, r2, ok2, err2 := indexed.LookupGrantMembers(ctx, dataset)
		if err1 != nil || err2 != nil || ok1 != ok2 || !reflect.DeepEqual(g1, g2) || !reflect.DeepEqual(r1, r2) {
			t.Fatalf("%s differs: %v %v %t %v; %v %v %t %v", dataset, g1, r1, ok1, err1, g2, r2, ok2, err2)
		}
	}

	current := filepath.Join(dir, "current.db")
	repo, err := Open(current)
	if err != nil {
		t.Fatal(err)
	}
	populate(t, repo)
	closeDB(t, repo.db)
	hash = fileHash(t, current)
	missing := filepath.Join(dir, "from-current.db")
	if err := convertIndexed(current, missing); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("conversion of schema 6 = %v", err)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) || fileHash(t, current) != hash {
		t.Fatal("a refused conversion left a target or changed its source")
	}
}
