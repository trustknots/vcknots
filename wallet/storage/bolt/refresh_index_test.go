//go:build !wasip1

package bolt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
	"github.com/trustknots/vcknots/wallet/storage/repotest"

	"go.etcd.io/bbolt"
)

func createIndexedAt(t *testing.T, path string) *Repository {
	t.Helper()
	r, err := createIndexed(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDB(t, r.db) })
	return r
}

func newIndexed(t *testing.T) (*Repository, string) {
	path := filepath.Join(t.TempDir(), "indexed.db")
	return createIndexedAt(t, path), path
}

func reopenIndexed(t *testing.T, r *Repository, path string) *Repository {
	t.Helper()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := openIndexed(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDB(t, again.db) })
	return again
}

// The ordinary, admission, member and grant-members contracts hold on the
// indexed layout. Every write there also checks full index parity before it
// commits, so each contract write is a parity check too.
func TestIndexedRepositoryContract(t *testing.T) {
	r, _ := newIndexed(t)
	repotest.TestRepository(t, r)
}

func TestIndexedAdmissionContract(t *testing.T) {
	repotest.TestAdmission(t, func(t *testing.T, clock func() time.Time) storage.AdmissionRepository {
		r, _ := newIndexed(t)
		return admissionRoute{Repository: r, clock: clock}
	})
}

func TestIndexedMemberRetirementContract(t *testing.T) {
	repotest.TestMemberRetirement(t, func(t *testing.T, clock func() time.Time) (repotest.MemberHost, func() repotest.MemberHost) {
		dir := t.TempDir()
		path, journal := filepath.Join(dir, "indexed.db"), filepath.Join(dir, "keys.json")
		r, err := createIndexed(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeDB(t, r.db) })
		host := func() repotest.MemberHost {
			return repotest.MemberHost{Repo: admissionRoute{Repository: r, clock: clock}, Keys: keyjournal.New(journal)}
		}
		return host(), func() repotest.MemberHost {
			closeDB(t, r.db)
			if r, err = openIndexed(t.Context(), path); err != nil {
				t.Fatal(err)
			}
			return host()
		}
	})
}

func TestIndexedGrantMembers(t *testing.T) {
	r, _ := newIndexed(t)
	repotest.TestGrantMembers(t, r, r.LookupGrantMembers)
}

func TestIndexedGrantMembersProperty(t *testing.T) {
	dir, runs := t.TempDir(), 0
	rapid.Check(t, repotest.GrantMembersOracle(func(rt *rapid.T) (storage.Repository, repotest.GrantMembersRead) {
		runs++
		r, err := createIndexed(rt.Context(), filepath.Join(dir, fmt.Sprintf("indexed-%d.db", runs)))
		if err != nil {
			rt.Fatal(err)
		}
		rt.Cleanup(func() {
			if err := r.db.Close(); err != nil {
				t.Errorf("close indexed grant members case: %v", err)
			}
		})
		return r, r.LookupGrantMembers
	}))
}

// digest names a Dataset as the index keys do.
func digest(dataset credential.DatasetID) string {
	sum := sha256.Sum256([]byte(dataset))
	return string(sum[:])
}

// indexRows reads the index bucket and decodes it without boltimage's codec:
// member rows map a credential ID to its Dataset digest, and headers map a
// Dataset to its count and grant.
func indexRows(t testing.TB, r *Repository) (members map[credential.ID]string, headers map[credential.DatasetID][2]string) {
	t.Helper()
	members, headers = map[credential.ID]string{}, map[credential.DatasetID][2]string{}
	err := r.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte("dataset_index")).ForEach(func(k, v []byte) error {
			if len(k) < 33 {
				return fmt.Errorf("short key %q", k)
			}
			sum, rest := string(k[1:33]), k[33:]
			switch k[0] {
			case 'm':
				if len(rest) == 0 || !bytes.Equal(v, []byte{1}) {
					return fmt.Errorf("member row %q = %q", k, v)
				}
				members[credential.ID(rest)] = sum
			case 'd':
				if len(rest) != 0 || len(v) < 12 || len(v)-12 < int(binary.BigEndian.Uint32(v[8:])) {
					return fmt.Errorf("header row %q = %q", k, v)
				}
				n := 12 + int(binary.BigEndian.Uint32(v[8:]))
				dataset := credential.DatasetID(v[n:])
				if digest(dataset) != sum {
					return fmt.Errorf("header row %q names %q", k, dataset)
				}
				headers[dataset] = [2]string{fmt.Sprint(binary.BigEndian.Uint64(v)), string(v[12:n])}
			default:
				return fmt.Errorf("unknown row %q", k)
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	return members, headers
}

// checkProjection compares the index with the projection of the committed
// canonical state, and every Dataset's indexed read with the full one.
func checkProjection(t *testing.T, r *Repository, datasets []credential.DatasetID) {
	t.Helper()
	s := stored(t, r)
	wantMembers := map[credential.ID]string{}
	wantHeaders := map[credential.DatasetID][2]string{}
	counts := map[credential.DatasetID]int{}
	for id, record := range s.Records {
		wantMembers[id] = digest(record.Dataset)
		counts[record.Dataset]++
	}
	for dataset, n := range counts {
		owner := ""
		for id, grant := range s.Grants {
			if slices.Contains(grant.Datasets, dataset) {
				owner = id
			}
		}
		wantHeaders[dataset] = [2]string{fmt.Sprint(n), owner}
	}
	members, headers := indexRows(t, r)
	if !maps.Equal(members, wantMembers) || !maps.Equal(headers, wantHeaders) {
		t.Fatalf("index\n members %v\n headers %v\nwant\n members %v\n headers %v", members, headers, wantMembers, wantHeaders)
	}
	for _, dataset := range datasets {
		grant, records, ok, err := r.LookupGrantMembers(t.Context(), dataset)
		wantGrant, wantRecords, wantOK := repository.GrantMembers(s, dataset)
		if err != nil || ok != wantOK || !reflect.DeepEqual(grant, wantGrant) || !reflect.DeepEqual(records, wantRecords) && len(records)+len(wantRecords) > 0 {
			t.Fatalf("indexed read of %s = %v %v %t %v; want %v %v %t", dataset, grant, records, ok, err, wantGrant, wantRecords, wantOK)
		}
	}
}

var errInjected = errors.New("injected failure after the index write")

// A generated schedule of ordinary and admitted writes keeps the index equal
// to the projection of the committed records and grants after each commit,
// each reopen, and each transaction that fails after writing the index.
func TestIndexedProjectionScheduleProperty(t *testing.T) {
	datasets := []credential.DatasetID{"d0", "d1", "d2", "d3"}
	rapid.Check(t, func(rt *rapid.T) {
		dir, err := os.MkdirTemp(t.TempDir(), "schedule")
		if err != nil {
			rt.Fatal(err)
		}
		path := filepath.Join(dir, "indexed.db")
		r, err := createIndexed(t.Context(), path)
		if err != nil {
			rt.Fatal(err)
		}
		defer func() { closeDB(t, r.db) }()
		ctx := t.Context()
		now, raws, retries := epoch, 0, byte(0)
		live := func() []credential.ID { return slices.Sorted(maps.Keys(stored(t, r).Records)) }
		grants := func() []string { return slices.Sorted(maps.Keys(stored(t, r).Grants)) }
		steps := rapid.IntRange(1, 25).Draw(rt, "steps")
		for range steps {
			now = now.Add(time.Minute)
			ops := []string{"add", "add grant", "admitted add", "reopen", "fail after index"}
			if len(live()) > 0 {
				ops = append(ops, "put", "delete", "retire")
			}
			if len(grants()) > 0 {
				ops = append(ops, "rotate", "delete grant", "join")
			}
			op := rapid.SampledFrom(ops).Draw(rt, "op")
			raws++
			record := rec(fmt.Sprintf("raw-%d", raws), rapid.SampledFrom(datasets).Draw(rt, "dataset"), "")
			var opErr error
			switch op {
			case "add":
				_, opErr = r.Add(ctx, []credential.Record{record}, storage.GrantWrite{}, "")
			case "add grant":
				_, opErr = r.Add(ctx, []credential.Record{record}, storage.GrantWrite{ID: fmt.Sprintf("g%d", raws), Value: []byte("v")}, "")
			case "join":
				g := stored(t, r).Grants[rapid.SampledFrom(grants()).Draw(rt, "grant")]
				_, opErr = r.Add(ctx, []credential.Record{record}, storage.GrantWrite{ID: g.ID, Value: g.Value, JoinVersion: g.Version}, "")
			case "admitted add":
				retries++
				route := admissionRoute{Repository: r, clock: at(now)}
				namespace, err := r.namespace(ctx)
				if err != nil {
					rt.Fatal(err)
				}
				result, err := route.AllocateAdmission(ctx, storage.CreationRequest{Namespace: namespace, RetryID: retryID(retries), NotAfter: now.Add(hour), Kind: storage.AdmissionInitial}, storage.AdmissionPolicy{})
				if err != nil {
					rt.Fatal(err)
				}
				admission := result.Admission
				_, opErr = route.AddAdmitted(ctx, admission.Ref, []credential.Record{record}, storage.GrantWrite{ID: admission.GrantID, Value: []byte("admitted")}, issuance.ID(fmt.Sprintf("child-%d", raws)))
			case "put":
				id := rapid.SampledFrom(live()).Draw(rt, "put")
				existing := stored(t, r).Records[id]
				_, opErr = r.Put(ctx, existing, existing.Version)
			case "delete":
				id := rapid.SampledFrom(live()).Draw(rt, "delete")
				opErr = r.Delete(ctx, id, stored(t, r).Records[id].AddedVersion)
			case "retire":
				id := rapid.SampledFrom(live()).Draw(rt, "retire")
				opErr = r.RetireCredential(ctx, id, stored(t, r).Records[id].AddedVersion)
			case "rotate":
				g := stored(t, r).Grants[rapid.SampledFrom(grants()).Draw(rt, "grant")]
				if len(g.Datasets) > 0 {
					_, opErr = r.PutGrant(ctx, storage.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte(fmt.Sprintf("v%d", raws))})
				}
			case "delete grant":
				g := stored(t, r).Grants[rapid.SampledFrom(grants()).Draw(rt, "grant")]
				if len(g.Datasets) > 0 {
					opErr = r.DeleteGrant(ctx, g.Datasets[0], g.Version)
				}
			case "reopen":
				if err := r.Close(); err != nil {
					rt.Fatal(err)
				}
				if r, err = openIndexed(ctx, path); err != nil {
					rt.Fatal(err)
				}
			case "fail after index":
				before := fileHash(t, path)
				beforeState := stored(t, r)
				beforeMembers, beforeHeaders := indexRows(t, r)
				err := r.db.Update(func(tx *bbolt.Tx) error {
					s, err := state(tx)
					if err != nil {
						return err
					}
					batch, err := repository.AcceptAdd([]credential.Record{record}, storage.GrantWrite{}, "")
					if err != nil {
						return err
					}
					change, err := repository.Add(s, *batch)
					if err != nil {
						return err
					}
					if err := apply(tx, change); err != nil {
						return err
					}
					if tx.Bucket([]byte(boltimage.DatasetIndexBucket)).Get(boltimage.HeaderKey(record.Dataset)) == nil {
						rt.Fatal("the change wrote no index row before the failure")
					}
					return errInjected
				})
				if !errors.Is(err, errInjected) {
					rt.Fatalf("injected failure = %v", err)
				}
				members, headers := indexRows(t, r)
				if !reflect.DeepEqual(stored(t, r), beforeState) || !maps.Equal(members, beforeMembers) || !maps.Equal(headers, beforeHeaders) || fileHash(t, path) != before {
					rt.Fatal("a failed transaction left part of its change")
				}
			}
			// A refused write is part of the schedule; damage or an unavailable store is not.
			if errors.Is(opErr, credential.ErrSchema) || errors.Is(opErr, porterr.ErrUnavailable) {
				rt.Fatalf("%s = %v", op, opErr)
			}
			checkProjection(t, r, append(datasets, "absent"))
		}
		r = reopenIndexed(t, r, path)
		checkProjection(t, r, datasets)
	})
}
