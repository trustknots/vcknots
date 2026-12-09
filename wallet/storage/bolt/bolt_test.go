//go:build !wasip1

package bolt_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/testkit/didpresentation"

	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/bolt/maintenance"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
	"github.com/trustknots/vcknots/wallet/trust"
	"go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
	"pgregory.net/rapid"
)

func openRepository(t *testing.T, path string) *bolt.Repository {
	t.Helper()
	repo, err := bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := repo.Close(); err != nil {
			t.Error(err)
		}
	})
	return repo
}

func TestRepository(t *testing.T) {
	repo := openRepository(t, filepath.Join(t.TempDir(), "wallet.db"))
	repotest.TestRepository(t, repo)
}

// An aborted allocation stays listed for release across a restart until its
// release is acknowledged, and the acknowledgement survives a restart too.
func TestReopenKeepsPendingKeyRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.db")
	ctx := t.Context()
	a := wallet.KeyAllocation{ID: "issuance/i/holder", Owner: "issuance/i", Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding}}
	unrelated := wallet.KeyAllocation{ID: "issuance/j/holder", Owner: "issuance/j", Spec: a.Spec}
	reopen := func(check func(*bolt.Repository)) {
		repo, err := bolt.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		check(repo)
		if err := repo.Close(); err != nil {
			t.Fatal(err)
		}
	}
	listed := func(repo *bolt.Repository, want ...key.AllocationID) {
		t.Helper()
		ids, err := repo.ListKeyReleases(ctx)
		if err != nil || !slices.Equal(ids, want) {
			t.Fatalf("ListKeyReleases = %v, %v; want %v", ids, err, want)
		}
	}
	reopen(func(repo *bolt.Repository) {
		for _, prepared := range []wallet.KeyAllocation{a, unrelated} {
			if _, err := repo.BeginKeyAllocation(ctx, prepared); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := repo.AbortKeyAllocation(ctx, a.ID, a.Owner); err != nil {
			t.Fatal(err)
		}
	})
	reopen(func(repo *bolt.Repository) {
		listed(repo, a.ID)
		if _, err := repo.AcknowledgeKeyRelease(ctx, a.ID); err != nil {
			t.Fatal(err)
		}
	})
	reopen(func(repo *bolt.Repository) {
		listed(repo)
		got, ok, err := repo.LookupKeyAllocation(ctx, a.ID)
		if err != nil || !ok || got.State != wallet.KeyAllocationReleased {
			t.Fatalf("LookupKeyAllocation after restart = %+v, %t, %v", got, ok, err)
		}
		if got, _, err := repo.LookupKeyAllocation(ctx, unrelated.ID); err != nil || got.State != wallet.KeyAllocationPending {
			t.Fatalf("unrelated allocation = %+v, %v", got, err)
		}
	})
}

func TestRepositoryAllocationProperty(t *testing.T) {
	dir, runs := t.TempDir(), 0
	rapid.Check(t, repotest.AllocationOracle(func(rt *rapid.T) wallet.Repository {
		runs++
		repo, err := bolt.Open(filepath.Join(dir, fmt.Sprintf("wallet-%d.db", runs)))
		if err != nil {
			rt.Fatal(err)
		}
		rt.Cleanup(func() {
			if err := repo.Close(); err != nil {
				t.Errorf("close allocation case: %v", err)
			}
		})
		return repo
	}))
}

// Each case closes its own file. Rapid checks a case's result before its
// cleanup runs, so a Close error is reported to the enclosing test.
func TestRepositoryUnallocatedKeyRetirementProperty(t *testing.T) {
	dir, runs := t.TempDir(), 0
	rapid.Check(t, repotest.UnallocatedKeyRetirementOracle(func(rt *rapid.T) storage.Repository {
		runs++
		run := runs
		repo, err := bolt.Open(filepath.Join(dir, fmt.Sprintf("retirement-%d.db", run)))
		if err != nil {
			rt.Fatal(err)
		}
		rt.Cleanup(func() {
			if err := repo.Close(); err != nil {
				t.Errorf("close retirement case %d: %v", run, err)
			}
		})
		return repo
	}, storage.Repository.RetireUnallocatedKey))
}

// Each reopen closes the file and opens it again, as a restarted process would.
func TestRepositoryAllocationMembersProperty(t *testing.T) {
	dir, runs := t.TempDir(), 0
	rapid.Check(t, repotest.AllocationMembersOracle(func(rt *rapid.T) (wallet.Repository, func() wallet.Repository) {
		runs++
		path := filepath.Join(dir, fmt.Sprintf("members-%d.db", runs))
		open := func() *bolt.Repository {
			repo, err := bolt.Open(path)
			if err != nil {
				rt.Fatal(err)
			}
			return repo
		}
		repo := open()
		rt.Cleanup(func() {
			if err := repo.Close(); err != nil {
				t.Errorf("close allocation members case: %v", err)
			}
		})
		return repo, func() wallet.Repository {
			if err := repo.Close(); err != nil {
				rt.Fatal(err)
			}
			repo = open()
			return repo
		}
	}))
}

func TestReopenKeepsRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.db")
	repo := openRepository(t, path)
	ctx := t.Context()
	raw := []byte("credential\x00\xff")
	sum := sha256.Sum256(raw)
	id := credential.ID(base64.RawURLEncoding.EncodeToString(sum[:]))
	want := credential.Record{
		Schema: credential.RecordSchema, Raw: raw, Format: "test", Dataset: credential.DatasetID(id),
		Verification: credential.Verification{
			Issuer:    credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example"},
			RawDigest: string(id), Algorithm: "ES256", KeyResolution: credential.KeyResolutionX5C,
			Meta: map[string][][]string{"vct_values": {{"test"}}}, At: time.Unix(100, 0).UTC(),
		},
		StatusChecks: []credential.StatusCheck{{Meaning: credential.MeaningSuspended, Value: 1}},
		BoundKey:     "holder-key", LastPresentationPreparedAt: time.Unix(200, 0).UTC(), PolicyDigest: "policy",
	}
	var err error
	_, err = repo.Add(ctx, []credential.Record{want}, wallet.GrantWrite{ID: t.Name(), Value: []byte("refresh\x00\xfftoken")}, "")
	if err != nil {
		t.Fatal(err)
	}
	want, err = repo.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	want.PolicyDigest = "updated"
	want.Version, err = repo.Put(ctx, want, want.Version)
	if err != nil {
		t.Fatal(err)
	}
	grant := []byte("refresh\x00\xfftoken")
	dataset := credential.DatasetID(id)
	originalGrant, _, err := repo.LookupGrant(ctx, dataset)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("synced freelist", func(t *testing.T) {
		db, err := bbolt.Open(path, 0o600, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("bbolt reopening rewrote the freelist: %v", err)
		}
	})
	repo = openRepository(t, path)
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("reopening changed the file: %v", err)
	}
	got, err := repo.Get(ctx, id)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("reopened record = %+v, %v; want %+v", got, err, want)
	}
	listed, err := repo.List(ctx)
	if err != nil || !reflect.DeepEqual(listed, []credential.Record{want}) {
		t.Fatalf("reopened List = %+v, %v", listed, err)
	}
	saved, ok, err := repo.LookupGrant(ctx, dataset)
	if err != nil || !ok || !bytes.Equal(saved.Value, grant) || saved.Version != originalGrant.Version {
		t.Fatalf("reopened grant = %+v, %v", saved, err)
	}
	if _, err := repo.Put(ctx, want, want.Version-1); !errors.Is(err, wallet.ErrConflict) {
		t.Fatalf("stale Put after reopen = %v", err)
	}
	if err := repo.Delete(ctx, id, want.AddedVersion); err != nil {
		t.Fatal(err)
	}
	saved, ok, err = repo.LookupGrant(ctx, dataset)
	if err != nil || ok {
		t.Fatalf("last record Delete left grant: %+v, %v", saved, err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	repo = openRepository(t, path)
	if _, err := repo.Get(ctx, id); !errors.Is(err, wallet.ErrNotFound) {
		t.Fatalf("reopened deleted record = %v", err)
	}
	if _, ok, err := repo.LookupGrant(ctx, dataset); err != nil || ok {
		t.Fatalf("reopened deleted grant = %v", err)
	}
}

func writeDatabase(t *testing.T, path string, f func(*bbolt.Tx) error) {
	t.Helper()
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{NoFreelistSync: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(db.Update(f), db.Close()); err != nil {
		t.Fatal(err)
	}
}

func assertRefusedUnchanged(t *testing.T, path string, want error) {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := bolt.Open(path)
	if repo != nil {
		if closeErr := repo.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Error("Open returned a Repository for a refused file")
	}
	if !errors.Is(err, want) {
		t.Errorf("Open = %v, want %v", err, want)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("Open changed the refused file")
	}
}

func TestOldFormatRefused(t *testing.T) {
	fixture, err := os.ReadFile("testdata/legacy.db")
	if err != nil {
		t.Fatal(err)
	}
	for _, unsynced := range []bool{false, true} {
		name := "synced freelist"
		if unsynced {
			name = "unsynced freelist"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "legacy.db")
			if err := os.WriteFile(path, fixture, 0o600); err != nil {
				t.Fatal(err)
			}
			if unsynced {
				writeDatabase(t, path, func(tx *bbolt.Tx) error {
					b := tx.Bucket([]byte("CredentialStorage"))
					return b.Put([]byte("legacy"), bytes.Clone(b.Get([]byte("legacy"))))
				})
			}
			assertRefusedUnchanged(t, path, bolt.ErrOldFormat)
		})
	}
}

func TestDevelopmentSchemaOneRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prototype.db")
	writeDatabase(t, path, func(tx *bbolt.Tx) error {
		// The prototype used three buckets and no namespace.
		for _, name := range []string{"metadata", "records", "grants"} {
			if _, err := tx.CreateBucket([]byte(name)); err != nil {
				return err
			}
		}
		return tx.Bucket([]byte("metadata")).Put([]byte("schema"), []byte("1"))
	})
	assertRefusedUnchanged(t, path, credential.ErrSchema)
}

func TestUnknownFormatRefused(t *testing.T) {
	for _, name := range []string{"non-bbolt file", "short non-bbolt file", "future", "1.0.1", "1.1.0", "2.0.0", "2", "3", "4", "5", "6", "7"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "wallet.db")
			if name == "non-bbolt file" || name == "short non-bbolt file" {
				garbage := bytes.Repeat([]byte("not a bbolt file\n"), 1024)
				if name == "short non-bbolt file" {
					garbage = garbage[:5000]
				}
				if err := os.WriteFile(path, garbage, 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				repo := openRepository(t, path)
				if err := repo.Close(); err != nil {
					t.Fatal(err)
				}
				writeDatabase(t, path, func(tx *bbolt.Tx) error {
					return tx.Bucket([]byte("metadata")).Put([]byte("version"), []byte(name))
				})
			}
			assertRefusedUnchanged(t, path, credential.ErrSchema)
		})
	}
}

func TestRequiredBucketsRefused(t *testing.T) {
	for _, name := range []string{"metadata", "records", "payload_a", "payload_b", "grants", "grant_keys", "issuance_ends", "repair_receipts"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "wallet.db")
			repo := openRepository(t, path)
			if err := repo.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := bolt.Open(path)
			if err != nil {
				t.Fatal("uncorrupted schema 1.0.0 fixture refused", err)
			}
			if err := reopened.Close(); err != nil {
				t.Fatal(err)
			}
			writeDatabase(t, path, func(tx *bbolt.Tx) error {
				metadata := tx.Bucket([]byte("metadata"))
				if string(metadata.Get([]byte("version"))) != "1.0.0" || len(metadata.Get([]byte("namespace"))) != 32 {
					return errors.New("expected a valid schema 1.0.0 fixture before removing one bucket")
				}
				return tx.DeleteBucket([]byte(name))
			})
			assertRefusedUnchanged(t, path, credential.ErrSchema)
		})
	}
}

func TestMalformedRecord(t *testing.T) {
	for _, kind := range []string{"record", "grant"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "wallet.db")
			repo := openRepository(t, path)
			a := credential.Record{Schema: credential.RecordSchema, Raw: []byte("a"), Dataset: "dataset", BoundKey: "a", Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
			b := a
			b.Raw = []byte("b")
			b.BoundKey = "b"
			if _, err := repo.Add(t.Context(), []credential.Record{a, b}, wallet.GrantWrite{ID: t.Name(), Value: []byte("grant")}, ""); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(a.Raw)
			aID := credential.ID(base64.RawURLEncoding.EncodeToString(sum[:]))
			g, _, err := repo.LookupGrant(t.Context(), a.Dataset)
			if err != nil {
				t.Fatal(err)
			}
			if err := repo.Close(); err != nil {
				t.Fatal(err)
			}
			writeDatabase(t, path, func(tx *bbolt.Tx) error {
				if kind == "grant" {
					return tx.Bucket([]byte("grants")).Put([]byte(g.ID), []byte("{"))
				}
				return tx.Bucket([]byte("records")).Put([]byte(aID), []byte("{"))
			})
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			reopened, err := bolt.Open(path)
			if !errors.Is(err, credential.ErrSchema) || reopened != nil || errors.Is(err, wallet.ErrUnavailable) {
				t.Fatal("Open admitted corrupt state", err)
			}
			var syntax *json.SyntaxError
			var strict *jsontext.SyntacticError
			if !errors.As(err, &syntax) && !errors.As(err, &strict) {
				t.Fatal("Open lost decoder cause", err)
			}

			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("Open changed corrupt file", err)
			}
		})
	}
}

func TestUnavailable(t *testing.T) {
	repo := openRepository(t, filepath.Join(t.TempDir(), "wallet.db"))
	calls := []func(context.Context) error{
		func(ctx context.Context) error { _, err := repo.Get(ctx, "id"); return err },
		func(ctx context.Context) error { _, err := repo.List(ctx); return err },
		func(ctx context.Context) error { _, err := repo.Put(ctx, credential.Record{}, 0); return err },
		func(ctx context.Context) error { return repo.Delete(ctx, "id", 0) },
		func(ctx context.Context) error { _, _, err := repo.LookupGrant(ctx, "dataset"); return err },
		func(ctx context.Context) error {
			_, err := repo.PutGrant(ctx, wallet.GrantUpdate{ID: string("dataset"), Expect: 1, ExpectDatasets: []credential.DatasetID{"dataset"}, Value: []byte("secret")})
			return err
		},
		func(ctx context.Context) error { return repo.DeleteGrant(ctx, "dataset", 1) },
		func(ctx context.Context) error {
			return func() error {
				_, err := repo.Add(ctx, []credential.Record{{Schema: credential.RecordSchema, Dataset: "dataset", Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}}, wallet.GrantWrite{}, "")
				return err
			}()
		},
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	for _, call := range calls {
		if err := call(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, bolterrors.ErrDatabaseNotOpen) {
			t.Errorf("closed call = %v", err)
		}
	}
}

func TestOpenUnavailable(t *testing.T) {
	t.Run("missing parent", func(t *testing.T) {
		repo, err := bolt.Open(filepath.Join(t.TempDir(), "missing", "wallet.db"))
		if repo != nil || !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Open missing parent = %v, %v", repo, err)
		}
	})
	t.Run("locked", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "wallet.db")
		openRepository(t, path)
		// A real flock wait reaches the second Open; shortening it would require a test-only hook.
		repo, err := bolt.Open(path)
		if repo != nil || !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, bolterrors.ErrTimeout) {
			t.Fatalf("Open locked = %v, %v", repo, err)
		}
	})
}

func TestReopenKeepsVersionsUnique(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.db")
	repo := openRepository(t, path)
	ctx := t.Context()
	raw := []byte("reimport")
	sum := sha256.Sum256(raw)
	id := credential.ID(base64.RawURLEncoding.EncodeToString(sum[:]))
	original := credential.Record{Schema: credential.RecordSchema, Raw: raw, Dataset: "dataset", Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
	if _, err := repo.Add(ctx, []credential.Record{original}, wallet.GrantWrite{ID: t.Name(), Value: []byte("old grant")}, ""); err != nil {
		t.Fatal(err)
	}
	original, err := repo.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	oldGrant, _, err := repo.LookupGrant(ctx, original.Dataset)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Delete(ctx, id, original.AddedVersion); err != nil {
		t.Fatal(err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	repo = openRepository(t, path)
	if _, err := repo.Add(ctx, []credential.Record{original}, wallet.GrantWrite{ID: t.Name() + "-new", Value: []byte("new grant")}, ""); err != nil {
		t.Fatal(err)
	}
	fresh, err := repo.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	newGrant, _, err := repo.LookupGrant(ctx, original.Dataset)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Version <= oldGrant.Version || fresh.AddedVersion != fresh.Version || newGrant.Version <= fresh.Version {
		t.Fatalf("versions reused across Open: record %+v, grant %+v, old %+v", fresh, newGrant, oldGrant)
	}
	if _, err := repo.Put(ctx, original, original.Version); !errors.Is(err, wallet.ErrConflict) {
		t.Fatalf("stale Put = %v", err)
	}
	if err := repo.Delete(ctx, id, original.AddedVersion); !errors.Is(err, wallet.ErrConflict) {
		t.Fatalf("stale Delete = %v", err)
	}
	if _, err := repo.PutGrant(ctx, wallet.GrantUpdate{ID: oldGrant.ID, Expect: oldGrant.Version, ExpectDatasets: oldGrant.Datasets, Value: []byte("stale")}); !errors.Is(err, wallet.ErrNotFound) {
		t.Fatalf("stale PutGrant = %v", err)
	}
}

func TestGrantKeyDeletionSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.db")
	repo, err := bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r := credential.Record{Schema: credential.RecordSchema, Raw: []byte("pending-key"), Dataset: "dataset", Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
	if _, err := repo.Add(t.Context(), []credential.Record{r}, wallet.GrantWrite{
		ID: "token-response", KeyID: "dpop-key", ClientInstanceKeyID: "client-key", Value: []byte("token"),
	}, ""); err != nil {
		t.Fatal(err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := bbolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	marked := false
	err = db.View(func(tx *bbolt.Tx) error {
		marked = bytes.Equal(tx.Bucket([]byte(boltimage.MetadataBucket)).Get([]byte(boltimage.ClientInstanceKeysKey)), []byte{1})
		return nil
	})
	if err = errors.Join(err, db.Close()); err != nil || !marked {
		t.Fatalf("client key format marker missing: %v", err)
	}
	repo, err = bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	grant, _, err := repo.LookupGrant(t.Context(), r.Dataset)
	if err != nil || grant.ClientInstanceKeyID != "client-key" || grant.KeyID != "dpop-key" {
		t.Fatalf("grant key references lost after reopen: %v", err)
	}
	if err := repo.DeleteGrant(t.Context(), r.Dataset, grant.Version); err != nil {
		t.Fatal(err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openRepository(t, path)
	pending, err := reopened.ListPendingKeyDeletions(t.Context())
	if err != nil || !reflect.DeepEqual(pending, []string{"client-key", "dpop-key"}) {
		t.Fatalf("pending deletion lost after reopen: %v %v", pending, err)
	}
	if err := reopened.AcknowledgeKeyDeletion(t.Context(), "dpop-key"); err != nil {
		t.Fatal(err)
	}
	if err := reopened.AcknowledgeKeyDeletion(t.Context(), "client-key"); err != nil {
		t.Fatal(err)
	}
	pending, err = reopened.ListPendingKeyDeletions(t.Context())
	if err != nil || len(pending) != 0 {
		t.Fatal("acknowledged deletion survived", err)
	}
}

func TestHolderKeyRetirementSurvivesReopen(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "wallet.db")
	repo, err := bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	record := credential.Record{
		Schema: credential.RecordSchema, Raw: []byte("credential"), Dataset: "dataset", BoundKey: "holder",
		Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}},
	}
	if _, err := repo.Add(ctx, []credential.Record{record}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	id := credential.IDFromRaw(record.Raw)
	stored, err := repo.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.RetireCredential(ctx, id, stored.AddedVersion); err != nil {
		t.Fatal(err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openRepository(t, path)
	if _, err := reopened.Get(ctx, id); !errors.Is(err, wallet.ErrNotFound) {
		t.Fatalf("retired record after reopen: %v", err)
	}
	if _, err := reopened.Add(ctx, []credential.Record{record}, wallet.GrantWrite{}, ""); !errors.Is(err, wallet.ErrConflict) {
		t.Fatalf("pending key was not fenced: %v", err)
	}
	if err := reopened.AcknowledgeKeyDeletion(ctx, "holder"); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Add(ctx, []credential.Record{record}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatalf("acknowledged key fence was not cleared: %v", err)
	}
}

func TestLegacyRetirementPreservesLiveHolderKey(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "wallet.db")
	repo, err := bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	keys := &soft.Store{}
	refs, err := keys.Generate(ctx, key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	holder := refs[0]
	record := credential.Record{
		Schema: credential.RecordSchema, Raw: []byte("credential"), Dataset: "dataset", BoundKey: holder.ID,
		Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}},
	}
	if _, err := repo.Add(ctx, []credential.Record{record}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	// Older writers could queue a grant key still referenced by a holder record.
	db, err := bbolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(boltimage.GrantKeysBucket)).Put([]byte(holder.ID), []byte{1})
	})
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	reopened := openRepository(t, path)
	if err := keycleanup.Reconcile(ctx, reopened, nil, keys); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Sign(ctx, holder.ID, holder.Algorithm, nil); err != nil {
		t.Fatalf("legacy retirement deleted a live holder key: %v", err)
	}
	id := credential.IDFromRaw(record.Raw)
	stored, err := reopened.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.RetireCredential(ctx, id, stored.AddedVersion); err != nil {
		t.Fatal(err)
	}
	if err := keycleanup.Reconcile(ctx, reopened, nil, keys); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Sign(ctx, holder.ID, holder.Algorithm, nil); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("key remains after the last reference was retired: %v", err)
	}
}

func TestDIDPresentation(t *testing.T) {
	format := ldpvc.Format{}
	didpresentation.Test(t, func(t *testing.T) wallet.Repository {
		repo, err := bolt.Open(filepath.Join(t.TempDir(), "holder.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := repo.Close(); err != nil {
				t.Error(err)
			}
		})
		return repo
	}, didpresentation.Adapters{
		JWTVC: jwtvc.Format{}, LDPVC: format, Keys: func() key.AllocatingStore { return &soft.Store{} },
		DID: func(method string, client *http.Client) (trust.KeyResolver, error) {
			return did.New(did.Options{Methods: []string{method}, Client: client})
		},
	})
}

func TestKeyAllocationHistoryIsMarked(t *testing.T) {
	for _, loss := range []string{"history", "marker"} {
		t.Run(loss, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "wallet.db")
			repo := openRepository(t, path)
			if err := repo.Close(); err != nil {
				t.Fatal(err)
			}
			if err := maintenance.Verify(path); err != nil {
				t.Fatalf("Verify of a file without allocations: %v", err)
			}
			repo = openRepository(t, path)
			a := wallet.KeyAllocation{ID: "allocation", Owner: "issuance", Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding}}
			if _, err := repo.BeginKeyAllocation(t.Context(), a); err != nil {
				t.Fatal(err)
			}
			if err := repo.Close(); err != nil {
				t.Fatal(err)
			}
			repo = openRepository(t, path)
			if got, ok, err := repo.LookupKeyAllocation(t.Context(), a.ID); err != nil || !ok || got.State != wallet.KeyAllocationPending {
				t.Fatalf("allocation after reopen = %+v, %t, %v", got, ok, err)
			}
			if err := repo.Close(); err != nil {
				t.Fatal(err)
			}
			if err := maintenance.Verify(path); err != nil {
				t.Fatalf("Verify of a file with allocations: %v", err)
			}
			db, err := bbolt.Open(path, 0o600, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = db.Update(func(tx *bbolt.Tx) error {
				if loss == "history" {
					return tx.DeleteBucket([]byte(boltimage.KeyAllocationsBucket))
				}
				return tx.Bucket([]byte(boltimage.MetadataBucket)).Delete([]byte(boltimage.KeyAllocationsKey))
			})
			if err = errors.Join(err, db.Close()); err != nil {
				t.Fatal(err)
			}
			if repo, err := bolt.Open(path); !errors.Is(err, credential.ErrSchema) {
				if repo != nil {
					err = errors.Join(err, repo.Close())
				}
				t.Fatalf("Open after losing the allocation %s = %v; want ErrSchema", loss, err)
			}
			if err := maintenance.Verify(path); err == nil {
				t.Fatalf("Verify accepted a file that lost its allocation %s", loss)
			}
		})
	}
}
