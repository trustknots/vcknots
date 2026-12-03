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
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	holderfixture "github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/repotest"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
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
			Issuer:    credential.IssuerID{Kind: credential.IssuerKindURL, Value: "https://issuer.example"},
			RawDigest: string(id), Algorithm: "ES256", KeyResolution: credential.KeyResolutionX5C,
			Meta: map[string][][]string{"vct_values": {{"test"}}}, At: time.Unix(100, 0).UTC(),
		},
		Status:   []credential.StatusCheck{{Meaning: credential.MeaningSuspended, Value: 1}},
		BoundKey: "holder-key", LastPresented: time.Unix(200, 0).UTC(), PolicyDigest: "policy",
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

func TestUnknownFormatRefused(t *testing.T) {
	for _, name := range []string{"non-bbolt file", "short non-bbolt file", "unknown schema marker", "schema 1 marker", "schema 2 marker"} {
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
					version := "future"
					switch name {
					case "schema 1 marker":
						version = "1"
					case "schema 2 marker":
						version = "2"
					}
					return tx.Bucket([]byte("metadata")).Put([]byte("schema"), []byte(version))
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
				t.Fatal("uncorrupted schema6 fixture refused", err)
			}
			if err := reopened.Close(); err != nil {
				t.Fatal(err)
			}
			writeDatabase(t, path, func(tx *bbolt.Tx) error {
				metadata := tx.Bucket([]byte("metadata"))
				if string(metadata.Get([]byte("schema"))) != "6" || len(metadata.Get([]byte("namespace"))) != 32 {
					return errors.New("expected a valid schema6 fixture before removing one bucket")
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
			a := credential.Record{Schema: credential.RecordSchema, Raw: []byte("a"), Dataset: "dataset", BoundKey: "a", Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}}}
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
				_, err := repo.Add(ctx, []credential.Record{{Schema: credential.RecordSchema, Dataset: "dataset", Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}}}}, wallet.GrantWrite{}, "")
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
	original := credential.Record{Schema: credential.RecordSchema, Raw: raw, Dataset: "dataset", Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}}}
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
	r := credential.Record{Schema: credential.RecordSchema, Raw: []byte("pending-key"), Dataset: "dataset", Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}}}
	if _, err := repo.Add(t.Context(), []credential.Record{r}, wallet.GrantWrite{ID: "token-response", KeyID: "dpop-key", Value: []byte("token")}, ""); err != nil {
		t.Fatal(err)
	}
	grant, _, err := repo.LookupGrant(t.Context(), r.Dataset)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.DeleteGrant(t.Context(), r.Dataset, grant.Version); err != nil {
		t.Fatal(err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openRepository(t, path)
	pending, err := reopened.ListGrantKeys(t.Context())
	if err != nil || !reflect.DeepEqual(pending, []string{"dpop-key"}) {
		t.Fatalf("pending deletion lost after reopen: %v %v", pending, err)
	}
	if err := reopened.DeleteGrantKey(t.Context(), "dpop-key"); err != nil {
		t.Fatal(err)
	}
	pending, err = reopened.ListGrantKeys(t.Context())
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
		Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}},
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
	if err := reopened.DeleteGrantKey(ctx, "holder"); err != nil {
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
		Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}},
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
	if err := keycleanup.DeleteRetired(ctx, reopened, keys); err != nil {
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
	if err := keycleanup.DeleteRetired(ctx, reopened, keys); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Sign(ctx, holder.ID, holder.Algorithm, nil); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("key remains after the last reference was retired: %v", err)
	}
}

func TestDIDPresentation(t *testing.T) {
	format, err := ldpvc.New(ldpvc.Options{Now: func() time.Time { return holderfixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	repotest.TestDIDPresentation(t, func(t *testing.T) wallet.Repository {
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
	}, repotest.DIDPresentationAdapters{
		JWTVC: jwtvc.Format{}, LDPVC: format, Keys: func() key.Store { return &soft.Store{} },
		DID: func(method string, client *http.Client) (wallet.PublicKeyResolver, error) {
			return did.New(did.Options{Methods: []string{method}, Client: client})
		},
	})
}
