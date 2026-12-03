package integration_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"pgregory.net/rapid"
)

func TestRepositoryVersionProperty(t *testing.T) {
	// Run both adapters through the same contract with one independent record per case.
	for _, backend := range []string{"mem", "bolt"} {
		t.Run(backend, func(t *testing.T) {
			dir := t.TempDir()
			rapid.Check(t, func(t *rapid.T) {
				var repo wallet.Repository = mem.New()
				if backend == "bolt" {
					caseDir, err := os.MkdirTemp(dir, "case-")
					if err != nil {
						t.Fatal(err)
					}
					db, err := bolt.Open(filepath.Join(caseDir, "property.db"))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := db.Close(); err != nil {
							t.Error(err)
						}
						if err := os.RemoveAll(caseDir); err != nil {
							t.Error(err)
						}
					})
					repo = db
				}
				ctx := t.Context()
				input := credential.Record{
					Schema:  credential.RecordSchema,
					Raw:     []byte("fixture"),
					Dataset: "dataset",
					Verification: credential.Verification{
						Issuer: credential.IssuerID{Kind: credential.IssuerKindURL},
					},
				}
				if _, err := repo.Add(ctx, []credential.Record{input}, wallet.GrantWrite{}, ""); err != nil {
					t.Fatal(err)
				}
				listed, err := repo.List(ctx)
				if err != nil || len(listed) != 1 {
					t.Fatalf("list after add: %d, %v", len(listed), err)
				}
				current := listed[0]
				for _, digest := range rapid.SliceOfN(rapid.StringMatching("[a-z]{1,12}"), 1, 10).Draw(t, "updates") {
					next := current
					next.PolicyDigest = digest
					if _, err := repo.Put(ctx, next, current.Version-1); !errors.Is(err, wallet.ErrConflict) {
						t.Fatalf("stale Put: %v", err)
					}
					listed, err := repo.List(ctx)
					if err != nil || !reflect.DeepEqual(listed, []credential.Record{current}) {
						t.Fatalf("stale Put changed the record: %v", err)
					}
					version, err := repo.Put(ctx, next, current.Version)
					if err != nil || version <= current.Version {
						t.Fatalf("current Put: version %d, error %v", version, err)
					}
					next.Version = version
					listed, err = repo.List(ctx)
					if err != nil || !reflect.DeepEqual(listed, []credential.Record{next}) {
						t.Fatalf("successful Put changed the record identity or added version: %v", err)
					}
					current = next
				}
			})
		})
	}
}
