//go:build !wasip1

package integration_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"pgregory.net/rapid"
)

type repositoryAfterCredentialRead struct {
	wallet.Repository
	interleave func(context.Context) error
}

func (r *repositoryAfterCredentialRead) Get(ctx context.Context, id credential.ID) (credential.Record, error) {
	record, err := r.Repository.Get(ctx, id)
	if err == nil && r.interleave != nil {
		interleave := r.interleave
		r.interleave = nil
		err = interleave(ctx)
	}
	return record, err
}

func TestDeletePreservesReimportedHolderKeyProperty(t *testing.T) {
	options, format, _ := scenario.Options(t)
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	jwk, err := (jose.JSONWebKey{Key: private}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	fixtureKeys := &soft.Store{}
	ref, err := fixtureKeys.Import(jwk)
	if err != nil {
		t.Fatal(err)
	}
	holder := &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: ref.Public}
	raw := scenario.Sign(t, scenario.Payload{Name: "Original", Holder: holder})
	replacements := [][]byte{raw, scenario.Sign(t, scenario.Payload{Name: "Replacement", Holder: holder})}

	for _, backend := range []string{"memory", "bbolt"} {
		t.Run(backend, func(t *testing.T) {
			rapid.Check(t, func(r *rapid.T) {
				ctx := r.Context()
				choice := rapid.IntRange(0, len(replacements)-1).Draw(r, "replacement variant")
				replacement := replacements[choice]
				var store wallet.Repository = mem.New()
				if backend == "bbolt" {
					db, err := bolt.Open(filepath.Join(t.TempDir(), "deletion.db"))
					if err != nil {
						r.Fatal(err)
					}
					r.Cleanup(func() {
						if err := db.Close(); err != nil {
							t.Errorf("close deletion case: %v", err)
						}
					})
					store = db
				}
				repository := &repositoryAfterCredentialRead{Repository: store}
				keys := &soft.Store{}
				if _, err := keys.Import(jwk); err != nil {
					r.Fatal(err)
				}
				options.Repository, options.Keys = repository, keys
				w, err := wallet.New(options)
				if err != nil {
					r.Fatal(err)
				}
				original, err := w.Credentials().Import(ctx, raw, format.ID(), ref)
				if err != nil {
					r.Fatal(err)
				}
				var newer credential.StorageEvent
				var completed bool
				repository.interleave = func(ctx context.Context) error {
					if _, err := w.Credentials().Delete(ctx, original.ID); err != nil {
						return err
					}
					if ids, err := store.ListPendingKeyDeletions(ctx); err != nil || !slices.Equal(ids, []string{ref.ID}) {
						return fmt.Errorf("retired keys after inner Delete = %v, %w", ids, err)
					}
					// A retired key is fenced until reconciliation removes it.
					if err := w.ReconcileKeyCleanup(ctx); err != nil {
						return err
					}
					if _, err := keys.Import(jwk); err != nil {
						return err
					}
					newer, err = w.Credentials().Import(ctx, replacement, format.ID(), ref)
					completed = err == nil
					return err
				}

				stale, staleErr := w.Credentials().Delete(ctx, original.ID)
				if !completed {
					r.Fatalf("interleaving did not register a new record: %v", staleErr)
				}
				// The same raw value is the same ID with a new AddedVersion, so the
				// stale write is refused; another ID finds the observed one gone.
				if newer.ID == original.ID && (!errors.Is(staleErr, wallet.ErrConflict) || stale != (credential.DeletionEvent{})) ||
					newer.ID != original.ID && (staleErr != nil || stale != credential.DeletionEvent(original)) {
					r.Fatalf("stale Delete = %+v, %v", stale, staleErr)
				}
				if ids, err := store.ListPendingKeyDeletions(ctx); err != nil || len(ids) != 0 {
					r.Fatalf("retired keys after stale Delete = %v, %v", ids, err)
				}
				stored, err := w.Credentials().Get(ctx, newer.ID)
				if err != nil {
					r.Fatalf("old Delete removed the new record: %v", err)
				}
				// A stale operation must preserve the key used by the replacement.
				if _, err := keys.Sign(ctx, stored.BoundKey(), ref.Algorithm, []byte("still live")); err != nil {
					r.Fatalf("new record survived but its key did not: %v; old Delete: %v", err, staleErr)
				}
			})
		})
	}
}
