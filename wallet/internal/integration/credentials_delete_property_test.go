//go:build !wasip1

package integration_test

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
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
	options, format, _ := testOptions(t)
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
	raw := signedRaw(t, signedPayload{Name: "Original", Holder: holder})
	replacements := [][]byte{raw, signedRaw(t, signedPayload{Name: "Replacement", Holder: holder})}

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
							r.Error(err)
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
					if _, err := keys.Import(jwk); err != nil {
						return err
					}
					newer, err = w.Credentials().Import(ctx, replacement, format.ID(), ref)
					completed = err == nil
					return err
				}

				_, staleErr := w.Credentials().Delete(ctx, original.ID)
				if !completed {
					r.Fatalf("interleaving did not register a new record: %v", staleErr)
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
