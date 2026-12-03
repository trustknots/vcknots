package integration_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/key"
)

type useCaseKeys struct {
	key.Store
	generates   int
	deleteCalls int
	deleted     []string
	failDelete  int
}

func (s *useCaseKeys) Generate(ctx context.Context, spec key.Spec) ([]key.Ref, error) {
	s.generates++
	return s.Store.Generate(ctx, spec)
}

func (s *useCaseKeys) Delete(ctx context.Context, ids ...string) error {
	s.deleteCalls++
	if s.deleteCalls == s.failDelete {
		return wallet.ErrUnavailable
	}
	if err := s.Store.Delete(ctx, ids...); err != nil {
		return err
	}
	s.deleted = append(s.deleted, ids...)
	return nil
}

type deleteRepository struct {
	wallet.Repository
	before         func(context.Context, credential.ID, uint64) error
	fail           int
	calls          int
	committedError bool
}

func (r *deleteRepository) RetireCredential(ctx context.Context, id credential.ID, added uint64) error {
	r.calls++
	if r.before != nil {
		if err := r.before(ctx, id, added); err != nil {
			return err
		}
	}
	if r.calls == r.fail && !r.committedError {
		return wallet.ErrUnavailable
	}
	err := r.Repository.RetireCredential(ctx, id, added)
	if err == nil && r.calls == r.fail && r.committedError {
		return errors.New("lost delete reply")
	}
	return err
}

func boundCredential(t *testing.T, o wallet.Options, payload signedPayload, dataset credential.DatasetID) (credential.StorageEvent, key.Ref) {
	t.Helper()
	refs, err := o.Keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	payload.Holder = &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: refs[0].Public}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	event, err := w.Credentials().Receive(t.Context(), signedRaw(t, payload), "signed", credential.Expectation{Dataset: dataset, BoundKeys: refs})
	if err != nil {
		t.Fatal(err)
	}
	return event, refs[0]
}

func TestDeleteDeletesBoundKey(t *testing.T) {
	for _, failKey := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "key refusal"}[failKey], func(t *testing.T) {
			o, _, _ := testOptions(t)
			keys := &useCaseKeys{Store: o.Keys}
			o.Keys = keys
			event, ref := boundCredential(t, o, signedPayload{Name: "Ada"}, "dataset")
			record, err := o.Repository.Get(t.Context(), event.ID)
			if err != nil {
				t.Fatal(err)
			}
			if failKey {
				keys.failDelete = 1
			}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			deleted, err := w.Credentials().Delete(t.Context(), event.ID)
			if failKey {
				if !errors.Is(err, wallet.ErrUnavailable) {
					t.Fatalf("Delete = %v", err)
				}
				if _, err := o.Repository.Get(t.Context(), event.ID); !errors.Is(err, wallet.ErrNotFound) {
					t.Fatalf("record after retirement: %v", err)
				}
				if _, err := o.Repository.Add(t.Context(), []credential.Record{record}, wallet.GrantWrite{}, ""); !errors.Is(err, wallet.ErrConflict) {
					t.Fatalf("import during pending cleanup: %v", err)
				}
				if _, err := o.Keys.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("still live")); err != nil {
					t.Fatal(err)
				}
				if _, err := w.Credentials().Delete(t.Context(), event.ID); err != nil {
					t.Fatalf("retry cleanup: %v", err)
				}
				if _, err := o.Keys.Sign(t.Context(), ref.ID, ref.Algorithm, nil); !errors.Is(err, key.ErrInvalidated) {
					t.Fatalf("key after cleanup: %v", err)
				}
				return
			}
			if err != nil || deleted.ID != event.ID || deleted.Dataset != event.Dataset {
				t.Fatalf("Delete = %+v, %v", deleted, err)
			}
			if _, err := o.Keys.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("gone")); !errors.Is(err, key.ErrInvalidated) {
				t.Fatalf("bound key = %v", err)
			}
			if _, err := o.Repository.Get(t.Context(), event.ID); !errors.Is(err, wallet.ErrNotFound) {
				t.Fatalf("record = %v", err)
			}
		})
	}
}

func TestLastInstanceDeletesGrant(t *testing.T) {
	o, _, _ := testOptions(t)
	a, _ := boundCredential(t, o, signedPayload{Name: "A"}, "dataset")
	b, _ := boundCredential(t, o, signedPayload{Name: "B"}, "dataset")
	// Initial grants enter atomically with a batch, as in Issuances.ReceiveIssuedBatch.
	// Rebuild the fixture rather than using PutGrant to create a grant.
	records, err := o.Repository.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		if err := o.Repository.Delete(t.Context(), credential.ID(base64.RawURLEncoding.EncodeToString(sha256Bytes(r.Raw))), r.AddedVersion); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := o.Repository.Add(t.Context(), records, wallet.GrantWrite{ID: t.Name(), Value: []byte("grant")}, ""); err != nil {
		t.Fatal(err)
	}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Credentials().Delete(t.Context(), a.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := o.Repository.LookupGrant(t.Context(), a.Dataset); err != nil || !ok {
		t.Fatalf("remaining grant = %t,%v", ok, err)
	}
	if _, err := w.Credentials().Delete(t.Context(), b.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := o.Repository.LookupGrant(t.Context(), a.Dataset); err != nil || ok {
		t.Fatalf("last grant = %t,%v", ok, err)
	}
}

func TestDeleteRepeatedWhole(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "uncommitted", true: "committed"}[committed], func(t *testing.T) {
			o, _, _ := testOptions(t)
			event, ref := boundCredential(t, o, signedPayload{Name: "Ada"}, "dataset")
			repo := &deleteRepository{Repository: o.Repository, fail: 1, committedError: committed}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Credentials().Delete(t.Context(), event.ID); err == nil {
				t.Fatal("first Delete succeeded")
			}
			if _, err := w.Credentials().Delete(t.Context(), event.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := o.Repository.Get(t.Context(), event.ID); !errors.Is(err, wallet.ErrNotFound) {
				t.Fatalf("record = %v", err)
			}
			if _, err := o.Keys.Sign(t.Context(), ref.ID, ref.Algorithm, nil); !errors.Is(err, key.ErrInvalidated) {
				t.Fatalf("key = %v", err)
			}
		})
	}
}

func TestDeleteDespiteStatusWrite(t *testing.T) {
	o, _, _ := testOptions(t)
	event, _ := boundCredential(t, o, signedPayload{Name: "Ada"}, "dataset")
	original, err := o.Repository.Get(t.Context(), event.ID)
	if err != nil {
		t.Fatal(err)
	}
	original.LastPresented = fixture.Now
	if _, err := o.Repository.Put(t.Context(), original, original.Version); err != nil {
		t.Fatal(err)
	}
	repo := &deleteRepository{Repository: o.Repository}
	repo.before = func(ctx context.Context, id credential.ID, _ uint64) error {
		record, err := repo.Repository.Get(ctx, id)
		if err != nil {
			return err
		}
		_, err = repo.Repository.Put(ctx, record, record.Version)
		return err
	}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Credentials().Delete(t.Context(), event.ID); err != nil {
		t.Fatalf("Delete after Put = %v", err)
	}
}

func TestDeleteAfterReimport(t *testing.T) {
	o, f, r := testOptions(t)
	stored := seedCredential(t, o, f, r, signedPayload{Name: "Ada"})
	repo := &deleteRepository{Repository: o.Repository}
	repo.before = func(ctx context.Context, id credential.ID, added uint64) error {
		if repo.calls > 1 {
			return nil
		}
		if err := repo.Repository.Delete(ctx, id, added); err != nil {
			return err
		}
		return func() error {
			_, err := repo.Repository.Add(ctx, []credential.Record{stored.Record()}, wallet.GrantWrite{}, "")
			return err
		}()
	}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Credentials().Delete(t.Context(), stored.ID()); !errors.Is(err, wallet.ErrConflict) {
		t.Fatalf("Delete reimport = %v", err)
	}
	if repo.calls != 1 {
		t.Fatalf("Delete retried %d times", repo.calls)
	}
	if _, err := repo.Repository.Get(t.Context(), stored.ID()); err != nil {
		t.Fatal(err)
	}
}

func sha256Bytes(raw []byte) []byte { digest := sha256.Sum256(raw); return digest[:] }
