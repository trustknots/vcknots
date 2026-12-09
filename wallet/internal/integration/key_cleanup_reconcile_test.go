package integration_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

// cleanupKeys refuses removal of the listed key and allocation IDs and
// counts every removal call.
type cleanupKeys struct {
	key.AllocatingStore
	refuse   map[string]bool
	removals int
}

func (s *cleanupKeys) removal(ids ...string) error {
	s.removals++
	if slices.ContainsFunc(ids, func(id string) bool { return s.refuse[id] }) {
		return wallet.ErrUnavailable
	}
	return nil
}

func (s *cleanupKeys) Delete(ctx context.Context, ids ...string) error {
	if err := s.removal(ids...); err != nil {
		return err
	}
	return s.AllocatingStore.Delete(ctx, ids...)
}

func (s *cleanupKeys) Retire(ctx context.Context, id key.AllocationID, keyID string) error {
	if err := s.removal(string(id), keyID); err != nil {
		return err
	}
	return s.AllocatingStore.Retire(ctx, id, keyID)
}

func (s *cleanupKeys) Release(ctx context.Context, id key.AllocationID) error {
	if err := s.removal(string(id)); err != nil {
		return err
	}
	return s.AllocatingStore.Release(ctx, id)
}

func usable(t *testing.T, store key.Store, ref key.Ref) {
	t.Helper()
	if _, err := store.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("probe")); err != nil {
		t.Fatalf("key %s is unusable: %v", ref.ID, err)
	}
}

func pendingCleanup(t *testing.T, repo wallet.Repository) (grantKeys []string, releases []key.AllocationID) {
	t.Helper()
	grantKeys, err := repo.ListPendingKeyDeletions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	releases, err = repo.ListKeyReleases(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(grantKeys)
	return grantKeys, releases
}

// A Wallet that finds no recorded cleanup succeeds without a key store and
// removes nothing.
func TestReconcileKeyCleanupWithoutWork(t *testing.T) {
	o, _, _ := scenario.Options(t)
	o.Keys = nil
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.ReconcileKeyCleanup(t.Context()); err != nil {
		t.Fatalf("without a key store: %v", err)
	}
	o, _, _ = scenario.Options(t)
	keys := &cleanupKeys{AllocatingStore: o.Keys}
	o.Keys = keys
	if w, err = wallet.New(o); err != nil {
		t.Fatal(err)
	}
	if err := w.ReconcileKeyCleanup(t.Context()); err != nil || keys.removals != 0 {
		t.Fatalf("with a key store: %v after %d removals", err, keys.removals)
	}
	if err := (&wallet.Wallet{}).ReconcileKeyCleanup(t.Context()); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("unconstructed Wallet: %v", err)
	}
}

// Cleanup recorded before a restart is finished by a new Wallet on the same
// Repository and key store, without any handle of the earlier Wallet. Each
// obligation is independent: a refused retirement stays recorded while the
// other retirement and the aborted release complete, and a repeat finishes it.
func TestReconcileKeyCleanupAfterRestart(t *testing.T) {
	o, _, _ := scenario.Options(t)
	keys := &cleanupKeys{AllocatingStore: o.Keys, refuse: map[string]bool{}}
	o.Keys = keys
	_, live := boundCredential(t, o, scenario.Payload{Name: "live"}, "live")
	first, refused := boundCredential(t, o, scenario.Payload{Name: "first"}, "first")
	second, freed := boundCredential(t, o, scenario.Payload{Name: "second"}, "second")

	before, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, err := before.Issuances().Begin("https://issuer.example", []string{"type"})
	if err != nil {
		t.Fatal(err)
	}
	allocated, err := before.Issuances().BindKeys(t.Context(), is, key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	aborted := key.AllocationID("issuance/" + string(is.ID()) + "/holder")
	keys.refuse[string(aborted)] = true
	if _, err := before.Issuances().Fail(t.Context(), is, errors.New("give up")); !errors.Is(err, wallet.ErrUnavailable) || is.State() != issuance.StateStarted {
		t.Fatalf("Fail with an unavailable release = %v, %v", err, is.State())
	}
	// The process stops after the Repository records both deletions and
	// before it removes their keys.
	for _, id := range []credential.ID{first.ID, second.ID} {
		record, err := o.Repository.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.Repository.RetireCredential(t.Context(), id, record.AddedVersion); err != nil {
			t.Fatal(err)
		}
	}
	wantKeys := []string{refused.ID, freed.ID}
	slices.Sort(wantKeys)
	if grantKeys, releases := pendingCleanup(t, o.Repository); !slices.Equal(grantKeys, wantKeys) || !slices.Equal(releases, []key.AllocationID{aborted}) {
		t.Fatalf("recorded cleanup = %v, %v", grantKeys, releases)
	}
	records, err := o.Repository.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	unchanged := func(t *testing.T) {
		t.Helper()
		after, err := o.Repository.List(t.Context())
		if err != nil || len(after) != len(records) {
			t.Fatalf("records = %d, %v; want %d", len(after), err, len(records))
		}
		usable(t, keys, live)
	}

	removals := keys.removals
	after, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if keys.removals != removals {
		t.Fatal("constructing a Wallet removed keys")
	}

	noKeys := o
	noKeys.Keys = nil
	unkeyed, err := wallet.New(noKeys)
	if err != nil {
		t.Fatal(err)
	}
	if err := unkeyed.ReconcileKeyCleanup(t.Context()); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("recorded work without a key store: %v", err)
	}
	if grantKeys, releases := pendingCleanup(t, o.Repository); !slices.Equal(grantKeys, wantKeys) || len(releases) != 1 {
		t.Fatalf("cleanup acknowledged without a key store: %v, %v", grantKeys, releases)
	}

	keys.refuse = map[string]bool{refused.ID: true}
	if err := after.ReconcileKeyCleanup(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("reconcile with a refused retirement: %v", err)
	}
	if grantKeys, releases := pendingCleanup(t, o.Repository); !slices.Equal(grantKeys, []string{refused.ID}) || len(releases) != 0 {
		t.Fatalf("cleanup after a refused retirement = %v, %v", grantKeys, releases)
	}
	usable(t, keys, refused)
	released(t, keys, []key.Ref{freed})
	released(t, keys, allocated)
	unchanged(t)

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	removals = keys.removals
	if err := after.ReconcileKeyCleanup(cancelled); !errors.Is(err, context.Canceled) || keys.removals != removals {
		t.Fatalf("cancelled reconcile = %v after %d removals", err, keys.removals-removals)
	}

	keys.refuse = nil
	if err := after.ReconcileKeyCleanup(t.Context()); err != nil {
		t.Fatalf("repeated reconcile: %v", err)
	}
	if grantKeys, releases := pendingCleanup(t, o.Repository); len(grantKeys) != 0 || len(releases) != 0 {
		t.Fatalf("cleanup left = %v, %v", grantKeys, releases)
	}
	released(t, keys, []key.Ref{refused})
	unchanged(t)

	removals = keys.removals
	if err := after.ReconcileKeyCleanup(t.Context()); err != nil || keys.removals != removals {
		t.Fatalf("reconcile without work = %v after %d removals", err, keys.removals-removals)
	}
}

// failingLists returns its listings together with an error.
type failingLists struct {
	wallet.Repository
	grantKeys, releases bool
}

func (r *failingLists) ListPendingKeyDeletions(ctx context.Context) ([]string, error) {
	ids, err := r.Repository.ListPendingKeyDeletions(ctx)
	if err == nil && r.grantKeys {
		err = wallet.ErrUnavailable
	}
	return ids, err
}

func (r *failingLists) ListKeyReleases(ctx context.Context) ([]key.AllocationID, error) {
	ids, err := r.Repository.ListKeyReleases(ctx)
	if err == nil && r.releases {
		err = wallet.ErrUnavailable
	}
	return ids, err
}

// A listing that fails is no authority to remove what it returned, and the
// other listing's obligations still complete.
func TestReconcileKeyCleanupIgnoresFailedListing(t *testing.T) {
	for _, failGrantKeys := range []bool{true, false} {
		t.Run(map[bool]string{true: "retired keys", false: "releases"}[failGrantKeys], func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			keys := &cleanupKeys{AllocatingStore: o.Keys, refuse: map[string]bool{}}
			repo := &failingLists{Repository: o.Repository}
			o.Keys, o.Repository = keys, repo
			event, retired := boundCredential(t, o, scenario.Payload{Name: "retired"}, "retired")
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, err := w.Issuances().Begin("https://issuer.example", []string{"type"})
			if err != nil {
				t.Fatal(err)
			}
			allocated, err := w.Issuances().BindKeys(t.Context(), is, key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
			if err != nil {
				t.Fatal(err)
			}
			aborted := "issuance/" + string(is.ID()) + "/holder"
			keys.refuse[aborted] = true
			if _, err := w.Issuances().Fail(t.Context(), is, errors.New("give up")); !errors.Is(err, wallet.ErrUnavailable) {
				t.Fatalf("Fail with an unavailable release = %v", err)
			}
			keys.refuse = nil
			record, err := o.Repository.Get(t.Context(), event.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := o.Repository.RetireCredential(t.Context(), event.ID, record.AddedVersion); err != nil {
				t.Fatal(err)
			}

			repo.grantKeys, repo.releases = failGrantKeys, !failGrantKeys
			if err := w.ReconcileKeyCleanup(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
				t.Fatalf("reconcile with a failed listing = %v", err)
			}
			grantKeys, releases := pendingCleanup(t, repo.Repository)
			if failGrantKeys {
				usable(t, keys, retired)
				released(t, keys, allocated)
				if len(grantKeys) != 1 || len(releases) != 0 {
					t.Fatalf("cleanup = %v, %v", grantKeys, releases)
				}
			} else {
				usable(t, keys, allocated[0])
				released(t, keys, []key.Ref{retired})
				if len(grantKeys) != 0 || len(releases) != 1 {
					t.Fatalf("cleanup = %v, %v", grantKeys, releases)
				}
			}
		})
	}
}
