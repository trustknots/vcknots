package integration_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/key"
)

type useCaseKeys struct {
	key.AllocatingStore
	generates   int
	deleteCalls int
	deleted     []string
	failDelete  int
	refused     map[string]bool // removal of these key IDs is unavailable
	members     allocationMembers
	retired     []string
	releases    int
}

// useCaseKeys counts key creation and removal over every custody path:
// Generate and Allocate create; Delete, Retire and Release remove.
type allocationMembers = map[key.AllocationID][]string

func (s *useCaseKeys) Generate(ctx context.Context, spec key.Spec) ([]key.Ref, error) {
	s.generates++
	return s.AllocatingStore.Generate(ctx, spec)
}

func (s *useCaseKeys) Allocate(ctx context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	s.generates++
	refs, err := s.AllocatingStore.Allocate(ctx, id, spec)
	if err == nil {
		if s.members == nil {
			s.members = allocationMembers{}
		}
		s.members[id] = nil
		for _, ref := range refs {
			s.members[id] = append(s.members[id], ref.ID)
		}
	}
	return refs, err
}

func (s *useCaseKeys) remove(ids []string, run func() error) error {
	s.deleteCalls++
	if s.deleteCalls == s.failDelete || slices.ContainsFunc(ids, func(id string) bool { return s.refused[id] }) {
		return wallet.ErrUnavailable
	}
	if err := run(); err != nil {
		return err
	}
	s.deleted = append(s.deleted, ids...)
	return nil
}

func (s *useCaseKeys) Delete(ctx context.Context, ids ...string) error {
	return s.remove(ids, func() error { return s.AllocatingStore.Delete(ctx, ids...) })
}

func (s *useCaseKeys) Retire(ctx context.Context, id key.AllocationID, keyID string) error {
	return s.remove([]string{keyID}, func() error {
		if err := s.AllocatingStore.Retire(ctx, id, keyID); err != nil {
			return err
		}
		s.retired = append(s.retired, keyID)
		return nil
	})
}

func (s *useCaseKeys) Release(ctx context.Context, id key.AllocationID) error {
	return s.remove(s.members[id], func() error {
		if err := s.AllocatingStore.Release(ctx, id); err != nil {
			return err
		}
		s.releases++
		return nil
	})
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

func boundCredential(t *testing.T, o wallet.Options, payload scenario.Payload, dataset credential.DatasetID) (credential.StorageEvent, key.Ref) {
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
	event, err := w.Credentials().Receive(t.Context(), scenario.Sign(t, payload), "signed", credential.Expectation{Dataset: dataset, BoundKeys: refs})
	if err != nil {
		t.Fatal(err)
	}
	return event, refs[0]
}

// retiredKeys returns the sorted key IDs the Repository holds for retirement.
func retiredKeys(t *testing.T, repo wallet.Repository) []string {
	t.Helper()
	ids, err := repo.ListPendingKeyDeletions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(ids)
	return ids
}

func assertSigns(t *testing.T, store key.Store, live bool, refs ...key.Ref) {
	t.Helper()
	for _, ref := range refs {
		_, err := store.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("probe"))
		if live && err != nil || !live && !errors.Is(err, key.ErrInvalidated) {
			t.Fatalf("key %s = %v, want live=%t", ref.ID, err, live)
		}
	}
}

// Delete records the retirement of its last holder key and calls no key
// store, whether the store works, refuses or is absent. Reconciliation then
// removes the key, keeping the retirement while the store refuses.
func TestDeleteRetiresBoundKey(t *testing.T) {
	for _, mode := range []string{"available", "key refusal", "no key store"} {
		t.Run(mode, func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			keys := &useCaseKeys{AllocatingStore: o.Keys}
			o.Keys = keys
			event, ref := boundCredential(t, o, scenario.Payload{Name: "Ada"}, "dataset")
			record, err := o.Repository.Get(t.Context(), event.ID)
			if err != nil {
				t.Fatal(err)
			}
			full, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			w := full
			switch mode {
			case "key refusal":
				keys.refused = map[string]bool{ref.ID: true}
			case "no key store":
				noKeys := o
				noKeys.Keys = nil
				if w, err = wallet.New(noKeys); err != nil {
					t.Fatal(err)
				}
			}
			calls := keys.deleteCalls
			deleted, err := w.Credentials().Delete(t.Context(), event.ID)
			if err != nil || deleted.ID != event.ID || deleted.Dataset != event.Dataset {
				t.Fatalf("Delete = %+v, %v", deleted, err)
			}
			if keys.deleteCalls != calls {
				t.Fatalf("Delete made %d key store removals", keys.deleteCalls-calls)
			}
			if _, err := o.Repository.Get(t.Context(), event.ID); !errors.Is(err, wallet.ErrNotFound) {
				t.Fatalf("record = %v", err)
			}
			if got := retiredKeys(t, o.Repository); !slices.Equal(got, []string{ref.ID}) {
				t.Fatalf("retired keys = %v", got)
			}
			assertSigns(t, keys, true, ref)
			if _, err := o.Repository.Add(t.Context(), []credential.Record{record}, wallet.GrantWrite{}, ""); !errors.Is(err, wallet.ErrConflict) {
				t.Fatalf("import during pending cleanup: %v", err)
			}
			switch mode {
			case "key refusal":
				if err := w.ReconcileKeyCleanup(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
					t.Fatalf("reconcile with a refusing store = %v", err)
				}
				keys.refused = nil
			case "no key store":
				if err := w.ReconcileKeyCleanup(t.Context()); !errors.Is(err, wallet.ErrConfig) {
					t.Fatalf("reconcile without a key store = %v", err)
				}
			}
			if mode != "available" {
				if got := retiredKeys(t, o.Repository); !slices.Equal(got, []string{ref.ID}) {
					t.Fatalf("retired keys after failed reconciliation = %v", got)
				}
				assertSigns(t, keys, true, ref)
			}
			if err := full.ReconcileKeyCleanup(t.Context()); err != nil {
				t.Fatal(err)
			}
			assertSigns(t, keys, false, ref)
			if got := retiredKeys(t, o.Repository); len(got) != 0 {
				t.Fatalf("retired keys after reconciliation = %v", got)
			}
		})
	}
}

// Deleting a credential leaves unrelated cleanup to reconciliation: Delete
// succeeds with its key store unavailable, records exactly the holder and
// detached grant keys of the deleted record beside an unrelated retirement
// and an aborted allocation, and calls no key store. Reconciliation removes
// those keys and releases the allocation while the unrelated retirement stays
// recorded behind a refusing store, and a live credential's key stays usable
// throughout.
func TestDeleteLeavesUnrelatedCleanup(t *testing.T) {
	o, _, _ := scenario.Options(t)
	keys := &useCaseKeys{AllocatingStore: o.Keys}
	o.Keys = keys
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	grantKeys, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseDPoP})
	if err != nil {
		t.Fatal(err)
	}
	is, holders, batch := issuanceBatch(t, w, 1)
	batch.CredentialIdentifier, batch.GrantID, batch.GrantKeyID = "target", string(is.ID()), grantKeys[0].ID
	received, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if err != nil || len(received.Events) != 1 {
		t.Fatalf("receive target = %+v, %v", received, err)
	}
	target := received.Events[0]
	_, live := boundCredential(t, o, scenario.Payload{Name: "live"}, "live")
	unrelated, unrelatedKey := boundCredential(t, o, scenario.Payload{Name: "unrelated"}, "unrelated")
	keys.refused = map[string]bool{unrelatedKey.ID: true}
	if _, err := w.Credentials().Delete(t.Context(), unrelated.ID); err != nil {
		t.Fatal(err)
	}
	aborted, err := w.Issuances().Begin("https://issuer.example", []string{"type"})
	if err != nil {
		t.Fatal(err)
	}
	abortedKeys, err := w.Issuances().BindKeys(t.Context(), aborted, key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range abortedKeys {
		keys.refused[ref.ID] = true
	}
	if _, err := w.Issuances().Fail(t.Context(), aborted, errors.New("abandoned")); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("Fail with a refused release = %v", err)
	}
	releases, err := o.Repository.ListKeyReleases(t.Context())
	if err != nil || len(releases) != 1 {
		t.Fatalf("aborted allocations = %v, %v", releases, err)
	}
	if got := retiredKeys(t, o.Repository); !slices.Equal(got, []string{unrelatedKey.ID}) {
		t.Fatalf("retired keys before Delete = %v", got)
	}

	for _, ref := range append([]key.Ref{grantKeys[0], holders[0]}, abortedKeys...) {
		keys.refused[ref.ID] = true
	}
	calls, generates := keys.deleteCalls, keys.generates
	deleted, err := w.Credentials().Delete(t.Context(), target.ID)
	if err != nil || deleted.ID != target.ID || deleted.Dataset != target.Dataset {
		t.Fatalf("Delete = %+v, %v", deleted, err)
	}
	if keys.deleteCalls != calls || keys.generates != generates {
		t.Fatalf("Delete called the key store: %d removals, %d creations", keys.deleteCalls-calls, keys.generates-generates)
	}
	if _, err := o.Repository.Get(t.Context(), target.ID); !errors.Is(err, wallet.ErrNotFound) {
		t.Fatalf("target record = %v", err)
	}
	if _, ok, err := o.Repository.LookupGrant(t.Context(), target.Dataset); err != nil || ok {
		t.Fatalf("target grant = %t, %v", ok, err)
	}
	want := []string{grantKeys[0].ID, holders[0].ID, unrelatedKey.ID}
	slices.Sort(want)
	if got := retiredKeys(t, o.Repository); !slices.Equal(got, want) {
		t.Fatalf("retired keys = %v, want %v", got, want)
	}
	if got, err := o.Repository.ListKeyReleases(t.Context()); err != nil || !slices.Equal(got, releases) {
		t.Fatalf("aborted allocations after Delete = %v, %v", got, err)
	}
	assertSigns(t, keys, true, append([]key.Ref{grantKeys[0], holders[0], unrelatedKey, live}, abortedKeys...)...)

	keys.refused = map[string]bool{unrelatedKey.ID: true}
	if err := w.ReconcileKeyCleanup(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("reconcile with a refused retirement = %v", err)
	}
	assertSigns(t, keys, false, append([]key.Ref{grantKeys[0], holders[0]}, abortedKeys...)...)
	assertSigns(t, keys, true, unrelatedKey, live)
	if got := retiredKeys(t, o.Repository); !slices.Equal(got, []string{unrelatedKey.ID}) {
		t.Fatalf("retired keys after partial reconciliation = %v", got)
	}
	if got, err := o.Repository.ListKeyReleases(t.Context()); err != nil || len(got) != 0 {
		t.Fatalf("aborted allocations after partial reconciliation = %v, %v", got, err)
	}

	keys.refused = nil
	if err := w.ReconcileKeyCleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertSigns(t, keys, false, unrelatedKey)
	assertSigns(t, keys, true, live)
	if got := retiredKeys(t, o.Repository); len(got) != 0 {
		t.Fatalf("retired keys after reconciliation = %v", got)
	}
	if got, err := o.Repository.ListKeyReleases(t.Context()); err != nil || len(got) != 0 {
		t.Fatalf("aborted allocations after reconciliation = %v, %v", got, err)
	}
}

func TestLastInstanceDeletesGrant(t *testing.T) {
	o, _, _ := scenario.Options(t)
	a, _ := boundCredential(t, o, scenario.Payload{Name: "A"}, "dataset")
	b, _ := boundCredential(t, o, scenario.Payload{Name: "B"}, "dataset")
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

// A key that is one Dataset's holder key and another Dataset's grant key is
// retired once, only by the deletion that removes its last reference.
func TestDeleteKeyInBothRoles(t *testing.T) {
	for _, holderFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "holder first", false: "grant first"}[holderFirst], func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			holder, shared := boundCredential(t, o, scenario.Payload{Name: "holder"}, "holder")
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs, batch := issuanceBatch(t, w, 1)
			batch.CredentialIdentifier, batch.GrantID, batch.GrantKeyID = "granted", string(is.ID()), shared.ID
			received, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
			if err != nil || len(received.Events) != 1 {
				t.Fatalf("receive = %+v, %v", received, err)
			}
			granted := received.Events[0]
			first, second := holder.ID, granted.ID
			var firstRetired []string
			if !holderFirst {
				first, second = second, first
				firstRetired = []string{refs[0].ID}
			}
			if _, err := w.Credentials().Delete(t.Context(), first); err != nil {
				t.Fatal(err)
			}
			if got := retiredKeys(t, o.Repository); !slices.Equal(got, firstRetired) {
				t.Fatalf("retired keys after first Delete = %v, want %v", got, firstRetired)
			}
			if _, err := w.Credentials().Delete(t.Context(), second); err != nil {
				t.Fatal(err)
			}
			want := []string{refs[0].ID, shared.ID}
			slices.Sort(want)
			if got := retiredKeys(t, o.Repository); !slices.Equal(got, want) {
				t.Fatalf("retired keys after second Delete = %v, want %v", got, want)
			}
			assertSigns(t, o.Keys, true, shared, refs[0])
			if err := w.ReconcileKeyCleanup(t.Context()); err != nil {
				t.Fatal(err)
			}
			assertSigns(t, o.Keys, false, shared, refs[0])
		})
	}
}

// A repeated Delete after an uncommitted refusal deletes the record; after a
// committed deletion whose reply was lost, it finds the record absent and
// returns the ID alone. Neither attempt removes the key; reconciliation does.
func TestDeleteRepeatedWhole(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "uncommitted", true: "committed"}[committed], func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			keys := &useCaseKeys{AllocatingStore: o.Keys}
			o.Keys = keys
			event, ref := boundCredential(t, o, scenario.Payload{Name: "Ada"}, "dataset")
			repo := &deleteRepository{Repository: o.Repository, fail: 1, committedError: committed}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			first, err := w.Credentials().Delete(t.Context(), event.ID)
			if err == nil || first != (credential.DeletionEvent{}) || errors.Is(err, wallet.ErrUnavailable) != !committed {
				t.Fatalf("first Delete = %+v, %v", first, err)
			}
			_, getErr := repo.Repository.Get(t.Context(), event.ID)
			if committed != errors.Is(getErr, wallet.ErrNotFound) {
				t.Fatalf("record after first Delete = %v", getErr)
			}
			want := map[bool][]string{false: nil, true: {ref.ID}}[committed]
			if got := retiredKeys(t, repo.Repository); !slices.Equal(got, want) {
				t.Fatalf("retired keys after first Delete = %v, want %v", got, want)
			}
			second, err := w.Credentials().Delete(t.Context(), event.ID)
			wantEvent := credential.DeletionEvent{ID: event.ID}
			if !committed {
				wantEvent.Dataset = event.Dataset
			}
			if err != nil || second != wantEvent {
				t.Fatalf("second Delete = %+v, %v; want %+v", second, err, wantEvent)
			}
			if _, err := repo.Repository.Get(t.Context(), event.ID); !errors.Is(err, wallet.ErrNotFound) {
				t.Fatalf("record = %v", err)
			}
			if got := retiredKeys(t, repo.Repository); !slices.Equal(got, []string{ref.ID}) {
				t.Fatalf("retired keys = %v", got)
			}
			if keys.deleteCalls != 0 {
				t.Fatalf("Delete made %d key store removals", keys.deleteCalls)
			}
			assertSigns(t, keys, true, ref)
			if err := w.ReconcileKeyCleanup(t.Context()); err != nil {
				t.Fatal(err)
			}
			assertSigns(t, keys, false, ref)
		})
	}
}

// A concurrent removal of the observed generation returns that generation's
// Dataset, and the key it held is recorded once.
func TestDeleteAfterConcurrentRemoval(t *testing.T) {
	o, _, _ := scenario.Options(t)
	event, ref := boundCredential(t, o, scenario.Payload{Name: "Ada"}, "dataset")
	repo := &deleteRepository{Repository: o.Repository}
	repo.before = func(ctx context.Context, id credential.ID, added uint64) error {
		return repo.Repository.RetireCredential(ctx, id, added)
	}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := w.Credentials().Delete(t.Context(), event.ID)
	if err != nil || deleted != credential.DeletionEvent(event) {
		t.Fatalf("Delete = %+v, %v", deleted, err)
	}
	if got := retiredKeys(t, repo.Repository); !slices.Equal(got, []string{ref.ID}) {
		t.Fatalf("retired keys = %v", got)
	}
	assertSigns(t, o.Keys, true, ref)
}

func TestDeleteDespiteStatusWrite(t *testing.T) {
	o, _, _ := scenario.Options(t)
	event, _ := boundCredential(t, o, scenario.Payload{Name: "Ada"}, "dataset")
	original, err := o.Repository.Get(t.Context(), event.ID)
	if err != nil {
		t.Fatal(err)
	}
	original.LastPresentationPreparedAt = fixture.Now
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
	o, f, r := scenario.Options(t)
	stored := scenario.SeedCredential(t, o, f, r, scenario.Payload{Name: "Ada"})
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
	if deleted, err := w.Credentials().Delete(t.Context(), stored.ID()); !errors.Is(err, wallet.ErrConflict) || deleted != (credential.DeletionEvent{}) {
		t.Fatalf("Delete reimport = %+v, %v", deleted, err)
	}
	if repo.calls != 1 {
		t.Fatalf("Delete retried %d times", repo.calls)
	}
	replacement, err := repo.Repository.Get(t.Context(), stored.ID())
	if err != nil {
		t.Fatal(err)
	}
	// A new ID-only Delete selects the generation present at its read.
	deleted, err := w.Credentials().Delete(t.Context(), stored.ID())
	if err != nil || deleted != (credential.DeletionEvent{ID: stored.ID(), Dataset: replacement.Dataset}) {
		t.Fatalf("Delete replacement = %+v, %v", deleted, err)
	}
	if _, err := repo.Repository.Get(t.Context(), stored.ID()); !errors.Is(err, wallet.ErrNotFound) {
		t.Fatalf("replacement after Delete = %v", err)
	}
}

func sha256Bytes(raw []byte) []byte { digest := sha256.Sum256(raw); return digest[:] }
