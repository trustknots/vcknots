package integration_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/internal/testkit"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"pgregory.net/rapid"
)

func TestRefreshReceiveRecoveryProperty(t *testing.T) {
	for _, commit := range []bool{false, true} {
		t.Run(map[bool]string{false: "not committed", true: "committed"}[commit], func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			repo := &batchRepository{Repository: o.Repository}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			initial, _, batch := issuanceBatch(t, w, 1)
			events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), initial, batch)
			if err != nil {
				t.Fatal(err)
			}
			dataset := events.Events[0].Dataset
			is, raw, err := w.Issuances().BeginRefresh(t.Context(), dataset)
			if err != nil || string(raw.Grant.Value) != "first grant" || is.Record().Refresh.Format != batch.Format {
				t.Fatalf("BeginRefresh=%v", err)
			}
			if !commit {
				legacy := is.Record()
				legacy.Refresh.Format = ""
				is, err = issuance.Restore(legacy)
				if err != nil {
					t.Fatal(err)
				}
				legacy.Refresh.Dataset = "missing"
				withoutDataset, err := issuance.Restore(legacy)
				if err != nil {
					t.Fatal(err)
				}
				if err := w.Issuances().PinRefreshFormat(t.Context(), withoutDataset); !errors.Is(err, wallet.ErrConflict) {
					t.Fatalf("legacy refresh with missing dataset: %v", err)
				}
			}
			refs, err := w.Issuances().BindKeys(t.Context(), is, key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
			if err != nil {
				t.Fatal(err)
			}
			batch.Credentials = [][]byte{scenario.Sign(t, scenario.Payload{Name: "refreshed", Types: []string{"type"}, Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: refs[0].Public}})}
			batch.Grant = nil
			if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); !errors.Is(err, issuance.ErrMalformed) || is.State() != issuance.StateStarted {
				t.Fatalf("missing grant=%v", err)
			}
			batch.Grant = []byte("rotated grant")
			batch.GrantID = raw.Grant.ID
			if _, err := w.Issuances().PutRefreshGrant(t.Context(), is, wallet.GrantUpdate{ID: raw.Grant.ID, Expect: raw.Grant.Version, ExpectDatasets: raw.Grant.Datasets, Value: batch.Grant}); err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{"ID", "key", "bytes", "configuration"} {
				bad := batch
				switch field {
				case "ID":
					bad.GrantID = "another"
				case "key":
					bad.GrantKeyID = "another"
				case "bytes":
					bad.Grant = []byte("another")
				case "configuration":
					bad.ConfigurationID = "another"
				}
				if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, bad); err == nil || is.State() != issuance.StateStarted {
					t.Fatalf("mismatched acknowledged %s admitted: %v", field, err)
				}
			}
			before, err := repo.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			grantBefore, exists, err := repo.LookupGrant(t.Context(), dataset)
			if err != nil || !exists {
				t.Fatalf("lookup acknowledged grant: %v", err)
			}
			rapid.Check(t, func(t *rapid.T) {
				bad := batch
				suffix := "-" + rapid.StringMatching("[A-Za-z0-9_-]{0,64}").Draw(t, "identity suffix")
				if rapid.Bool().Draw(t, "change format") {
					bad.Format += suffix
				} else {
					bad.ConfigurationID += suffix
				}
				_, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, bad)
				if !errors.Is(err, issuance.ErrMalformed) || is.State() != issuance.StateStarted {
					t.Fatalf("mismatched refresh identity: state %v, error %v", is.State(), err)
				}
				records, err := repo.List(t.Context())
				if err != nil || !reflect.DeepEqual(records, before) {
					t.Fatalf("mismatched refresh identity changed stored credentials: %v", err)
				}
				grantAfter, exists, err := repo.LookupGrant(t.Context(), dataset)
				if err != nil || !exists || !reflect.DeepEqual(grantAfter, grantBefore) {
					t.Fatalf("mismatched refresh identity changed the grant: %v", err)
				}
			})
			repo.outcome, repo.commit = wallet.ErrUnavailable, commit
			if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); !errors.Is(err, wallet.ErrUnavailable) || is.State() != issuance.StateStarted {
				t.Fatalf("unknown Add=%v", err)
			}
			checkpoint := is.Record()
			checkpoint.Refresh.Format = ""
			is, err = issuance.Restore(checkpoint)
			if err != nil {
				t.Fatal(err)
			}
			repo.outcome = nil
			events, err = w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
			if err != nil || len(events.Events) != 1 || events.Events[0].Dataset != dataset || is.State() != issuance.StateCompleted {
				t.Fatalf("retry=%v, %v", events, err)
			}
			records, err := repo.List(t.Context())
			if err != nil || len(records) != 2 {
				t.Fatalf("retry records=%d,%v", len(records), err)
			}
			grant, _, err := repo.LookupGrant(t.Context(), dataset)
			if err != nil || string(grant.Value) != "rotated grant" {
				t.Fatalf("retry grant=%v", err)
			}
		})
	}
}

func TestBeginRefreshStoreErrors(t *testing.T) {
	o, _, _ := scenario.Options(t)
	repo := &batchRepository{Repository: o.Repository}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	initial, _, batch := issuanceBatch(t, w, 1)
	events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), initial, batch)
	if err != nil {
		t.Fatal(err)
	}
	dataset := events.Events[0].Dataset
	if err := w.Issuances().DeleteRefreshGrant(t.Context(), initial); !errors.Is(err, issuance.ErrMalformed) {
		t.Fatalf("normal issuance deleted a refresh grant: %v", err)
	}
	original, _, err := repo.LookupGrant(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"grant unavailable", "records unavailable", "missing"} {
		t.Run(name, func(t *testing.T) {
			repo.lookupError, repo.listError = nil, false
			target, want := dataset, wallet.ErrUnavailable
			switch name {
			case "grant unavailable":
				repo.lookupError = wallet.ErrUnavailable
			case "records unavailable":
				repo.listError = true
			case "missing":
				target, want = "missing", wallet.ErrNotFound
			}
			is, raw, err := w.Issuances().BeginRefresh(t.Context(), target)
			if !errors.Is(err, want) || is != nil || !reflect.DeepEqual(raw, wallet.RefreshGrant{}) {
				t.Fatalf("BeginRefresh=%v", err)
			}
		})
	}
	repo.lookupError, repo.listError = nil, false
	got, _, err := repo.LookupGrant(t.Context(), dataset)
	if err != nil || !reflect.DeepEqual(got, original) {
		t.Fatal("read error changed grant")
	}
}

// queueRepository counts every pass over the shared cleanup queues.
type queueRepository struct {
	wallet.Repository
	passes int
}

func (r *queueRepository) ListPendingKeyDeletions(ctx context.Context) ([]string, error) {
	r.passes++
	return r.Repository.ListPendingKeyDeletions(ctx)
}

func (r *queueRepository) ListKeyReleases(ctx context.Context) ([]key.AllocationID, error) {
	r.passes++
	return r.Repository.ListKeyReleases(ctx)
}

// TestGrantKeyCleanup shows that a grant key replaced by Add stays usable and
// recorded through every foreground call, which never passes over the shared
// queue, and that only explicit reconciliation removes it, once.
func TestGrantKeyCleanup(t *testing.T) {
	for _, caseName := range []string{"replacement", "unknown Add", "uncommitted Add", "failed key deletion", "key outage unrelated issuance", "concurrent initial issuance"} {
		t.Run(caseName, func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			keys := &useCaseKeys{AllocatingStore: o.Keys}
			queue := &queueRepository{Repository: o.Repository}
			repo := &batchRepository{Repository: queue}
			o.Keys, o.Repository = keys, repo
			var logs bytes.Buffer
			o.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			batchFor := func(w *wallet.Wallet) (*issuance.Issuance, wallet.Batch, key.Ref) {
				is, _, batch := issuanceBatch(t, w, 1)
				refs, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseDPoP})
				if err != nil {
					t.Fatal(err)
				}
				batch.GrantID, batch.GrantKeyID = string(is.ID()), refs[0].ID
				return is, batch, refs[0]
			}
			pending := func() []string {
				t.Helper()
				passes := queue.passes
				ids, err := repo.ListPendingKeyDeletions(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				queue.passes = passes
				return ids
			}
			// foreground runs a call that must leave the shared queue alone.
			foreground := func(name string, call func() error) error {
				t.Helper()
				before, removals := pending(), keys.deleteCalls
				err := call()
				if queue.passes != 0 || keys.deleteCalls != removals {
					t.Fatalf("%s passed over the queue %d times and removed %d keys", name, queue.passes, keys.deleteCalls-removals)
				}
				if after := pending(); !slices.Contains(after, before[0]) {
					t.Fatalf("%s changed pending work %v to %v", name, before, after)
				}
				return err
			}
			signs := func(ref key.Ref) error {
				_, err := keys.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("probe"))
				return err
			}
			initial, initialBatch, oldKey := batchFor(w)
			if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), initial, initialBatch); err != nil {
				t.Fatal(err)
			}
			next, batch, newKey := batchFor(w)
			var concurrentKey key.Ref
			if caseName == "unknown Add" || caseName == "uncommitted Add" {
				repo.outcome, repo.commit = wallet.ErrUnavailable, caseName == "unknown Add"
			}
			if caseName == "concurrent initial issuance" {
				other, otherBatch, ref := batchFor(w)
				concurrentKey = ref
				repo.beforeAdd = func(ctx context.Context) error {
					repo.beforeAdd = nil
					_, err := w.Issuances().ReceiveIssuedBatch(ctx, other, otherBatch)
					return err
				}
			}
			deleted := len(keys.deleted)
			_, receiveErr := w.Issuances().ReceiveIssuedBatch(t.Context(), next, batch)
			removed := keys.deleted[deleted:]
			if queue.passes != 0 || slices.Contains(removed, oldKey.ID) {
				t.Fatalf("Receive passed over the queue %d times and removed %v", queue.passes, removed)
			}
			// Only a failed decision owes removals, and only of its own keys.
			if caseName != "concurrent initial issuance" && len(removed) != 0 || slices.Contains(removed, concurrentKey.ID) {
				t.Fatalf("Receive removed %v", removed)
			}
			if caseName == "concurrent initial issuance" && !slices.Contains(removed, newKey.ID) {
				t.Fatalf("failed decision kept its own grant key: %v", removed)
			}
			switch caseName {
			case "unknown Add", "uncommitted Add":
				if !errors.Is(receiveErr, wallet.ErrUnavailable) {
					t.Fatal(receiveErr)
				}
				repo.outcome = nil
				if caseName == "uncommitted Add" && slices.Contains(pending(), oldKey.ID) {
					t.Fatal("uncommitted Add retired the old key")
				}
				if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), next, batch); err != nil {
					t.Fatal(err)
				}
			case "concurrent initial issuance":
				if !errors.Is(receiveErr, wallet.ErrConflict) {
					t.Fatal(receiveErr)
				}
			default:
				if receiveErr != nil {
					t.Fatal(receiveErr)
				}
			}
			if !slices.Contains(pending(), oldKey.ID) {
				t.Fatal("replacement did not record the old key's retirement")
			}
			if err := signs(oldKey); err != nil {
				t.Fatal("a foreground call removed the replaced key", err)
			}
			reconciler := w
			switch caseName {
			case "failed key deletion", "key outage unrelated issuance":
				if caseName == "failed key deletion" {
					keys.failDelete = keys.deleteCalls + 1
				} else {
					keys.AllocatingStore = unavailableGrantKeys{AllocatingStore: keys.AllocatingStore, id: oldKey.ID}
					if err := foreground("unrelated Receive", func() error {
						other, otherBatch, _ := batchFor(w)
						otherBatch.CredentialIdentifier = "unrelated"
						_, err := w.Issuances().ReceiveIssuedBatch(t.Context(), other, otherBatch)
						return err
					}); err != nil {
						t.Fatal("key outage blocked unrelated issuance", err)
					}
				}
				if err := w.ReconcileKeyCleanup(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
					t.Fatal("reconciliation hid the removal failure", err)
				}
				queue.passes = 0
				if !slices.Contains(pending(), oldKey.ID) {
					t.Fatal("removal failure lost retry intent")
				}
				if caseName == "key outage unrelated issuance" {
					keys.AllocatingStore = testkit.RequireType[unavailableGrantKeys](t, keys.AllocatingStore).AllocatingStore
				}
				restarted, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				if err := foreground("refresh capture", func() error {
					_, _, err := restarted.Issuances().BeginRefresh(t.Context(), initial.Dataset(initialBatch.CredentialIdentifier))
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if err := foreground("Receive after restart", func() error {
					other, otherBatch, _ := batchFor(restarted)
					otherBatch.CredentialIdentifier = "after-restart"
					_, err := restarted.Issuances().ReceiveIssuedBatch(t.Context(), other, otherBatch)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if err := signs(oldKey); err != nil {
					t.Fatal("foreground calls removed the pending key", err)
				}
				reconciler = restarted
			}
			if logs.Len() != 0 {
				t.Fatalf("foreground calls logged %s", logs.Bytes())
			}
			if err := reconciler.ReconcileKeyCleanup(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := pending(); len(got) != 0 {
				t.Fatal("reconciliation left work", got)
			}
			if err := signs(oldKey); !errors.Is(err, key.ErrInvalidated) {
				t.Fatal("replaced key survived reconciliation", err)
			}
			if n := countDeleted(keys.deleted, oldKey.ID); n != 1 {
				t.Fatalf("replaced key deleted %d times", n)
			}
			live := newKey
			if caseName == "concurrent initial issuance" {
				live = concurrentKey
			}
			if err := signs(live); err != nil {
				t.Fatal("current key deleted", err)
			}
		})
	}
}

func TestSharedGrantKeySurvivesUntilLastGrant(t *testing.T) {
	o, _, _ := scenario.Options(t)
	keys := &useCaseKeys{AllocatingStore: o.Keys}
	o.Keys = keys
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseDPoP})
	if err != nil {
		t.Fatal(err)
	}
	var events []credential.StorageEvent
	for _, identifier := range []string{"first", "second"} {
		is, _, batch := issuanceBatch(t, w, 1)
		batch.CredentialIdentifier, batch.GrantID, batch.GrantKeyID = identifier, string(is.ID()), refs[0].ID
		stored, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, stored.Events...)
	}
	if _, err := w.Credentials().Delete(t.Context(), events[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Sign(t.Context(), refs[0].ID, refs[0].Algorithm, []byte("live sibling")); err != nil {
		t.Fatal(err)
	}
	if got := retiredKeys(t, o.Repository); slices.Contains(got, refs[0].ID) {
		t.Fatalf("shared key retired with a live sibling grant: %v", got)
	}
	if _, err := w.Credentials().Delete(t.Context(), events[1].ID); err != nil {
		t.Fatal(err)
	}
	if got := retiredKeys(t, o.Repository); !slices.Contains(got, refs[0].ID) {
		t.Fatalf("last grant's key not retired: %v", got)
	}
	keys.refused = map[string]bool{refs[0].ID: true}
	if err := w.ReconcileKeyCleanup(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatal("expected grant key deletion failure", err)
	}
	if _, err := keys.Sign(t.Context(), refs[0].ID, refs[0].Algorithm, []byte("refused")); err != nil {
		t.Fatal(err)
	}
	if got := retiredKeys(t, o.Repository); !slices.Equal(got, []string{refs[0].ID}) {
		t.Fatalf("retired keys after refusal = %v", got)
	}
	keys.refused = nil
	if err := w.ReconcileKeyCleanup(t.Context()); err != nil {
		t.Fatal("reconcile retry", err)
	}
	if _, err := keys.Sign(t.Context(), refs[0].ID, refs[0].Algorithm, []byte("retired")); !errors.Is(err, key.ErrInvalidated) {
		t.Fatal(err)
	}
	if countDeleted(keys.deleted, refs[0].ID) != 1 {
		t.Fatal("shared key deleted more than once")
	}
}

func countDeleted(ids []string, id string) int {
	n := 0
	for _, deleted := range ids {
		if deleted == id {
			n++
		}
	}
	return n
}

type unavailableGrantKeys struct {
	key.AllocatingStore
	id string
}

func (s unavailableGrantKeys) Delete(ctx context.Context, ids ...string) error {
	if slices.Contains(ids, s.id) {
		return wallet.ErrUnavailable
	}
	return s.AllocatingStore.Delete(ctx, ids...)
}

type refreshMetadataRepository struct {
	wallet.Repository
	records    func([]credential.Record) []credential.Record
	membership func(wallet.Grant) wallet.Grant
}

func (r refreshMetadataRepository) List(ctx context.Context) ([]credential.Record, error) {
	records, err := r.Repository.List(ctx)
	if err == nil && r.records != nil {
		records = r.records(records)
	}
	return records, err
}

func (r refreshMetadataRepository) LookupGrant(ctx context.Context, dataset credential.DatasetID) (wallet.Grant, bool, error) {
	grant, ok, err := r.Repository.LookupGrant(ctx, dataset)
	if err == nil && ok && r.membership != nil {
		grant = r.membership(grant)
	}
	return grant, ok, err
}

func TestBeginRefreshMetadataBoundaries(t *testing.T) {
	for _, caseName := range []string{"membership", "identity", "no records", "mixed issuer"} {
		t.Run(caseName, func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			initial, _, batch := issuanceBatch(t, w, 1)
			events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), initial, batch)
			if err != nil {
				t.Fatal(err)
			}
			selected := events.Events[0].Dataset
			grant, _, err := o.Repository.LookupGrant(t.Context(), selected)
			if err != nil {
				t.Fatal(err)
			}
			sibling, _, batch := issuanceBatch(t, w, 1)
			batch.GrantID, batch.GrantJoinVersion = grant.ID, events.GrantVersion
			batch.CredentialIdentifier, batch.ConfigurationID = "sibling", "other"
			events, err = w.Issuances().ReceiveIssuedBatch(t.Context(), sibling, batch)
			if err != nil {
				t.Fatal(err)
			}
			other := events.Events[0].Dataset
			if other == selected {
				t.Fatal("fixture did not create a distinct sibling")
			}
			if _, capture, err := w.Issuances().BeginRefresh(t.Context(), selected); err != nil || len(capture.Datasets) != 2 {
				t.Fatal("valid counterpart", err)
			}
			repo := refreshMetadataRepository{Repository: o.Repository}
			want := credential.ErrMalformed
			switch caseName {
			case "membership":
				repo.membership = func(g wallet.Grant) wallet.Grant { g.Datasets = append(slices.Clone(g.Datasets), selected); return g }
			case "identity":
				repo.records = func(rows []credential.Record) []credential.Record {
					for _, r := range rows {
						if r.Dataset == selected {
							r.Issuance.ConfigurationID = "different"
							return append(rows, r)
						}
					}
					panic("selected missing")
				}
			case "no records":
				want = wallet.ErrConflict
				repo.records = func(rows []credential.Record) []credential.Record {
					return slices.DeleteFunc(rows, func(r credential.Record) bool { return r.Dataset == other })
				}
			case "mixed issuer":
				repo.records = func(rows []credential.Record) []credential.Record {
					for n := range rows {
						if rows[n].Dataset == other {
							rows[n].Issuance.CredentialIssuer = "https://other.example"
						}
					}
					return rows
				}
			}
			o.Repository = repo
			w, err = wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			if is, capture, err := w.Issuances().BeginRefresh(t.Context(), selected); !errors.Is(err, want) || !strings.Contains(err.Error(), map[string]string{"membership": "inconsistent refresh membership", "identity": "conflicting refresh issuance identity", "no records": "refresh member has no records", "mixed issuer": "mixed refresh issuers"}[caseName]) || is != nil || !reflect.DeepEqual(capture, wallet.RefreshGrant{}) {
				t.Fatalf("BeginRefresh = %v; want %v", err, want)
			}
		})
	}
}
