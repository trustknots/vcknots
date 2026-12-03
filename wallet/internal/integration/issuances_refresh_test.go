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

	"github.com/trustknots/vcknots/wallet/internal/testkit"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"pgregory.net/rapid"
)

func TestRefreshReceiveRecovery(t *testing.T) {
	for _, commit := range []bool{false, true} {
		t.Run(map[bool]string{false: "not committed", true: "committed"}[commit], func(t *testing.T) {
			o, _, _ := testOptions(t)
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
			if err != nil || string(raw.Grant.Value) != "first grant" {
				t.Fatalf("BeginRefresh=%v", err)
			}
			refs, err := w.Issuances().BindKeys(t.Context(), is, key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
			if err != nil {
				t.Fatal(err)
			}
			batch.Credentials = [][]byte{signedRaw(t, signedPayload{Name: "refreshed", Types: []string{"type"}, Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: refs[0].Public}})}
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
			rapid.Check(t, func(t *rapid.T) {
				bad := batch
				bad.ConfigurationID += "-" + rapid.StringMatching("[A-Za-z0-9_-]{0,64}").Draw(t, "configuration suffix")
				_, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, bad)
				if !errors.Is(err, issuance.ErrMalformed) || is.State() != issuance.StateStarted {
					t.Fatalf("mismatched configuration: state %v, error %v", is.State(), err)
				}
				records, err := repo.List(t.Context())
				if err != nil || !reflect.DeepEqual(records, before) {
					t.Fatalf("mismatched configuration changed stored credentials: %v", err)
				}
			})
			repo.outcome, repo.commit = wallet.ErrUnavailable, commit
			if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); !errors.Is(err, wallet.ErrUnavailable) || is.State() != issuance.StateStarted {
				t.Fatalf("unknown Add=%v", err)
			}
			is, err = issuance.Restore(is.Record())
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
	o, _, _ := testOptions(t)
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

func TestGrantKeyCleanup(t *testing.T) {
	for _, scenario := range []string{"replacement", "unknown Add", "uncommitted Add", "failed key deletion", "key outage unrelated issuance", "concurrent initial issuance"} {
		t.Run(scenario, func(t *testing.T) {
			o, _, _ := testOptions(t)
			keys := &useCaseKeys{Store: o.Keys}
			repo := &batchRepository{Repository: o.Repository}
			o.Keys, o.Repository = keys, repo
			var logs bytes.Buffer
			o.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			batchFor := func() (*issuance.Issuance, wallet.Batch, key.Ref) {
				is, _, batch := issuanceBatch(t, w, 1)
				refs, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseDPoP})
				if err != nil {
					t.Fatal(err)
				}
				batch.GrantID, batch.GrantKeyID = string(is.ID()), refs[0].ID
				return is, batch, refs[0]
			}
			initial, initialBatch, oldKey := batchFor()
			if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), initial, initialBatch); err != nil {
				t.Fatal(err)
			}
			next, batch, newKey := batchFor()
			var concurrentKey key.Ref
			if scenario == "unknown Add" || scenario == "uncommitted Add" {
				repo.outcome, repo.commit = wallet.ErrUnavailable, scenario == "unknown Add"
			}
			if scenario == "key outage unrelated issuance" {
				keys.Store = unavailableGrantKeys{Store: keys.Store, id: oldKey.ID}
			}
			if scenario == "failed key deletion" {
				keys.failDelete = keys.deleteCalls + 1
			}
			if scenario == "concurrent initial issuance" {
				other, otherBatch, ref := batchFor()
				concurrentKey = ref
				repo.beforeAdd = func(ctx context.Context) error {
					repo.beforeAdd = nil
					_, err := w.Issuances().ReceiveIssuedBatch(ctx, other, otherBatch)
					return err
				}
			}
			_, receiveErr := w.Issuances().ReceiveIssuedBatch(t.Context(), next, batch)
			switch scenario {
			case "unknown Add", "uncommitted Add":
				if !errors.Is(receiveErr, wallet.ErrUnavailable) {
					t.Fatal(receiveErr)
				}
				repo.outcome = nil
				if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), next, batch); err != nil {
					t.Fatal(err)
				}
			case "failed key deletion", "key outage unrelated issuance":
				if receiveErr != nil {
					t.Fatal(receiveErr)
				}
				pending, err := repo.ListGrantKeys(t.Context())
				if err != nil || !slices.Contains(pending, oldKey.ID) {
					t.Fatal("deletion failure lost retry intent", err)
				}
				if scenario == "key outage unrelated issuance" {
					other, otherBatch, _ := batchFor()
					otherBatch.CredentialIdentifier = "unrelated"
					if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), other, otherBatch); err != nil {
						t.Fatal("key outage blocked unrelated issuance", err)
					}
					pending, err = repo.ListGrantKeys(t.Context())
					if err != nil || !slices.Contains(pending, oldKey.ID) {
						t.Fatal("key outage lost intent", err)
					}
					if _, _, err := w.Issuances().BeginRefresh(t.Context(), next.Dataset(batch.CredentialIdentifier)); err != nil {
						t.Fatal("key outage blocked refresh", err)
					}
					if !bytes.Contains(logs.Bytes(), []byte(`"failures":1`)) || !bytes.Contains(logs.Bytes(), []byte(`"error":`)) {
						t.Fatal("deferred cleanup lost count/cause")
					}
					keys.Store = testkit.RequireType[unavailableGrantKeys](t, keys.Store).Store
				}
				restarted, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				before, err := repo.ListGrantKeys(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				deleteCalls := keys.deleteCalls
				if _, _, err := restarted.Issuances().BeginRefresh(t.Context(), initial.Dataset(initialBatch.CredentialIdentifier)); err != nil {
					t.Fatal(err)
				}
				after, err := repo.ListGrantKeys(t.Context())
				if err != nil || !reflect.DeepEqual(before, after) || keys.deleteCalls != deleteCalls {
					t.Fatal("refresh capture attempted cleanup", before, after, err)
				}
				if _, err := keys.Sign(t.Context(), oldKey.ID, oldKey.Algorithm, []byte("pending cleanup")); err != nil {
					t.Fatal("refresh capture deleted pending key", err)
				}
				cleanup, _, cleanupBatch := issuanceBatch(t, restarted, 1)
				cleanupBatch.CredentialIdentifier = "cleanup-trigger"
				if _, err := restarted.Issuances().ReceiveIssuedBatch(t.Context(), cleanup, cleanupBatch); err != nil {
					t.Fatal("receive did not retry cleanup", err)
				}
				after, err = repo.ListGrantKeys(t.Context())
				if err != nil || len(after) != 0 {
					t.Fatal("cleanup retry lost acknowledgement", after, err)
				}
			case "concurrent initial issuance":
				if !errors.Is(receiveErr, wallet.ErrConflict) {
					t.Fatal(receiveErr)
				}
				if _, err := keys.Sign(t.Context(), concurrentKey.ID, concurrentKey.Algorithm, []byte("winner")); err != nil {
					t.Fatal("concurrent winner key deleted", err)
				}
			default:
				if receiveErr != nil {
					t.Fatal(receiveErr)
				}
			}
			if _, err := keys.Sign(t.Context(), oldKey.ID, oldKey.Algorithm, []byte("retired")); !errors.Is(err, key.ErrInvalidated) {
				t.Fatal("replaced key survived", err)
			}
			if n := countDeleted(keys.deleted, oldKey.ID); n != 1 {
				t.Fatalf("replaced key deleted %d times", n)
			}
			if scenario != "concurrent initial issuance" {
				if _, err := keys.Sign(t.Context(), newKey.ID, newKey.Algorithm, []byte("current")); err != nil {
					t.Fatal("current key deleted", err)
				}
			}
		})
	}
}

func TestSharedGrantKeySurvivesUntilLastGrant(t *testing.T) {
	o, _, _ := testOptions(t)
	keys := &useCaseKeys{Store: o.Keys}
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
	keys.failDelete = keys.deleteCalls + 2
	if _, err := w.Credentials().Delete(t.Context(), events[1].ID); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatal("expected grant key deletion failure", err)
	}
	if _, err := w.Credentials().Delete(t.Context(), events[1].ID); err != nil {
		t.Fatal("delete retry", err)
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
	key.Store
	id string
}

func (s unavailableGrantKeys) Delete(ctx context.Context, ids ...string) error {
	if slices.Contains(ids, s.id) {
		return wallet.ErrUnavailable
	}
	return s.Store.Delete(ctx, ids...)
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
	for _, scenario := range []string{"membership", "identity", "no records", "mixed issuer"} {
		t.Run(scenario, func(t *testing.T) {
			o, _, _ := testOptions(t)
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
			switch scenario {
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
			if is, capture, err := w.Issuances().BeginRefresh(t.Context(), selected); !errors.Is(err, want) || !strings.Contains(err.Error(), map[string]string{"membership": "inconsistent refresh membership", "identity": "conflicting refresh issuance identity", "no records": "refresh member has no records", "mixed issuer": "mixed refresh issuers"}[scenario]) || is != nil || !reflect.DeepEqual(capture, wallet.RefreshGrant{}) {
				t.Fatalf("BeginRefresh = %v; want %v", err, want)
			}
		})
	}
}
