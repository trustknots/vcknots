package repotest

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// PendingRepository is a Repository that also lists the issuances whose
// terminal decision still has key work.
type PendingRepository interface {
	storage.Repository
	// ListPendingIssuanceEnds lists, once each in byte order, the issuances
	// whose LookupIssuanceEnd has holder or grant keys, from one snapshot.
	ListPendingIssuanceEnds(context.Context) ([]issuance.ID, error)
}

// TestPendingIssuanceEnds checks the listing against LookupIssuanceEnd and
// both acknowledgments. Other tests may share repo, so each case checks only
// the issuances it creates, and the whole listing only for its order.
func TestPendingIssuanceEnds(t *testing.T, repo PendingRepository) {
	t.Helper()
	ctx := t.Context()
	listed := func(t *testing.T, id issuance.ID) bool {
		t.Helper()
		ids, err := repo.ListPendingIssuanceEnds(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != len(ids) {
			t.Fatalf("ListPendingIssuanceEnds = %q; want strictly ascending", ids)
		}
		end, ok, err := repo.LookupIssuanceEnd(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		pending := ok && len(end.HolderKeys)+len(end.GrantKeys) > 0
		if pending != slices.Contains(ids, id) {
			t.Fatalf("issuance %q listed = %t; LookupIssuanceEnd = %+v, %t", id, !pending, end, ok)
		}
		return pending
	}
	t.Run("holder work outside the shared queue", func(t *testing.T) {
		begun, err := issuance.Begin(issuance.ID(t.Name()), "https://issuer.example", nil, credential.Policy{})
		if err != nil {
			t.Fatal(err)
		}
		holders := []string{t.Name() + "-holder-a", t.Name() + "-holder-b"}
		public := holderKey(t, 2)
		if err := begun.BindKeys([]key.Ref{{ID: holders[0], Algorithm: key.AlgorithmEdDSA, Public: *public}, {ID: holders[1], Algorithm: key.AlgorithmEdDSA, Public: *public}}); err != nil {
			t.Fatal(err)
		}
		rec := begun.Record()
		if listed(t, rec.ID) {
			t.Fatal("an issuance without a decision is listed")
		}
		end, err := repo.PutIssuanceEnd(ctx, storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true})
		if err != nil || !slices.Equal(end.HolderKeys, holders) {
			t.Fatalf("PutIssuanceEnd = %+v, %v; want holders %q", end, err, holders)
		}
		for _, k := range holders {
			assertKeyQueued(t, repo, k, false)
		}
		if !listed(t, rec.ID) {
			t.Fatal("end-only holder work is not listed")
		}
		before, err := repo.ListPendingIssuanceEnds(ctx)
		if err != nil {
			t.Fatal(err)
		}
		again, err := repo.ListPendingIssuanceEnds(ctx)
		if err != nil || !slices.Equal(before, again) {
			t.Fatalf("listing changed on repeat: %q then %q, %v", before, again, err)
		}
		if err := repo.AcknowledgeIssuanceKeyDeletions(ctx, storage.IssuanceKeyDeletions{ID: rec.ID, HolderKeys: holders[:1]}); err != nil {
			t.Fatal(err)
		}
		if !listed(t, rec.ID) {
			t.Fatal("partly acknowledged end is not listed")
		}
		if err := repo.AcknowledgeIssuanceKeyDeletions(ctx, storage.IssuanceKeyDeletions{ID: rec.ID, HolderKeys: holders[1:]}); err != nil {
			t.Fatal(err)
		}
		if listed(t, rec.ID) {
			t.Fatal("acknowledged end is listed")
		}
	})
	for _, shared := range []bool{false, true} {
		name := "grant work cleared by the end's acknowledgment"
		if shared {
			name = "grant work cleared by the shared acknowledgment"
		}
		t.Run(name, func(t *testing.T) {
			rec, records := terminalBatch(t, "")
			grantKeys := []string{string(rec.ID) + "-client", string(rec.ID) + "-dpop"}
			if _, err := repo.Add(ctx, records, storage.GrantWrite{ID: string(rec.ID), KeyID: grantKeys[1], ClientInstanceKeyID: grantKeys[0], Value: []byte("opaque")}, rec.ID); err != nil {
				t.Fatal(err)
			}
			end, err := repo.PutIssuanceEnd(ctx, storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true})
			if err != nil || len(end.HolderKeys) != 0 || !slices.Equal(end.GrantKeys, grantKeys) {
				t.Fatalf("PutIssuanceEnd = %+v, %v; want only grant keys %q", end, err, grantKeys)
			}
			if !listed(t, rec.ID) {
				t.Fatal("grant-only work is not listed")
			}
			for _, k := range grantKeys {
				if shared {
					err = repo.AcknowledgeKeyDeletion(ctx, k)
				} else {
					err = repo.AcknowledgeIssuanceKeyDeletions(ctx, storage.IssuanceKeyDeletions{ID: rec.ID, GrantKeys: []string{k}})
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if listed(t, rec.ID) {
				t.Fatal("an end listed by its historical grant IDs")
			}
			replay, err := repo.PutIssuanceEnd(ctx, storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true})
			if !errors.Is(err, issuance.ErrTransition) || replay.State != issuance.StateFailed || len(replay.GrantKeys) != 0 {
				t.Fatalf("clean replay = %+v, %v; want the stored failure and ErrTransition", replay, err)
			}
		})
	}
	t.Run("a key another Dataset's grant references is not work", func(t *testing.T) {
		rec, records := terminalBatch(t, "")
		shared := string(rec.ID) + "-shared"
		version, err := repo.Add(ctx, records, storage.GrantWrite{ID: shared, KeyID: shared, Value: []byte("opaque")}, rec.ID)
		if err != nil {
			t.Fatal(err)
		}
		sibling := fixture(t, "sibling")
		sibling.Dataset = credential.DatasetID(string(rec.ID) + "-sibling")
		if _, err := repo.Add(ctx, []credential.Record{sibling}, storage.GrantWrite{ID: shared, KeyID: shared, Value: []byte("ignored"), JoinVersion: version}, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.PutIssuanceEnd(ctx, storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true}); err != nil {
			t.Fatal(err)
		}
		if listed(t, rec.ID) {
			t.Fatal("a referenced key made its end pending")
		}
	})
	t.Run("a completed issuance has no key work", func(t *testing.T) {
		rec, records := terminalBatch(t, "")
		if _, err := repo.Add(ctx, records, storage.GrantWrite{}, rec.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.PutIssuanceEnd(ctx, storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeReconcile}); err != nil {
			t.Fatal(err)
		}
		if listed(t, rec.ID) {
			t.Fatal("a completed end is listed")
		}
	})
	t.Run("a cancelled listing supplies no IDs", func(t *testing.T) {
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		ids, err := repo.ListPendingIssuanceEnds(stopped)
		if ids != nil {
			t.Fatalf("cancelled listing = %q", ids)
		}
		assertError(t, err, porterr.ErrUnavailable)
		assertError(t, err, context.Canceled)
	})
}
