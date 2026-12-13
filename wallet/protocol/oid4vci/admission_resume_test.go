package oid4vci

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

type lostCommittedAdd struct {
	wallet.AdmissionRepository
	adds  int
	armed bool
}

func newLostCommittedAdd(t *testing.T, x *admittedFixture) *lostCommittedAdd {
	t.Helper()
	repo, ok := x.repo.(wallet.AdmissionRepository)
	if !ok {
		t.Fatal("fixture repository does not support admission")
	}
	return &lostCommittedAdd{AdmissionRepository: repo}
}

func (r *lostCommittedAdd) AddAdmitted(ctx context.Context, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, error) {
	r.adds++
	version, err := r.AdmissionRepository.AddAdmitted(ctx, ref, records, grant, id)
	if err != nil || !r.armed {
		return version, err
	}
	return 0, wallet.ErrUnavailable
}

func (r *lostCommittedAdd) LookupGrantMembers(ctx context.Context, dataset credential.DatasetID) (storage.Grant, []credential.Record, bool, error) {
	repo, ok := r.AdmissionRepository.(interface {
		LookupGrantMembers(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)
	})
	if !ok {
		return storage.Grant{}, nil, false, wallet.ErrConfig
	}
	return repo.LookupGrantMembers(ctx, dataset)
}

func TestAdmittedEntriesRecoverCommittedAdd(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry wallet.TargetEntry
		call  func(*Flow, context.Context) error
	}{
		{"request", wallet.EntryRequest, (*Flow).RequestCredentials},
		{"deferred", wallet.EntryDeferred, (*Flow).RequestDeferredCredential},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, checkpoint := range []string{"before call", "after committed Add", "expired"} {
				t.Run(checkpoint, func(t *testing.T) {
					var lossy *lostCommittedAdd
					x := newAdmittedFixture(t, func(x *admittedFixture) {
						lossy = newLostCommittedAdd(t, x)
						lossy.armed = true
						x.walletOptions.Repository = lossy
					})
					f := x.authorizedAdmitted()
					raw, err := f.Checkpoint()
					if err != nil {
						t.Fatal(err)
					}
					if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
						t.Fatalf("lost Add reply = %v", err)
					}
					child := f.issuance.ID()
					before, found, err := lossy.LookupAddReceipt(t.Context(), x.admission.Ref, child)
					if err != nil || !found || len(before.Credentials) != 1 {
						t.Fatalf("original receipt = %+v, %t, %v", before, found, err)
					}
					record, err := lossy.Get(t.Context(), before.Credentials[0])
					if err != nil {
						t.Fatal(err)
					}
					if checkpoint == "after committed Add" {
						raw, err = f.Checkpoint()
						if err != nil {
							t.Fatal(err)
						}
					}
					if checkpoint == "expired" {
						x.expire()
					}
					x.walletOptions.Now = func() time.Time { return record.Verification.At.Add(time.Second) }
					receiver := x.receiver(lossy)
					restored, err := x.restore(receiver, raw)
					if err != nil {
						t.Fatal(err)
					}
					effects, reads := x.effects.snapshot(), receiver.now.Load()
					err = tc.call(restored, t.Context())
					if checkpoint == "expired" {
						if !errors.Is(err, storage.ErrAdmissionExpired) {
							t.Fatalf("expired first End = %v", err)
						}
					} else if err != nil {
						t.Fatal(err)
					}
					r, err := lossy.ReserveTarget(t.Context(), wallet.TargetRequest{Ref: x.admission.Ref, FlowID: f.id, Entry: tc.entry})
					if err != nil {
						t.Fatal(err)
					}
					end, ended, err := lossy.LookupIssuanceEnd(t.Context(), child)
					if err != nil {
						t.Fatal(err)
					}
					if checkpoint == "expired" {
						if ended || r.Action != wallet.ActionSettle || r.Position != 0 {
							t.Fatalf("expired attempt changed End or target: %+v, %+v", end, r)
						}
					} else {
						if !ended || end.State != issuance.StateCompleted || r.Reason != wallet.ReasonPlanDone || r.Position != 1 {
							t.Fatalf("recovery End and target = %+v, %+v", end, r)
						}
						if err := tc.call(restored, t.Context()); err != nil {
							t.Fatalf("repeat recovery = %v", err)
						}
					}
					after, err := lossy.Get(t.Context(), before.Credentials[0])
					if err != nil || after.AddedVersion != record.AddedVersion || !after.Verification.At.Equal(record.Verification.At) ||
						lossy.adds != 1 || x.effects.snapshot() != effects || receiver.now.Load() != reads {
						t.Fatalf("recovery repeated work: records %+v -> %+v, Add calls %d, effects %v -> %v, error %v",
							record, after, lossy.adds, effects, x.effects.snapshot(), err)
					}
				})
			}
		})
	}
}

func TestAdmittedRequestResumesTheReservedChildFromPreCallCheckpoint(t *testing.T) {
	x := newAdmittedFixture(t)
	f := x.authorizedAdmitted()
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	reserved, err := f.beginChild(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := x.restore(x.receiver(x.repo), raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if restored.issuance.ID() != reserved.ID() || x.credentialCalls != 1 {
		t.Fatalf("resumed child %s, reserved %s, POSTs %d", restored.issuance.ID(), reserved.ID(), x.credentialCalls)
	}
}

func TestAdmittedDeferredEntryDoesNotActForSuccessor(t *testing.T) {
	x := newStateFixture(t, "deferred")
	x.token["authorization_details"] = []any{map[string]any{
		"type": "openid_credential", "credential_configuration_id": "degree",
		"credential_identifiers": []string{"a", "b"},
	}}
	f := admittedState(t, "deferred").save(t, x)
	first := f.issuance.ID()
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	x.deferred.now = f.NextAttemptAt()
	x.clock.Set(x.deferred.now)
	if err := f.RequestDeferredCredential(t.Context()); err != nil || f.targetIndex != 1 {
		t.Fatalf("first child: %v at %d", err, f.targetIndex)
	}
	if err := f.RequestCredentials(t.Context()); err != nil || f.issuance.ID() == first || f.issuance.State() != issuance.StateDeferred {
		t.Fatalf("second child's deferral: %v", err)
	}
	second := f.issuance.ID()
	x.deferred.now = f.NextAttemptAt()
	x.clock.Set(x.deferred.now)
	restored, err := x.restore(x.receiver(x.repo), raw)
	if err != nil {
		t.Fatal(err)
	}
	effects, polls := x.effects.snapshot(), x.deferred.polls
	if err := restored.RequestDeferredCredential(t.Context()); err != nil || restored.targetIndex != 1 {
		t.Fatalf("stale deferred entry: %v at %d", err, restored.targetIndex)
	}
	if got := x.effects.snapshot(); got != effects || x.deferred.polls != polls || x.stored() != 1 {
		t.Fatalf("stale entry acted on successor: effects %v -> %v, polls %d -> %d", effects, got, polls, x.deferred.polls)
	}
	resolution, err := x.wallet.Issuances().ReserveTarget(t.Context(), wallet.TargetRequest{Ref: x.admission.Ref, FlowID: f.id, Entry: wallet.EntryDeferred, Observed: wallet.TargetAt{Position: 1, Child: second}})
	if err != nil || resolution.Action != wallet.ActionPoll || resolution.Slot.Child.ID != second || resolution.Slot.Attempt != 1 {
		t.Fatalf("the successor's poll disposition changed: %+v, %v", resolution, err)
	}
}

func TestAdmittedRefreshRecoveryRetainsOriginalGrantAssociation(t *testing.T) {
	var lossy *lostCommittedAdd
	x := newAdmittedFixture(t, func(x *admittedFixture) {
		lossy = newLostCommittedAdd(t, x)
		x.walletOptions.Repository = lossy
	})
	dataset, admission := x.refreshAdmission()
	x.token["refresh_token"] = "rotated-refresh-secret"
	f, err := x.client.BeginRefreshAdmitted(t.Context(), admission.Ref)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	lossy.armed = true
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("lost refresh Add = %v", err)
	}
	child := f.issuance.ID()
	receipt, found, err := lossy.LookupAddReceipt(t.Context(), admission.Ref, child)
	if err != nil || !found || receipt.Dataset != dataset || receipt.GrantID != admission.GrantID || receipt.GrantVersion <= admission.GrantVersion {
		t.Fatalf("original refresh receipt = %+v, %t, %v", receipt, found, err)
	}
	grant, found, err := lossy.LookupGrant(t.Context(), dataset)
	if err != nil || !found || grant.Version != receipt.GrantVersion {
		t.Fatalf("original grant = %d, %t, %v", grant.Version, found, err)
	}
	current, err := lossy.PutGrant(t.Context(), storage.GrantUpdate{
		ID: grant.ID, Expect: grant.Version, ExpectDatasets: grant.Datasets, Value: []byte("a later grant"),
	})
	if err != nil || current <= receipt.GrantVersion {
		t.Fatalf("later grant version = %d, %v", current, err)
	}
	restored, err := x.restore(x.receiver(lossy), raw)
	if err != nil {
		t.Fatal(err)
	}
	effects, adds := x.effects.snapshot(), lossy.adds
	if err := restored.RequestDeferredCredential(t.Context()); err != nil {
		t.Fatal(err)
	}
	seen, found, err := lossy.LookupGrant(t.Context(), dataset)
	if err != nil || !found || seen.Version != current || !bytes.Equal(seen.Value, []byte("a later grant")) {
		t.Fatalf("recovery changed the live grant: version %d, present %t, %v", seen.Version, found, err)
	}
	if restored.stage != ended || restored.grantID != receipt.GrantID || restored.grantVersion != receipt.GrantVersion ||
		x.effects.snapshot() != effects || lossy.adds != adds {
		t.Fatalf("recovered grant: stage %d, ID %s, version %d, effects %v -> %v, Adds %d -> %d",
			restored.stage, restored.grantID, restored.grantVersion, effects, x.effects.snapshot(), adds, lossy.adds)
	}
}
