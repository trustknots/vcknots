package repotest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// allocated prepares an allocation of len(keys) holder keys and records keys as its batch.
func allocated(t *testing.T, repo storage.Repository, id, owner string, keys ...string) storage.KeyAllocation {
	t.Helper()
	return allocatedFor(t, repo, id, owner, key.UseCredentialBinding, keys...)
}

// allocatedFor prepares an allocation of len(keys) keys for use and records keys as its batch.
func allocatedFor(t *testing.T, repo storage.Repository, id, owner string, use key.Use, keys ...string) storage.KeyAllocation {
	t.Helper()
	a := storage.KeyAllocation{ID: key.AllocationID(id), Owner: owner, Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: len(keys), Use: use}}
	prepared, err := repo.BeginKeyAllocation(t.Context(), a)
	if err != nil || prepared.State != storage.KeyAllocationPending || prepared.Keys != nil {
		t.Fatalf("BeginKeyAllocation = %+v, %v; want a Pending allocation without keys", prepared, err)
	}
	recorded, err := repo.RecordAllocatedKeys(t.Context(), a.ID, keys)
	if err != nil || recorded.State != storage.KeyAllocationPending || !slices.Equal(recorded.Keys, keys) {
		t.Fatalf("RecordAllocatedKeys = %+v, %v", recorded, err)
	}
	return recorded
}

func allocationState(t *testing.T, repo storage.Repository, id string, want storage.KeyAllocationState) storage.KeyAllocation {
	t.Helper()
	a, ok, err := repo.LookupKeyAllocation(t.Context(), key.AllocationID(id))
	if err != nil || !ok || a.State != want {
		t.Fatalf("LookupKeyAllocation %s = %+v, %t, %v; want state %d", id, a, ok, err, want)
	}
	return a
}

func boundTo(t *testing.T, suffix, dataset string, keys ...string) []credential.Record {
	t.Helper()
	records := make([]credential.Record, len(keys))
	for n, k := range keys {
		records[n] = fixture(t, suffix+k)
		records[n].Dataset, records[n].BoundKey = credential.DatasetID(dataset), k
	}
	return records
}

func testKeyAllocations(t *testing.T, repo storage.Repository) {
	t.Helper()
	ctx := t.Context()
	t.Run("prepare is idempotent per owner and Spec", func(t *testing.T) {
		a := storage.KeyAllocation{ID: key.AllocationID(t.Name()), Owner: "owner", Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseDPoP}}
		for range 2 {
			got, err := repo.BeginKeyAllocation(ctx, a)
			if err != nil || got.ID != a.ID || got.Owner != a.Owner || !got.Spec.Equal(a.Spec) || got.State != storage.KeyAllocationPending {
				t.Fatalf("BeginKeyAllocation = %+v, %v", got, err)
			}
		}
		other, spec := a, a
		other.Owner = "another owner"
		spec.Spec.Count = 2
		for _, changed := range []storage.KeyAllocation{other, spec} {
			_, err := repo.BeginKeyAllocation(ctx, changed)
			assertError(t, err, storage.ErrConflict)
		}
		invalid := a
		invalid.Spec.Count = 0
		TestArgument(t, func() error { _, err := repo.BeginKeyAllocation(ctx, invalid); return err }())
		if _, ok, err := repo.LookupKeyAllocation(ctx, "absent"); ok || err != nil {
			t.Fatalf("LookupKeyAllocation of an absent allocation = %t, %v", ok, err)
		}
		_, err := repo.RecordAllocatedKeys(ctx, "absent", []string{"k"})
		assertError(t, err, storage.ErrNotFound)
	})

	t.Run("a batch is recorded once and owns its keys", func(t *testing.T) {
		name := t.Name()
		a := allocated(t, repo, name+"/a", "owner", name+"/k1", name+"/k2")
		again, err := repo.RecordAllocatedKeys(ctx, a.ID, a.Keys)
		if err != nil || !slices.Equal(again.Keys, a.Keys) {
			t.Fatalf("repeated RecordAllocatedKeys = %+v, %v", again, err)
		}
		_, err = repo.RecordAllocatedKeys(ctx, a.ID, []string{name + "/k1", name + "/k3"})
		assertError(t, err, storage.ErrConflict)
		TestArgument(t, func() error { _, err := repo.RecordAllocatedKeys(ctx, a.ID, a.Keys[:1]); return err }())

		bound := boundTo(t, "", name, name+"/legacy")
		add(t, repo, bound, storage.GrantWrite{})
		for _, foreign := range []string{name + "/k2", name + "/legacy"} {
			b := storage.KeyAllocation{ID: key.AllocationID(name + "/b" + foreign), Owner: "other", Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding}}
			if _, err := repo.BeginKeyAllocation(ctx, b); err != nil {
				t.Fatal(err)
			}
			_, err := repo.RecordAllocatedKeys(ctx, b.ID, []string{foreign})
			assertError(t, err, storage.ErrConflict)
			allocationState(t, repo, string(b.ID), storage.KeyAllocationPending)
		}
		owner, ok, err := repo.KeyAllocationOf(ctx, name+"/k2")
		if err != nil || !ok || owner.ID != a.ID {
			t.Fatalf("KeyAllocationOf = %+v, %t, %v; want %s", owner, ok, err, a.ID)
		}
		if _, ok, err := repo.KeyAllocationOf(ctx, name+"/legacy"); ok || err != nil {
			t.Fatalf("KeyAllocationOf a key no allocation recorded = %t, %v", ok, err)
		}
	})

	t.Run("adoption commits with the references it attaches", func(t *testing.T) {
		name := t.Name()
		rec, _ := terminalBatch(t, "")
		holder := allocated(t, repo, name+"/holder", storage.IssuanceKeyOwner(rec.ID), name+"/h1", name+"/h2")
		proof := allocatedFor(t, repo, name+"/proof", storage.FlowKeyOwner(name), key.UseDPoP, name+"/dpop")
		if _, err := repo.Add(ctx, nil, storage.GrantWrite{}, rec.ID); err != nil {
			t.Fatal(err)
		}
		allocationState(t, repo, string(holder.ID), storage.KeyAllocationPending)
		records := boundTo(t, "", name, name+"/h1", name+"/h2")
		// No grant exists at version 7, so this stale join stores the records alone.
		version, err := repo.Add(ctx, records, storage.GrantWrite{ID: name, KeyID: name + "/dpop", KeyFlow: name, Value: []byte("grant"), JoinVersion: 7}, rec.ID)
		if err != nil || version != 0 {
			t.Fatalf("stale join Add = %d, %v", version, err)
		}
		allocationState(t, repo, string(holder.ID), storage.KeyAllocationAdopted)
		allocationState(t, repo, string(proof.ID), storage.KeyAllocationPending)
		// A reply lost after the commit is answered by the recorded decision.
		got, err := repo.AbortKeyAllocation(ctx, holder.ID, storage.IssuanceKeyOwner(rec.ID))
		if !errors.Is(err, issuance.ErrTransition) || got.State != storage.KeyAllocationAdopted {
			t.Fatalf("AbortKeyAllocation after adoption = %+v, %v; want the adoption with ErrTransition", got, err)
		}
		_, err = repo.RecordAllocatedKeys(ctx, holder.ID, holder.Keys)
		assertError(t, err, issuance.ErrTransition)

		other := boundTo(t, "-grant", name+"/grant", name+"/h3")
		attached, err := repo.Add(ctx, other, storage.GrantWrite{ID: name, KeyID: name + "/dpop", KeyFlow: name, Value: []byte("grant")}, "")
		if err != nil || attached == 0 {
			t.Fatalf("grant Add = %d, %v", attached, err)
		}
		allocationState(t, repo, string(proof.ID), storage.KeyAllocationAdopted)
	})

	t.Run("abort is the owner's and fences the keys", func(t *testing.T) {
		name := t.Name()
		a := allocated(t, repo, name+"/a", "owner", name+"/k")
		_, err := repo.AbortKeyAllocation(ctx, a.ID, "another owner")
		assertError(t, err, storage.ErrConflict)
		for range 2 {
			got, err := repo.AbortKeyAllocation(ctx, a.ID, "owner")
			if err != nil || got.State != storage.KeyAllocationAborted || !slices.Equal(got.Keys, a.Keys) {
				t.Fatalf("AbortKeyAllocation = %+v, %v", got, err)
			}
		}
		_, err = repo.Add(ctx, boundTo(t, "", name, name+"/k"), storage.GrantWrite{}, "")
		assertError(t, err, storage.ErrConflict)
		_, err = repo.Add(ctx, boundTo(t, "-grant", name+"/grant", name+"/other"), storage.GrantWrite{ID: name, KeyID: name + "/k", Value: []byte("grant")}, "")
		assertError(t, err, storage.ErrConflict)
		_, err = repo.AbortKeyAllocation(ctx, "absent", "owner")
		assertError(t, err, storage.ErrNotFound)

		b := storage.KeyAllocation{ID: key.AllocationID(name + "/b"), Owner: "owner", Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseDPoP}}
		if _, err := repo.BeginKeyAllocation(ctx, b); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.AbortKeyAllocation(ctx, b.ID, "owner"); err != nil {
			t.Fatal(err)
		}
		_, err = repo.RecordAllocatedKeys(ctx, b.ID, []string{name + "/late"})
		assertError(t, err, issuance.ErrTransition)
	})

	t.Run("a member retires only after its last reference", func(t *testing.T) {
		name := t.Name()
		rec, _ := terminalBatch(t, "")
		a := allocated(t, repo, name+"/a", storage.IssuanceKeyOwner(rec.ID), name+"/k1", name+"/k2")
		records := boundTo(t, "", name, name+"/k1", name+"/k2")
		if _, err := repo.Add(ctx, records, storage.GrantWrite{}, rec.ID); err != nil {
			t.Fatal(err)
		}
		allocationState(t, repo, string(a.ID), storage.KeyAllocationAdopted)
		first := record(t, repo, records[0])
		if err := repo.RetireCredential(ctx, id(first), first.AddedVersion); err != nil {
			t.Fatal(err)
		}
		pending, err := repo.ListPendingKeyDeletions(ctx)
		if err != nil || !slices.Contains(pending, name+"/k1") || slices.Contains(pending, name+"/k2") {
			t.Fatalf("pending retirements = %v, %v; want only the first member", pending, err)
		}
		owner, ok, err := repo.KeyAllocationOf(ctx, name+"/k1")
		if err != nil || !ok || owner.ID != a.ID || owner.State != storage.KeyAllocationAdopted {
			t.Fatalf("KeyAllocationOf retired member = %+v, %t, %v", owner, ok, err)
		}
		if err := repo.AcknowledgeKeyDeletion(ctx, name+"/k1"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a terminal decision aborts only allocations it owns", func(t *testing.T) {
		name := t.Name()
		public, err := key.ParsePublicKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`))
		if err != nil {
			t.Fatal(err)
		}
		bound, err := issuance.Begin(issuance.ID(name), "https://issuer.example", nil, credential.Policy{})
		if err != nil {
			t.Fatal(err)
		}
		other, _ := terminalBatch(t, "-other")
		holder := allocated(t, repo, name+"/holder", storage.IssuanceKeyOwner(bound.ID()), name+"/h")
		foreign := allocated(t, repo, name+"/foreign", storage.IssuanceKeyOwner(other.ID), name+"/f")
		unrecorded := storage.KeyAllocation{ID: key.AllocationID(name + "/unrecorded"), Owner: storage.IssuanceKeyOwner(bound.ID()), Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding}}
		if _, err := repo.BeginKeyAllocation(ctx, unrecorded); err != nil {
			t.Fatal(err)
		}
		// The issuance names a key another issuance owns; the decision leaves it.
		if err := bound.BindKeys([]key.Ref{{ID: name + "/h", Algorithm: key.AlgorithmEdDSA, Public: public}, {ID: name + "/f", Algorithm: key.AlgorithmEdDSA, Public: public}}); err != nil {
			t.Fatal(err)
		}
		end, err := repo.PutIssuanceEnd(ctx, storage.IssuanceEndRequest{Record: bound.Record(), Mode: issuance.EndModeFail, HasCause: true})
		if err != nil || end.State != issuance.StateFailed || !slices.Equal(end.HolderKeys, []string{name + "/h"}) {
			t.Fatalf("PutIssuanceEnd = %+v, %v; want only the owned holder key", end, err)
		}
		allocationState(t, repo, string(holder.ID), storage.KeyAllocationAborted)
		// A lost Allocate reply leaves no recorded batch; its release is still owed.
		allocationState(t, repo, string(unrecorded.ID), storage.KeyAllocationAborted)
		allocationState(t, repo, string(foreign.ID), storage.KeyAllocationPending)
		releases(t, repo, []key.AllocationID{holder.ID, unrecorded.ID}, []key.AllocationID{foreign.ID})

		dpop := allocatedFor(t, repo, name+"/dpop", storage.FlowKeyOwner(name), key.UseDPoP, name+"/dpop")
		otherFlow := allocatedFor(t, repo, name+"/other-flow", storage.FlowKeyOwner(name+"/other"), key.UseDPoP, name+"/other-flow")
		later := allocatedFor(t, repo, name+"/later", storage.FlowKeyOwner(name), key.UseDPoP, name+"/later")
		rec2, _ := terminalBatch(t, "-candidate")
		end, err = repo.PutIssuanceEnd(ctx, storage.IssuanceEndRequest{Record: rec2, Mode: issuance.EndModeReconcile, HasCause: true, CandidateGrantKeys: []string{name + "/dpop", name + "/other-flow"}, CandidateKeyFlow: name})
		if err != nil || end.State != issuance.StateFailed || !slices.Equal(end.GrantKeys, []string{name + "/dpop"}) {
			t.Fatalf("PutIssuanceEnd with candidates = %+v, %v; want only the flow's key", end, err)
		}
		allocationState(t, repo, string(dpop.ID), storage.KeyAllocationAborted)
		allocationState(t, repo, string(otherFlow.ID), storage.KeyAllocationPending)

		// A request that names no flow authorizes no allocation; a key no
		// allocation records keeps the earlier ID-based path.
		rec3, _ := terminalBatch(t, "-legacy")
		end, err = repo.PutIssuanceEnd(ctx, storage.IssuanceEndRequest{Record: rec3, Mode: issuance.EndModeReconcile, HasCause: true, CandidateGrantKeys: []string{name + "/later", name + "/legacy"}})
		if err != nil || !slices.Equal(end.GrantKeys, []string{name + "/legacy"}) {
			t.Fatalf("PutIssuanceEnd without a flow = %+v, %v; want only the unallocated key", end, err)
		}
		allocationState(t, repo, string(later.ID), storage.KeyAllocationPending)
		releases(t, repo, []key.AllocationID{dpop.ID}, []key.AllocationID{otherFlow.ID, later.ID})
	})

	t.Run("an adopted key takes new references of its own use only", func(t *testing.T) {
		name := t.Name()
		rec, _ := terminalBatch(t, "")
		holder := allocated(t, repo, name+"/holder", storage.IssuanceKeyOwner(rec.ID), name+"/h")
		if _, err := repo.Add(ctx, boundTo(t, "", name, name+"/h"), storage.GrantWrite{}, rec.ID); err != nil {
			t.Fatal(err)
		}
		dpop := allocatedFor(t, repo, name+"/dpop", storage.FlowKeyOwner(name), key.UseDPoP, name+"/dpop")
		if _, err := repo.Add(ctx, boundTo(t, "-a", name+"/a", name+"/free-a"), storage.GrantWrite{ID: name + "/grant", KeyID: name + "/dpop", KeyFlow: name, Value: []byte("grant")}, ""); err != nil {
			t.Fatal(err)
		}
		allocationState(t, repo, string(dpop.ID), storage.KeyAllocationAdopted)
		// An adopted holder key cannot become a grant's DPoP key, whoever names it.
		_, err := repo.Add(ctx, boundTo(t, "-b", name+"/b", name+"/free-b"), storage.GrantWrite{ID: name + "/misused", KeyID: name + "/h", KeyFlow: name, Value: []byte("grant")}, "")
		assertError(t, err, storage.ErrConflict)
		allocationState(t, repo, string(holder.ID), storage.KeyAllocationAdopted)
		// A new grant of the same use may share the adopted DPoP key without the first owner's flow.
		if _, err := repo.Add(ctx, boundTo(t, "-c", name+"/c", name+"/free-c"), storage.GrantWrite{ID: name + "/shared", KeyID: name + "/dpop", Value: []byte("grant")}, ""); err != nil {
			t.Fatalf("grant sharing an adopted DPoP key: %v", err)
		}
	})

	t.Run("adoption binds the owner and use the write names", func(t *testing.T) {
		name := t.Name()
		rec, _ := terminalBatch(t, "")
		other, _ := terminalBatch(t, "-other")
		holder := allocated(t, repo, name+"/holder", storage.IssuanceKeyOwner(rec.ID), name+"/h")
		dpop := allocatedFor(t, repo, name+"/dpop", storage.FlowKeyOwner(name), key.UseDPoP, name+"/dpop")
		instance := allocatedFor(t, repo, name+"/instance", storage.FlowKeyOwner(name), key.UseClientInstance, name+"/instance")
		misused := allocatedFor(t, repo, name+"/misused", storage.IssuanceKeyOwner(rec.ID), key.UseDPoP, name+"/misused")
		before, err := repo.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		grant := func(slot, flow string) storage.GrantWrite {
			g := storage.GrantWrite{ID: name + "/grant", KeyFlow: flow, Value: []byte("grant")}
			if slot == "instance" {
				g.ClientInstanceKeyID = name + "/instance"
			} else {
				g.KeyID = name + "/" + slot
			}
			return g
		}
		for _, refused := range []struct {
			name    string
			records []credential.Record
			grant   storage.GrantWrite
			id      issuance.ID
		}{
			{"import", boundTo(t, "", name, name+"/h"), storage.GrantWrite{}, ""},
			{"another issuance", boundTo(t, "", name, name+"/h"), storage.GrantWrite{}, other.ID},
			{"holder slot for a DPoP key", boundTo(t, "", name, name+"/misused"), storage.GrantWrite{}, rec.ID},
			{"another flow", boundTo(t, "-grant", name+"/g", name+"/free1"), grant("dpop", name+"/other"), ""},
			{"no flow", boundTo(t, "-grant", name+"/g", name+"/free2"), grant("dpop", ""), ""},
			{"DPoP slot for an instance key", boundTo(t, "-grant", name+"/g", name+"/free3"), storage.GrantWrite{ID: name + "/grant", KeyID: name + "/instance", KeyFlow: name, Value: []byte("grant")}, ""},
			{"instance slot for a DPoP key", boundTo(t, "-grant", name+"/g", name+"/free4"), storage.GrantWrite{ID: name + "/grant", ClientInstanceKeyID: name + "/dpop", KeyFlow: name, Value: []byte("grant")}, ""},
		} {
			_, err := repo.Add(ctx, refused.records, refused.grant, refused.id)
			if !errors.Is(err, storage.ErrConflict) {
				t.Fatalf("%s: Add = %v; want ErrConflict", refused.name, err)
			}
			for _, a := range []storage.KeyAllocation{holder, dpop, instance, misused} {
				got := allocationState(t, repo, string(a.ID), storage.KeyAllocationPending)
				if !slices.Equal(got.Keys, a.Keys) {
					t.Fatalf("%s: refused Add changed %s", refused.name, a.ID)
				}
			}
			after, err := repo.List(ctx)
			if err != nil || len(after) != len(before) {
				t.Fatalf("%s: refused Add stored records: %d -> %d, %v", refused.name, len(before), len(after), err)
			}
		}
		if _, err := repo.Add(ctx, boundTo(t, "", name, name+"/h"), storage.GrantWrite{}, rec.ID); err != nil {
			t.Fatal(err)
		}
		g := grant("dpop", name)
		g.ClientInstanceKeyID = name + "/instance"
		if _, err := repo.Add(ctx, boundTo(t, "-grant", name+"/g", name+"/free5"), g, ""); err != nil {
			t.Fatal(err)
		}
		for _, a := range []storage.KeyAllocation{holder, dpop, instance} {
			allocationState(t, repo, string(a.ID), storage.KeyAllocationAdopted)
		}
		allocationState(t, repo, string(misused.ID), storage.KeyAllocationPending)
	})

	t.Run("one write adopts only when every reference holds", func(t *testing.T) {
		name := t.Name()
		rec, _ := terminalBatch(t, "")
		holder := allocated(t, repo, name+"/holder", storage.IssuanceKeyOwner(rec.ID), name+"/h1", name+"/h2")
		before, err := repo.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// The record's reference matches; the grant's reference to the same
		// allocation names another owner and use, so nothing is adopted or stored.
		_, err = repo.Add(ctx, boundTo(t, "", name, name+"/h1"), storage.GrantWrite{ID: name + "/grant", ClientInstanceKeyID: name + "/h2", KeyFlow: name, Value: []byte("grant")}, rec.ID)
		assertError(t, err, storage.ErrConflict)
		got := allocationState(t, repo, string(holder.ID), storage.KeyAllocationPending)
		if !slices.Equal(got.Keys, holder.Keys) {
			t.Fatalf("refused write changed the allocation: %+v", got)
		}
		after, err := repo.List(ctx)
		if err != nil || len(after) != len(before) {
			t.Fatalf("refused write stored records: %d -> %d, %v", len(before), len(after), err)
		}
		if _, ok, err := repo.LookupGrant(ctx, credential.DatasetID(name)); ok || err != nil {
			t.Fatalf("refused write stored a grant: %t, %v", ok, err)
		}
		if _, err := repo.Add(ctx, boundTo(t, "", name, name+"/h1", name+"/h2"), storage.GrantWrite{}, rec.ID); err != nil {
			t.Fatal(err)
		}
		allocationState(t, repo, string(holder.ID), storage.KeyAllocationAdopted)
	})

	t.Run("an abort awaits one acknowledged release", func(t *testing.T) {
		name := t.Name()
		a := allocated(t, repo, name+"/a", "owner", name+"/k")
		pending := allocated(t, repo, name+"/pending", "owner", name+"/p")
		_, err := repo.AcknowledgeKeyRelease(ctx, a.ID)
		assertError(t, err, issuance.ErrTransition)
		_, err = repo.AcknowledgeKeyRelease(ctx, "absent")
		assertError(t, err, storage.ErrNotFound)
		if _, err := repo.AbortKeyAllocation(ctx, a.ID, "owner"); err != nil {
			t.Fatal(err)
		}
		releases(t, repo, []key.AllocationID{a.ID}, []key.AllocationID{pending.ID})
		for range 2 {
			// A lost acknowledgement is retried with the same ID.
			got, err := repo.AcknowledgeKeyRelease(ctx, a.ID)
			if err != nil || got.State != storage.KeyAllocationReleased || !slices.Equal(got.Keys, a.Keys) {
				t.Fatalf("AcknowledgeKeyRelease = %+v, %v", got, err)
			}
		}
		releases(t, repo, nil, []key.AllocationID{a.ID, pending.ID})
		if got, err := repo.AbortKeyAllocation(ctx, a.ID, "owner"); err != nil || got.State != storage.KeyAllocationReleased {
			t.Fatalf("AbortKeyAllocation after release = %+v, %v", got, err)
		}
		_, err = repo.RecordAllocatedKeys(ctx, a.ID, a.Keys)
		assertError(t, err, issuance.ErrTransition)
		_, err = repo.Add(ctx, boundTo(t, "", name, name+"/k"), storage.GrantWrite{}, "")
		assertError(t, err, storage.ErrConflict)
		allocationState(t, repo, string(pending.ID), storage.KeyAllocationPending)
	})

	t.Run("key references include pending deletion", func(t *testing.T) {
		name := t.Name()
		if referenced, err := repo.KeyReferenced(ctx, name+"/unknown"); err != nil || referenced {
			t.Fatalf("KeyReferenced of an unknown key = %t, %v", referenced, err)
		}
		records := boundTo(t, "", name, name+"/k")
		add(t, repo, records, storage.GrantWrite{})
		if referenced, err := repo.KeyReferenced(ctx, name+"/k"); err != nil || !referenced {
			t.Fatalf("KeyReferenced of a bound key = %t, %v", referenced, err)
		}
		stored := record(t, repo, records[0])
		if err := repo.RetireCredential(ctx, id(stored), stored.AddedVersion); err != nil {
			t.Fatal(err)
		}
		if referenced, err := repo.KeyReferenced(ctx, name+"/k"); err != nil || !referenced {
			t.Fatalf("KeyReferenced of a key awaiting deletion = %t, %v", referenced, err)
		}
		if err := repo.AcknowledgeKeyDeletion(ctx, name+"/k"); err != nil {
			t.Fatal(err)
		}
		if referenced, err := repo.KeyReferenced(ctx, name+"/k"); err != nil || referenced {
			t.Fatalf("KeyReferenced after deletion = %t, %v", referenced, err)
		}
	})

	t.Run("an unallocated key retires by one recorded decision", func(t *testing.T) { testUnallocatedKeyRetirement(t, repo) })
}

// testUnallocatedKeyRetirement checks the one write that queues a key no
// allocation records, which alone authorizes deleting it.
func testUnallocatedKeyRetirement(t *testing.T, repo storage.Repository) {
	t.Helper()
	ctx := t.Context()
	listed := func(t *testing.T, k string) bool {
		t.Helper()
		ids, err := repo.ListPendingKeyDeletions(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(ids, k)
	}
	refused := func(t *testing.T, k string) {
		t.Helper()
		before := listed(t, k)
		assertError(t, repo.RetireUnallocatedKey(ctx, k), storage.ErrConflict)
		if listed(t, k) != before {
			t.Fatalf("a refused retirement changed the queue for %s", k)
		}
	}

	t.Run("the decision fences the key until its acknowledgement", func(t *testing.T) {
		name := t.Name()
		k := name + "/k"
		for range 2 {
			if err := repo.RetireUnallocatedKey(ctx, k); err != nil {
				t.Fatal(err)
			}
			if !listed(t, k) {
				t.Fatalf("ListPendingKeyDeletions omits the retired key %s", k)
			}
		}
		_, err := repo.Add(ctx, boundTo(t, "", name+"/holder", k), storage.GrantWrite{}, "")
		assertError(t, err, storage.ErrConflict)
		for n, grant := range []storage.GrantWrite{
			{ID: name + "/dpop", KeyID: k, Value: []byte("grant")},
			{ID: name + "/client", ClientInstanceKeyID: k, Value: []byte("grant")},
		} {
			_, err := repo.Add(ctx, []credential.Record{fixture(t, fmt.Sprint(n))}, grant, "")
			assertError(t, err, storage.ErrConflict)
		}
		a := storage.KeyAllocation{ID: key.AllocationID(name + "/a"), Owner: name, Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseDPoP}}
		if _, err := repo.BeginKeyAllocation(ctx, a); err != nil {
			t.Fatal(err)
		}
		_, err = repo.RecordAllocatedKeys(ctx, a.ID, []string{k})
		assertError(t, err, storage.ErrConflict)
		if got := allocationState(t, repo, string(a.ID), storage.KeyAllocationPending); got.Keys != nil {
			t.Fatalf("RecordAllocatedKeys recorded a retired key: %+v", got)
		}
		if err := repo.AcknowledgeKeyDeletion(ctx, k); err != nil {
			t.Fatal(err)
		}
		if listed(t, k) {
			t.Fatalf("ListPendingKeyDeletions still lists the acknowledged key %s", k)
		}
	})

	t.Run("a referenced, allocated or terminal key is refused unchanged", func(t *testing.T) {
		name := t.Name()
		bound := name + "/bound"
		add(t, repo, boundTo(t, "", name+"/holder", bound), storage.GrantWrite{})
		refused(t, bound)
		for n, grant := range []storage.GrantWrite{
			{ID: name + "/dpop", KeyID: name + "/dpop/k", Value: []byte("grant")},
			{ID: name + "/client", ClientInstanceKeyID: name + "/client/k", Value: []byte("grant")},
		} {
			records := []credential.Record{fixture(t, fmt.Sprint(n))}
			records[0].Dataset = credential.DatasetID(grant.ID)
			add(t, repo, records, grant)
			refused(t, grant.KeyID+grant.ClientInstanceKeyID)
		}
		pending := allocated(t, repo, name+"/pending", name, name+"/pending/k")
		refused(t, pending.Keys[0])
		allocationState(t, repo, string(pending.ID), storage.KeyAllocationPending)
		aborted := allocated(t, repo, name+"/aborted", name, name+"/aborted/k")
		if _, err := repo.AbortKeyAllocation(ctx, aborted.ID, name); err != nil {
			t.Fatal(err)
		}
		refused(t, aborted.Keys[0])
		allocationState(t, repo, string(aborted.ID), storage.KeyAllocationAborted)

		rec, _, err := namedIssuance(name, "/candidate-end")
		if err != nil {
			t.Fatal(err)
		}
		candidate := name + "/terminal-candidate"
		end, err := repo.PutIssuanceEnd(ctx, storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeReconcile, HasCause: true, CandidateGrantKeys: []string{candidate}})
		if err != nil || !slices.Contains(end.GrantKeys, candidate) {
			t.Fatalf("PutIssuanceEnd = %+v, %v; want candidate %s pending", end, err, candidate)
		}
		refused(t, candidate)

		// After the acknowledgement the decision keeps the key as history:
		// the refusal leaves the decision complete and the queue clear.
		if err := repo.AcknowledgeKeyDeletion(ctx, candidate); err != nil {
			t.Fatal(err)
		}
		before, _, err := repo.LookupIssuanceEnd(ctx, rec.ID)
		if err != nil || len(before.GrantKeys) != 0 {
			t.Fatalf("LookupIssuanceEnd after acknowledgement = %+v, %v; want no pending key", before, err)
		}
		for range 2 {
			refused(t, candidate)
			after, _, err := repo.LookupIssuanceEnd(ctx, rec.ID)
			if err != nil || len(after.GrantKeys) != 0 || len(after.HolderKeys) != 0 {
				t.Fatalf("LookupIssuanceEnd after a refused retirement = %+v, %v; want no pending key", after, err)
			}
			if listed(t, candidate) {
				t.Fatalf("a refused retirement queued %s", candidate)
			}
		}
	})

	t.Run("arguments", func(t *testing.T) {
		TestArgument(t, repo.RetireUnallocatedKey(ctx, ""))
	})
}

// UnallocatedKeyRetirementOracle returns a Rapid state machine that
// interleaves decide, the decision that authorizes deleting a key no
// allocation records, with the writes that reference, queue or acknowledge
// that key: Add of a holder or grant reference, RecordAllocatedKeys,
// PutIssuanceEnd with the key as a candidate, DeleteGrant and
// AcknowledgeKeyDeletion. After decide succeeds the machine may delete the key, and
// from then until its acknowledgement no stored record, grant or allocation
// may hold it. open returns the Repository for one run: a fresh one, or a
// shared one, since each run uses its own names.
func UnallocatedKeyRetirementOracle(open func(*rapid.T) storage.Repository, decide func(storage.Repository, context.Context, string) error) func(*rapid.T) {
	var runs atomic.Uint64
	return func(rt *rapid.T) {
		ctx := rt.Context()
		repo := open(rt)
		prefix := fmt.Sprintf("retirement-oracle/%d", runs.Add(1))
		generation, writes := 0, 0
		var ended []issuance.ID
		k := func() string { return fmt.Sprintf("%s/k%d", prefix, generation) }
		// authorized is true once decide accepted the current key; deleted once
		// the machine deleted it on that authority.
		authorized, deleted := false, false
		var datasets []credential.DatasetID
		var bound []credential.ID
		fresh := func() credential.Record {
			writes++
			record, err := namedFixture(fmt.Sprintf("%s/w%d", prefix, writes), "")
			if err != nil {
				rt.Fatal(err)
			}
			return record
		}
		holds := func() bool {
			for _, rid := range bound {
				r, err := repo.Get(ctx, rid)
				if err == nil && r.BoundKey == k() {
					return true
				}
				if err != nil && !errors.Is(err, storage.ErrNotFound) {
					rt.Fatal(err)
				}
			}
			for _, d := range datasets {
				grant, ok, err := repo.LookupGrant(ctx, d)
				if err != nil {
					rt.Fatal(err)
				}
				if ok && (grant.KeyID == k() || grant.ClientInstanceKeyID == k()) {
					return true
				}
			}
			_, allocated, err := repo.KeyAllocationOf(ctx, k())
			if err != nil {
				rt.Fatal(err)
			}
			return allocated
		}
		// lookups observes every terminal decision the machine made.
		lookups := func() []storage.IssuanceEnd {
			out := make([]storage.IssuanceEnd, len(ended))
			for n, id := range ended {
				end, ok, err := repo.LookupIssuanceEnd(ctx, id)
				if err != nil || !ok {
					rt.Fatalf("LookupIssuanceEnd %s = %t, %v", id, ok, err)
				}
				out[n] = end
			}
			return out
		}
		queued := func() bool {
			ids, err := repo.ListPendingKeyDeletions(ctx)
			if err != nil {
				rt.Fatal(err)
			}
			return slices.Contains(ids, k())
		}
		rt.Repeat(map[string]func(*rapid.T){
			"decide": func(rt *rapid.T) {
				before := lookups()
				err := decide(repo, ctx, k())
				if err == nil {
					authorized = true
				} else if !errors.Is(err, storage.ErrConflict) {
					rt.Fatalf("decide = %v", err)
				}
				if after := lookups(); !slices.EqualFunc(before, after, equalEnd) {
					rt.Fatalf("decide changed terminal decisions from %+v to %+v", before, after)
				}
				// A repeat with the same key gives the same answer.
				if again := decide(repo, ctx, k()); (again == nil) != (err == nil) {
					rt.Fatalf("decide repeated = %v; first %v", again, err)
				}
			},
			"delete the authorized key": func(rt *rapid.T) {
				if !authorized {
					rt.Skip("not authorized")
				}
				deleted = true
			},
			"add a holder reference": func(rt *rapid.T) {
				record := fresh()
				record.BoundKey = k()
				_, err := repo.Add(ctx, []credential.Record{record}, storage.GrantWrite{}, "")
				switch {
				case err == nil:
					bound = append(bound, id(record))
				case !errors.Is(err, storage.ErrConflict) && !errors.Is(err, issuance.ErrBoundKey):
					rt.Fatalf("Add of a holder reference = %v", err)
				}
			},
			"add a grant reference": func(rt *rapid.T) {
				record := fresh()
				grant := storage.GrantWrite{ID: string(record.Dataset), Value: []byte("grant")}
				if rapid.Bool().Draw(rt, "client instance") {
					grant.ClientInstanceKeyID = k()
				} else {
					grant.KeyID = k()
				}
				_, err := repo.Add(ctx, []credential.Record{record}, grant, "")
				switch {
				case err == nil:
					datasets = append(datasets, record.Dataset)
				case !errors.Is(err, storage.ErrConflict):
					rt.Fatalf("Add of a grant reference = %v", err)
				}
			},
			"record an allocation of the key": func(rt *rapid.T) {
				writes++
				id := key.AllocationID(fmt.Sprintf("%s/a%d", prefix, writes))
				if _, err := repo.BeginKeyAllocation(ctx, storage.KeyAllocation{ID: id, Owner: prefix, Spec: key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseDPoP}}); err != nil {
					rt.Fatal(err)
				}
				if _, err := repo.RecordAllocatedKeys(ctx, id, []string{k()}); err != nil && !errors.Is(err, storage.ErrConflict) {
					rt.Fatalf("RecordAllocatedKeys = %v", err)
				}
			},
			"delete a grant": func(rt *rapid.T) {
				if len(datasets) == 0 {
					rt.Skip("no grant")
				}
				d := rapid.SampledFrom(datasets).Draw(rt, "dataset")
				grant, ok, err := repo.LookupGrant(ctx, d)
				if err != nil {
					rt.Fatal(err)
				}
				if ok {
					if err := repo.DeleteGrant(ctx, d, grant.Version); err != nil {
						rt.Fatal(err)
					}
				}
			},
			"end an issuance with the key as a candidate": func(rt *rapid.T) {
				rec, _, err := namedIssuance(prefix, fmt.Sprintf("/i%d", len(ended)))
				if err != nil {
					rt.Fatal(err)
				}
				if _, err := repo.PutIssuanceEnd(ctx, storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeReconcile, HasCause: true, CandidateGrantKeys: []string{k()}}); err != nil {
					rt.Fatal(err)
				}
				ended = append(ended, rec.ID)
			},
			"acknowledge": func(rt *rapid.T) {
				wasQueued, held := queued(), holds()
				err := repo.AcknowledgeKeyDeletion(ctx, k())
				switch {
				case wasQueued && held:
					if !errors.Is(err, storage.ErrConflict) {
						rt.Fatalf("AcknowledgeKeyDeletion of a held key = %v; want ErrConflict", err)
					}
				case err != nil:
					rt.Fatalf("AcknowledgeKeyDeletion = %v", err)
				case wasQueued:
					// The acknowledgement ends the fence. The machine may keep the
					// key, whose terminal history then stays, or move to a new one.
					authorized, deleted = false, false
					if rapid.Bool().Draw(rt, "new key") {
						generation++
					}
				}
			},
			"": func(rt *rapid.T) {
				if deleted && holds() {
					rt.Fatalf("a record, grant or allocation holds the deleted key %s", k())
				}
			},
		})
	}
}

func equalEnd(a, b storage.IssuanceEnd) bool {
	return a.ID == b.ID && a.State == b.State && slices.Equal(a.HolderKeys, b.HolderKeys) && slices.Equal(a.GrantKeys, b.GrantKeys)
}

// releases checks that ListKeyReleases lists every listed ID and none of unlisted.
func releases(t *testing.T, repo storage.Repository, listed, unlisted []key.AllocationID) {
	t.Helper()
	ids, err := repo.ListKeyReleases(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range listed {
		if !slices.Contains(ids, id) {
			t.Fatalf("ListKeyReleases = %v; want %s", ids, id)
		}
	}
	for _, id := range unlisted {
		if slices.Contains(ids, id) {
			t.Fatalf("ListKeyReleases = %v; want no %s", ids, id)
		}
	}
}
