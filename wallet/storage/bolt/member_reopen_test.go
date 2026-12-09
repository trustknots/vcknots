//go:build !wasip1

package bolt

import (
	"errors"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet/storage/bolt/maintenance"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
)

func members(t *testing.T, r *Repository) repository.Members {
	t.Helper()
	var m repository.Members
	if err := r.view(t.Context(), func(s repository.State) { m = s.Members }); err != nil {
		t.Fatal(err)
	}
	return m
}

func stored(t *testing.T, r *Repository) repository.State {
	t.Helper()
	var state repository.State
	if err := r.view(t.Context(), func(s repository.State) { state = s }); err != nil {
		t.Fatal(err)
	}
	return state
}

// refusedUnchanged runs write on a freshly opened Repository and checks that
// it is refused with ErrConflict and leaves the file byte for byte.
func refusedUnchanged(t *testing.T, path, name string, write func(*Repository) error) {
	t.Helper()
	before := fileHash(t, path)
	r := openMembers(t, path)
	err := write(r)
	closeMembers(t, r)
	if !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("%s = %v; want ErrConflict", name, err)
	}
	if fileHash(t, path) != before {
		t.Fatalf("%s changed the file", name)
	}
}

// TestMemberFactsDecideAcrossReopen opens the file again for each step, as a
// restarted process would, and checks every attachment decision, both
// acknowledgment outcomes and that an untracked file gains no history.
func TestMemberFactsDecideAcrossReopen(t *testing.T) {
	for _, tracked := range []bool{true, false} {
		name := "untracked"
		if tracked {
			name = "tracked"
		}
		t.Run(name, func(t *testing.T) {
			path := memberFile(t, tracked)
			ctx := t.Context()

			// A second Dataset joins the live shared grant: d0 is live by reference.
			r := openMembers(t, path)
			grant, _, err := r.LookupGrant(ctx, "ds1")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.Add(ctx, []credential.Record{rec("two", "ds2", "")}, storage.GrantWrite{ID: "g", KeyID: "d0", Value: []byte("token"), JoinVersion: grant.Version}, ""); err != nil {
				t.Fatalf("join of the live grant = %v", err)
			}
			// A Prepare replay neither adds nor removes history.
			if _, err := r.BeginKeyAllocation(ctx, dpopAllocation); err != nil {
				t.Fatal(err)
			}
			if got := members(t, r).Histories["d"]; got != tracked {
				t.Fatalf("history after a Prepare replay = %t; want %t", got, tracked)
			}
			closeMembers(t, r)

			// The never-attached sibling d1 takes a reference only with complete history.
			sibling := func(r *Repository) error {
				_, err := r.Add(ctx, []credential.Record{rec("three", "ds3", "")}, storage.GrantWrite{ID: "g3", KeyID: "d1", Value: []byte("token")}, "")
				return err
			}
			if tracked {
				r = openMembers(t, path)
				if err := sibling(r); err != nil {
					t.Fatalf("tracked sibling = %v", err)
				}
				closeMembers(t, r)
			} else {
				refusedUnchanged(t, path, "untracked sibling", sibling)
			}

			// Retiring both Datasets queues d0 and records its pending fact.
			r = openMembers(t, path)
			for _, raw := range []string{"one", "two"} {
				id := repository.ID([]byte(raw))
				stored, err := r.Get(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				if err := r.RetireCredential(ctx, id, stored.AddedVersion); err != nil {
					t.Fatal(err)
				}
			}
			closeMembers(t, r)
			r = openMembers(t, path)
			if fact := members(t, r).Retirements["d0"]; fact != (repository.MemberRetirement{Allocation: "d", Phase: repository.MemberPending}) {
				t.Fatalf("d0 fact after reopen = %+v; want pending", fact)
			}
			closeMembers(t, r)
			attach := func(r *Repository) error {
				_, err := r.Add(ctx, []credential.Record{rec("four", "ds4", "")}, storage.GrantWrite{ID: "g4", KeyID: "d0", Value: []byte("token")}, "")
				return err
			}
			refusedUnchanged(t, path, "pending member", attach)

			// The acknowledgment commits; a repeat after a lost reply changes nothing.
			r = openMembers(t, path)
			if err := r.AcknowledgeKeyDeletion(ctx, "d0"); err != nil {
				t.Fatal(err)
			}
			closeMembers(t, r)
			r = openMembers(t, path)
			before := stored(t, r)
			if err := r.AcknowledgeKeyDeletion(ctx, "d0"); err != nil {
				t.Fatalf("repeated acknowledgment = %v", err)
			}
			// bbolt commits even an unchanged decision, so compare the stored state, not the bytes.
			if after := stored(t, r); !reflect.DeepEqual(after, before) {
				t.Fatalf("repeated acknowledgment changed %+v to %+v", before, after)
			}
			got := members(t, r)
			closeMembers(t, r)
			if got.Retirements["d0"].Phase != repository.MemberAcknowledged || got.Histories["d"] != tracked {
				t.Fatalf("members = %+v; want d0 acknowledged and history %t", got, tracked)
			}
			refusedUnchanged(t, path, "acknowledged member", attach)

			// The allocation answer keeps every member in order.
			r = openMembers(t, path)
			a, ok, err := r.LookupKeyAllocation(ctx, "d")
			closeMembers(t, r)
			if err != nil || !ok || a.State != storage.KeyAllocationAdopted || len(a.Keys) != 2 || a.Keys[0] != "d0" || a.Keys[1] != "d1" {
				t.Fatalf("LookupKeyAllocation = %+v, %t, %v", a, ok, err)
			}
			if err := maintenance.Verify(path); err != nil {
				t.Fatal(err)
			}
		})
	}
}
