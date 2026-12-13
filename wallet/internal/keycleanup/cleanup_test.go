package keycleanup_test

import (
	"context"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

func abortedBatch(t *testing.T) (*mem.Repository, storage.KeyAllocation) {
	t.Helper()
	repo := mem.New()
	allocation := storage.KeyAllocation{
		ID: "batch", Owner: "owner",
		Spec: key.Spec{Algorithm: key.AlgorithmES256, Use: key.UseCredentialBinding, Count: 2},
	}
	if _, err := repo.BeginKeyAllocation(t.Context(), allocation); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.RecordAllocatedKeys(t.Context(), allocation.ID, []string{"first", "second"}); err != nil {
		t.Fatal(err)
	}
	aborted, err := repo.AbortKeyAllocation(t.Context(), allocation.ID, allocation.Owner)
	if err != nil {
		t.Fatal(err)
	}
	return repo, aborted
}

type cleanupKeys struct {
	keycleanup.Keys
	release func(context.Context, key.AllocationID) error
	deletes []string
}

func (k *cleanupKeys) Release(ctx context.Context, id key.AllocationID) error {
	return k.release(ctx, id)
}

func (k *cleanupKeys) Delete(_ context.Context, ids ...string) error {
	k.deletes = append(k.deletes, ids...)
	return nil
}

type observedRepository struct {
	*mem.Repository
	beforeReserve func()
	beforeAck     func()
	lookupErr     error
}

func (r observedRepository) LookupKeyAllocation(ctx context.Context, id key.AllocationID) (storage.KeyAllocation, bool, error) {
	if r.lookupErr != nil {
		return storage.KeyAllocation{}, false, r.lookupErr
	}
	return r.Repository.LookupKeyAllocation(ctx, id)
}

func (r observedRepository) ReserveKeyCleanup(ctx context.Context, id string) (func(), error) {
	r.beforeReserve()
	return r.Repository.ReserveKeyCleanup(ctx, id)
}

func (r observedRepository) AcknowledgeKeyRelease(ctx context.Context, id key.AllocationID) (storage.KeyAllocation, error) {
	r.beforeAck()
	return r.Repository.AcknowledgeKeyRelease(ctx, id)
}

func TestRetireKeysReservesWholeBatchBeforeEffects(t *testing.T) {
	repo, batch := abortedBatch(t)
	ids := []string{"unallocated", batch.Keys[0]}
	for _, id := range ids {
		release, err := repo.ReserveKeyCleanup(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
	}
	assertBatchReserved := func() {
		t.Helper()
		for _, id := range batch.Keys {
			release, err := repo.ReserveKeyUse(t.Context(), id)
			if err == nil {
				release()
			}
			if !errors.Is(err, storage.ErrConflict) {
				t.Fatalf("use reservation for %q = %v, want conflict", id, err)
			}
		}
	}
	var releases, acknowledgments int
	observed := observedRepository{
		Repository:    repo,
		beforeReserve: func() {},
		beforeAck: func() {
			assertBatchReserved()
			acknowledgments++
		},
	}
	keys := &cleanupKeys{release: func(_ context.Context, id key.AllocationID) error {
		assertBatchReserved()
		if id != batch.ID {
			t.Fatalf("released allocation %q, want %q", id, batch.ID)
		}
		releases++
		return nil
	}}

	unblock, err := repo.ReserveKeyUse(t.Context(), batch.Keys[1])
	if err != nil {
		t.Fatal(err)
	}
	err = keycleanup.RetireKeys(t.Context(), observed, keys, ids, ids)
	unblock()
	if !errors.Is(err, storage.ErrConflict) || releases != 0 || acknowledgments != 0 || len(keys.deletes) != 0 {
		t.Fatalf("busy batch = %v, release=%d ack=%d delete=%v", err, releases, acknowledgments, keys.deletes)
	}
	readFailure := errors.New("allocation state unavailable")
	observed.lookupErr = readFailure
	err = keycleanup.RetireKeys(t.Context(), observed, keys, ids, ids)
	if !errors.Is(err, readFailure) || releases != 0 || acknowledgments != 0 || len(keys.deletes) != 0 {
		t.Fatalf("unavailable batch = %v, release=%d ack=%d delete=%v", err, releases, acknowledgments, keys.deletes)
	}
	observed.lookupErr = nil
	if err := keycleanup.RetireKeys(t.Context(), observed, keys, ids, ids); err != nil {
		t.Fatal(err)
	}
	if releases != 1 || acknowledgments != 1 || len(keys.deletes) != 1 || keys.deletes[0] != ids[0] {
		t.Fatalf("ready batch: release=%d ack=%d delete=%v", releases, acknowledgments, keys.deletes)
	}
	release, err := repo.ReserveKeyUse(t.Context(), batch.Keys[1])
	if err != nil {
		t.Fatalf("sibling still reserved after cleanup: %v", err)
	}
	release()
}

func TestReleaseRoutesRecheckAfterReservingMembers(t *testing.T) {
	for _, route := range []string{"allocation", "retired key"} {
		t.Run(route, func(t *testing.T) {
			repo, batch := abortedBatch(t)
			acknowledged := false
			observed := observedRepository{
				Repository: repo,
				beforeReserve: func() {
					if acknowledged {
						return
					}
					if _, err := repo.AcknowledgeKeyRelease(t.Context(), batch.ID); err != nil {
						t.Fatal(err)
					}
					acknowledged = true
				},
				beforeAck: func() { t.Fatal("acknowledged the batch twice") },
			}
			keys := &cleanupKeys{release: func(context.Context, key.AllocationID) error {
				t.Fatal("released a batch after observing a committed acknowledgment")
				return nil
			}}

			var err error
			if route == "allocation" {
				err = keycleanup.ReleaseAllocation(t.Context(), observed, keys, batch.ID)
			} else {
				ids := batch.Keys[:1]
				release, reserveErr := repo.ReserveKeyCleanup(t.Context(), ids[0])
				if reserveErr != nil {
					t.Fatal(reserveErr)
				}
				defer release()
				err = keycleanup.RetireKeys(t.Context(), observed, keys, ids, ids)
			}
			if err != nil || !acknowledged {
				t.Fatalf("retry = %v, competing acknowledgment = %t", err, acknowledged)
			}
		})
	}
}
