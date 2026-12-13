// Package keycleanup holds the Wallet's custody of keys it creates: allocation
// under a durable intent, abort of an unadopted allocation, and durable cleanup
// of retired holder and grant keys.
package keycleanup

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

type releaseRepository interface {
	ReserveKeyCleanup(context.Context, string) (func(), error)
	LookupKeyAllocation(context.Context, key.AllocationID) (storage.KeyAllocation, bool, error)
	AcknowledgeKeyRelease(context.Context, key.AllocationID) (storage.KeyAllocation, error)
}

type abandonRepository interface {
	releaseRepository
	AbortKeyAllocation(context.Context, key.AllocationID, string) (storage.KeyAllocation, error)
}

// AllocationRepository records an allocation and the keys it creates.
type AllocationRepository interface {
	abandonRepository
	BeginKeyAllocation(context.Context, storage.KeyAllocation) (storage.KeyAllocation, error)
	RecordAllocatedKeys(context.Context, key.AllocationID, []string) (storage.KeyAllocation, error)
}

// RetirementRepository finds the allocation that owns a key to retire.
type RetirementRepository interface {
	releaseRepository
	KeyAllocationOf(context.Context, string) (storage.KeyAllocation, bool, error)
}

type queuedRetirementRepository interface {
	RetirementRepository
	ListPendingKeyDeletions(context.Context) ([]string, error)
	List(context.Context) ([]credential.Record, error)
	AcknowledgeKeyDeletion(context.Context, string) error
}

// Repository discovers unfinished key work for explicit reconciliation.
type Repository interface {
	queuedRetirementRepository
	ListKeyReleases(context.Context) ([]key.AllocationID, error)
}

type unallocatedKeyRepository interface {
	queuedRetirementRepository
	RetireUnallocatedKey(context.Context, string) error
}

// Keys creates keys by allocation and removes them by allocation, member or legacy ID.
type Keys interface {
	Delete(context.Context, ...string) error
	key.Allocator
}

// Allocate records the intent for id before the first key exists, then
// returns the allocation's complete batch and records its key IDs. A retry
// with the same id, owner and Spec returns the same batch. An error returns no
// Ref and leaves the intent for a retry, except that a batch holding another
// owner's key or differing from the recorded one is aborted and released. When
// the Repository reports the allocation aborted, its release is driven here.
func Allocate(ctx context.Context, repo AllocationRepository, keys Keys, id key.AllocationID, owner string, spec key.Spec) ([]key.Ref, error) {
	if keys == nil {
		return nil, fmt.Errorf("%w: key allocation requires a key store", errconfig.ErrConfig)
	}
	intent, err := repo.BeginKeyAllocation(ctx, storage.KeyAllocation{ID: id, Owner: owner, Spec: spec})
	if err != nil {
		return nil, fmt.Errorf("record key allocation: %w", err)
	}
	if intent.State != storage.KeyAllocationPending {
		decided := fmt.Errorf("%w: key allocation %q is already decided", issuance.ErrTransition, id)
		return nil, errors.Join(decided, ReleaseAllocation(context.WithoutCancel(ctx), repo, keys, id))
	}
	refs, err := key.Allocate(ctx, keys, id, spec)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(refs))
	for n, ref := range refs {
		ids[n] = ref.ID
	}
	if _, err := repo.RecordAllocatedKeys(ctx, id, ids); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			// The store broke the allocation contract: never adopt or delete by these IDs.
			return nil, errors.Join(fmt.Errorf("record allocated keys: %w", err), Abandon(context.WithoutCancel(ctx), repo, keys, id, owner))
		}
		if errors.Is(err, issuance.ErrTransition) {
			// An abort won the race; release only what the Repository confirms aborted.
			err = errors.Join(err, ReleaseAllocation(context.WithoutCancel(ctx), repo, keys, id))
		}
		return nil, fmt.Errorf("record allocated keys: %w", err)
	}
	return refs, nil
}

// Abandon records the owner's abort of an unadopted allocation and releases
// its keys. An absent or adopted allocation is left as it is. The abort is
// the durable obligation to release, so a failed release is retried by
// Reconcile.
func Abandon(ctx context.Context, repo abandonRepository, keys Keys, id key.AllocationID, owner string) error {
	_, err := repo.AbortKeyAllocation(ctx, id, owner)
	if errors.Is(err, storage.ErrNotFound) || errors.Is(err, issuance.ErrTransition) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("abort key allocation: %w", err)
	}
	return ReleaseAllocation(context.WithoutCancel(ctx), repo, keys, id)
}

// Reconcile finishes the cleanup the Repository already decided: retired keys
// awaiting deletion, then the key work recorded on the terminal decisions
// ends lists, then aborted allocations awaiting release. A nil ends leaves
// terminal decisions to the flows that know them. A failed step contributes
// its error and the next step still runs; cancellation starts no further
// obligation. Each obligation stays recorded until its removal is
// acknowledged.
func Reconcile(ctx context.Context, repo Repository, ends Ends, keys Keys) error {
	attempts := make(releaseAttempts)
	var errs []error
	ids, err := repo.ListPendingKeyDeletions(ctx)
	if err != nil {
		// A failed listing is no authority to remove any key it returned.
		ids = nil
		errs = append(errs, fmt.Errorf("list retired keys: %w", err))
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		_, err := retireQueuedKey(ctx, repo, keys, id, attempts)
		errs = append(errs, err)
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(append(errs, err)...)
	}
	if ends != nil {
		errs = append(errs, recoverIssuanceEnds(ctx, repo, ends, keys, attempts))
		if err := ctx.Err(); err != nil {
			return errors.Join(append(errs, err)...)
		}
	}
	releases, err := repo.ListKeyReleases(ctx)
	if err != nil {
		releases = nil
		errs = append(errs, fmt.Errorf("list key releases: %w", err))
	}
	for _, id := range releases {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		errs = append(errs, releaseAllocation(ctx, repo, keys, id, attempts))
	}
	return errors.Join(errs...)
}

// ReleaseAllocation releases id when the Repository records it aborted, then
// acknowledges the release. Release is idempotent, so a lost reply or a lost
// acknowledgement is retried with the same ID. Any other state has no
// release to make.
func ReleaseAllocation(ctx context.Context, repo releaseRepository, keys Keys, id key.AllocationID) error {
	return releaseAllocation(ctx, repo, keys, id, nil)
}

func releaseAllocation(ctx context.Context, repo releaseRepository, keys Keys, id key.AllocationID, attempts releaseAttempts) error {
	if keys == nil {
		return fmt.Errorf("%w: key release requires a key store", errconfig.ErrConfig)
	}
	a, ok, err := repo.LookupKeyAllocation(ctx, id)
	if err != nil {
		return fmt.Errorf("find aborted key allocation: %w", err)
	}
	if !ok || a.State != storage.KeyAllocationAborted {
		return nil
	}
	for _, k := range a.Keys {
		done, err := repo.ReserveKeyCleanup(ctx, k)
		if err != nil {
			return fmt.Errorf("reserve released key: %w", err)
		}
		defer done()
	}
	ready, err := checkRelease(ctx, repo, id, a.Keys)
	if err != nil || !ready {
		return err
	}
	return attempts.release(ctx, repo, keys, id)
}

// checkRelease confirms the same batch is still owed after its members are reserved.
func checkRelease(ctx context.Context, repo releaseRepository, id key.AllocationID, reserved []string) (bool, error) {
	current, ok, err := repo.LookupKeyAllocation(ctx, id)
	if err != nil {
		return false, fmt.Errorf("recheck aborted key allocation: %w", err)
	}
	if ok && current.ID == id && slices.Equal(current.Keys, reserved) {
		switch current.State {
		case storage.KeyAllocationAborted:
			return true, nil
		case storage.KeyAllocationReleased:
			return false, nil
		}
	}
	return false, fmt.Errorf("%w: allocation %q changed while reserving its keys", storage.ErrConflict, id)
}

// A failed attempt leaves every unresolved reference for a later pass.
type releaseAttempts map[key.AllocationID]error

func (attempts releaseAttempts) release(ctx context.Context, repo releaseRepository, keys Keys, id key.AllocationID) error {
	if err, attempted := attempts[id]; attempted {
		return err
	}
	err := releaseReserved(ctx, repo, keys, id)
	if attempts != nil {
		attempts[id] = err
	}
	return err
}

// releaseReserved releases the checked allocation, whose keys the caller
// reserved, and acknowledges the release.
func releaseReserved(ctx context.Context, repo releaseRepository, keys Keys, id key.AllocationID) error {
	if err := keys.Release(ctx, id); err != nil {
		return fmt.Errorf("release key allocation: %w", err)
	}
	if _, err := repo.AcknowledgeKeyRelease(context.WithoutCancel(ctx), id); err != nil {
		return fmt.Errorf("acknowledge key release: %w", err)
	}
	return nil
}

// RetireKeys removes keys that lost their last reference, each by the
// authority the Repository recorded for it: an adopted member is retired, a
// key without an allocation is deleted, and an aborted allocation is released
// once and its release acknowledged. A released allocation needs nothing. The
// caller holds the cleanup reservations in reserved, including every key in
// ids. RetireKeys reserves any remaining members before removing anything.
func RetireKeys(ctx context.Context, repo RetirementRepository, keys Keys, ids, reserved []string) error {
	return retireKeys(ctx, repo, keys, ids, reserved, nil)
}

func retireKeys(ctx context.Context, repo RetirementRepository, keys Keys, ids, reserved []string, attempts releaseAttempts) error {
	if len(ids) == 0 {
		return nil
	}
	if keys == nil {
		return fmt.Errorf("%w: retired key deletion requires a key store", errconfig.ErrConfig)
	}
	type route struct {
		id         string
		allocation storage.KeyAllocation
		found      bool
	}
	routes := make([]route, 0, len(ids))
	var aborted []storage.KeyAllocation
	seen := make(map[key.AllocationID]bool)
	for _, id := range ids {
		a, ok, err := repo.KeyAllocationOf(ctx, id)
		if err != nil {
			return fmt.Errorf("find key allocation: %w", err)
		}
		if ok && a.State == storage.KeyAllocationPending {
			return fmt.Errorf("%w: key %q belongs to allocation %q, which its owner has not decided", storage.ErrConflict, id, a.ID)
		}
		routes = append(routes, route{id, a, ok})
		if ok && a.State == storage.KeyAllocationAborted && !seen[a.ID] {
			seen[a.ID] = true
			aborted = append(aborted, a)
		}
	}
	held := make(map[string]bool, len(reserved))
	for _, id := range reserved {
		held[id] = true
	}
	for _, allocation := range aborted {
		for _, member := range allocation.Keys {
			if held[member] {
				continue
			}
			done, err := repo.ReserveKeyCleanup(ctx, member)
			if err != nil {
				return fmt.Errorf("reserve released key: %w", err)
			}
			defer done()
			held[member] = true
		}
	}
	ready := make(map[key.AllocationID]bool, len(aborted))
	for _, allocation := range aborted {
		release, err := checkRelease(ctx, repo, allocation.ID, allocation.Keys)
		if err != nil {
			return err
		}
		ready[allocation.ID] = release
	}
	for _, r := range routes {
		switch {
		case !r.found:
			// A key created before allocations existed keeps its Delete path.
			if err := keys.Delete(ctx, r.id); err != nil && !errors.Is(err, key.ErrInvalidated) {
				return fmt.Errorf("delete retired key: %w", err)
			}
		case r.allocation.State == storage.KeyAllocationAdopted:
			if err := keys.Retire(ctx, r.allocation.ID, r.id); err != nil {
				return fmt.Errorf("retire allocated key: %w", err)
			}
		case ready[r.allocation.ID]:
			if err := attempts.release(ctx, repo, keys, r.allocation.ID); err != nil {
				return err
			}
			delete(ready, r.allocation.ID)
		}
	}
	return nil
}

// DeleteUnallocatedGrantKey records the authority to delete one unused legacy
// grant key before removing it under its cleanup reservation.
func DeleteUnallocatedGrantKey(ctx context.Context, repo unallocatedKeyRepository, keys Keys, keyID string) error {
	if keys == nil {
		return fmt.Errorf("%w: grant keys require a key store", errconfig.ErrConfig)
	}
	if err := storage.ValidateID(keyID); err != nil {
		return err
	}
	if err := repo.RetireUnallocatedKey(ctx, keyID); err != nil {
		return fmt.Errorf("retire unused grant key: %w", err)
	}
	kept, err := retireQueuedKey(ctx, repo, keys, keyID, nil)
	if err != nil {
		return fmt.Errorf("delete unused grant key: %w", err)
	}
	if kept {
		return fmt.Errorf("delete unused grant key: %w: retired key %q is still referenced", storage.ErrConflict, keyID)
	}
	return nil
}

// retireQueuedKey reports kept when a record still references the queued key.
func retireQueuedKey(ctx context.Context, repo queuedRetirementRepository, keys Keys, id string, attempts releaseAttempts) (kept bool, err error) {
	done, err := repo.ReserveKeyCleanup(ctx, id)
	if err != nil {
		return false, fmt.Errorf("reserve retired key: %w", err)
	}
	defer done()
	pending, err := repo.ListPendingKeyDeletions(ctx)
	if err != nil {
		return false, fmt.Errorf("list retired keys: %w", err)
	}
	if !slices.Contains(pending, id) {
		return false, nil
	}
	records, err := repo.List(ctx)
	if err != nil {
		return false, fmt.Errorf("check live references to retired key: %w", err)
	}
	// Old repositories could queue a grant key still used by a holder record.
	if slices.ContainsFunc(records, func(record credential.Record) bool {
		return record.BoundKey == id
	}) {
		return true, nil
	}
	ids := []string{id}
	if err := retireKeys(ctx, repo, keys, ids, ids, attempts); err != nil {
		return false, err
	}
	if err := repo.AcknowledgeKeyDeletion(context.WithoutCancel(ctx), id); err != nil {
		return false, fmt.Errorf("acknowledge retired key deletion: %w", err)
	}
	return false, nil
}
