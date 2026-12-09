package integration_test

import (
	"context"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

// releaseKeys is a key store whose replies can be lost after the work is
// done, and whose Release can be unavailable.
type releaseKeys struct {
	key.AllocatingStore
	loseAllocate, failRelease int
	created                   []key.Ref
	releases                  []key.AllocationID
}

func (s *releaseKeys) Allocate(ctx context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	refs, err := s.AllocatingStore.Allocate(ctx, id, spec)
	s.created = append(s.created, refs...)
	if err == nil && s.loseAllocate > 0 {
		s.loseAllocate--
		return nil, wallet.ErrUnavailable
	}
	return refs, err
}

func (s *releaseKeys) Release(ctx context.Context, id key.AllocationID) error {
	if s.failRelease > 0 {
		s.failRelease--
		return wallet.ErrUnavailable
	}
	s.releases = append(s.releases, id)
	return s.AllocatingStore.Release(ctx, id)
}

// releaseRepository can abort an allocation just before its batch is
// recorded, as a terminal decision racing the allocation, and can lose the
// reply of a committed release acknowledgement.
type releaseRepository struct {
	wallet.Repository
	abortBeforeRecord string
	loseAck           int
}

func (r *releaseRepository) RecordAllocatedKeys(ctx context.Context, id key.AllocationID, keys []string) (wallet.KeyAllocation, error) {
	if r.abortBeforeRecord != "" {
		if _, err := r.Repository.AbortKeyAllocation(ctx, id, r.abortBeforeRecord); err != nil {
			return wallet.KeyAllocation{}, err
		}
		r.abortBeforeRecord = ""
	}
	return r.Repository.RecordAllocatedKeys(ctx, id, keys)
}

func (r *releaseRepository) AcknowledgeKeyRelease(ctx context.Context, id key.AllocationID) (wallet.KeyAllocation, error) {
	a, err := r.Repository.AcknowledgeKeyRelease(ctx, id)
	if err == nil && r.loseAck > 0 {
		r.loseAck--
		return wallet.KeyAllocation{}, wallet.ErrUnavailable
	}
	return a, err
}

type releaseFixture struct {
	w    *wallet.Wallet
	keys *releaseKeys
	repo *releaseRepository
}

func newReleaseFixture(t *testing.T) releaseFixture {
	t.Helper()
	o, _, _ := scenario.Options(t)
	keys := &releaseKeys{AllocatingStore: o.Keys}
	repo := &releaseRepository{Repository: o.Repository}
	o.Keys, o.Repository = keys, repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return releaseFixture{w, keys, repo}
}

func (x releaseFixture) allocation(t *testing.T, is *issuance.Issuance) wallet.KeyAllocation {
	t.Helper()
	a, ok, err := x.repo.LookupKeyAllocation(t.Context(), key.AllocationID("issuance/"+string(is.ID())+"/holder"))
	if err != nil || !ok {
		t.Fatalf("holder allocation = %t, %v", ok, err)
	}
	return a
}

// redrive runs the Wallet's explicit cleanup of recorded work.
func (x releaseFixture) redrive(t *testing.T) {
	t.Helper()
	if err := x.w.ReconcileKeyCleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (x releaseFixture) bind(t *testing.T) (*issuance.Issuance, []key.Ref, error) {
	t.Helper()
	is, err := x.w.Issuances().Begin("https://issuer.example", []string{"type"})
	if err != nil {
		t.Fatal(err)
	}
	refs, err := x.w.Issuances().BindKeys(t.Context(), is, key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseCredentialBinding})
	return is, refs, err
}

func released(t *testing.T, store key.Store, refs []key.Ref) {
	t.Helper()
	if len(refs) == 0 {
		t.Fatal("no keys were created")
	}
	for _, ref := range refs {
		if _, err := store.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("probe")); !errors.Is(err, key.ErrInvalidated) {
			t.Fatalf("key %s is still usable: %v", ref.ID, err)
		}
	}
}

// A lost Allocate reply leaves the allocation Pending, its keys unrecorded,
// for a retry. The issuance's terminal decision aborts it; when the release
// then fails, a retried decision releases the allocation by ID. An unrelated
// allocation stays.
func TestLostAllocateReplyReleasedByTerminalDecision(t *testing.T) {
	x := newReleaseFixture(t)
	other, otherRefs, err := x.bind(t)
	if err != nil {
		t.Fatal(err)
	}
	x.keys.loseAllocate = 1
	is, _, err := x.bind(t)
	if !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("BindKeys after a lost reply = %v", err)
	}
	lost := x.keys.created[len(otherRefs):]
	if a := x.allocation(t, is); a.State != wallet.KeyAllocationPending || a.Keys != nil {
		t.Fatalf("allocation after a lost reply = %+v; want Pending without keys", a)
	}
	x.keys.failRelease = 1
	reason := errors.New("give up")
	if _, err := x.w.Issuances().Fail(t.Context(), is, reason); !errors.Is(err, wallet.ErrUnavailable) || is.State() != issuance.StateStarted {
		t.Fatalf("Fail with an unavailable release = %v, %v", err, is.State())
	}
	if a := x.allocation(t, is); a.State != wallet.KeyAllocationAborted {
		t.Fatalf("allocation after a failed release = %+v; want Aborted", a)
	}
	if _, err := x.w.Issuances().Fail(t.Context(), is, reason); err == nil || is.State() != issuance.StateFailed {
		t.Fatalf("retried Fail = %v, %v", err, is.State())
	}
	if a := x.allocation(t, is); a.State != wallet.KeyAllocationReleased {
		t.Fatalf("allocation after the retried decision = %+v; want Released", a)
	}
	released(t, x.keys, lost)
	if a := x.allocation(t, other); a.State != wallet.KeyAllocationPending {
		t.Fatalf("unrelated allocation = %+v", a)
	}
	assertKeys(t, x.keys, otherRefs, len(otherRefs))
}

// A terminal decision that aborts the allocation between Prepare and Record
// wins: the allocating call releases only after the Repository records the
// abort, and a failed release is re-driven by ordinary cleanup.
func TestAbortBeforeRecordReleasedByCleanup(t *testing.T) {
	x := newReleaseFixture(t)
	is, err := x.w.Issuances().Begin("https://issuer.example", []string{"type"})
	if err != nil {
		t.Fatal(err)
	}
	x.repo.abortBeforeRecord = "issuance/" + string(is.ID())
	x.keys.failRelease = 1
	_, err = x.w.Issuances().BindKeys(t.Context(), is, key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseCredentialBinding})
	if !errors.Is(err, issuance.ErrTransition) || !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("BindKeys after the abort = %v", err)
	}
	if a := x.allocation(t, is); a.State != wallet.KeyAllocationAborted {
		t.Fatalf("allocation = %+v; want Aborted until released", a)
	}
	x.redrive(t)
	if a := x.allocation(t, is); a.State != wallet.KeyAllocationReleased {
		t.Fatalf("allocation after cleanup = %+v; want Released", a)
	}
	released(t, x.keys, x.keys.created)
	if len(x.keys.releases) != 1 {
		t.Fatalf("releases = %v; want one", x.keys.releases)
	}
}

// A lost acknowledgement is retried: the retry finds the release recorded
// and does not release again.
func TestLostReleaseAcknowledgementRetried(t *testing.T) {
	x := newReleaseFixture(t)
	is, refs, err := x.bind(t)
	if err != nil {
		t.Fatal(err)
	}
	x.repo.loseAck = 1
	reason := errors.New("give up")
	if _, err := x.w.Issuances().Fail(t.Context(), is, reason); !errors.Is(err, wallet.ErrUnavailable) || is.State() != issuance.StateStarted {
		t.Fatalf("Fail with a lost acknowledgement = %v, %v", err, is.State())
	}
	if _, err := x.w.Issuances().Fail(t.Context(), is, reason); !errors.Is(err, reason) || is.State() != issuance.StateFailed {
		t.Fatalf("retried Fail = %v, %v", err, is.State())
	}
	if a := x.allocation(t, is); a.State != wallet.KeyAllocationReleased || len(x.keys.releases) != 1 {
		t.Fatalf("allocation = %+v, releases %v; want one release", a, x.keys.releases)
	}
	released(t, x.keys, refs)
	x.redrive(t)
	if len(x.keys.releases) != 1 {
		t.Fatalf("cleanup released again: %v", x.keys.releases)
	}
}

// A key created before allocations is deleted by ID only while nothing
// references it: a key a stored credential is bound to is refused and kept.
func TestUnallocatedKeyDeletionRefusesReferencedKey(t *testing.T) {
	x := newReleaseFixture(t)
	refs, err := x.keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	bound, free := refs[0], refs[1]
	raw := scenario.Sign(t, scenario.Payload{Name: "legacy", Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: bound.Public}})
	if _, err := x.w.Credentials().Receive(t.Context(), raw, "signed", credential.Expectation{Dataset: "legacy", BoundKeys: []key.Ref{bound}}); err != nil {
		t.Fatal(err)
	}
	if err := x.w.Issuances().DeleteUnallocatedGrantKey(t.Context(), bound.ID); !errors.Is(err, wallet.ErrConflict) {
		t.Fatalf("DeleteUnallocatedGrantKey of a bound key = %v; want ErrConflict", err)
	}
	if _, err := x.keys.Sign(t.Context(), bound.ID, bound.Algorithm, []byte("probe")); err != nil {
		t.Fatalf("bound key was removed: %v", err)
	}
	if err := x.w.Issuances().DeleteUnallocatedGrantKey(t.Context(), free.ID); err != nil {
		t.Fatal(err)
	}
	released(t, x.keys, []key.Ref{free})
}

// The grant key store signs and lists algorithms only; it cannot be asserted
// back to a store that creates or removes keys.
func TestGrantKeyStoreOnlySigns(t *testing.T) {
	x := newReleaseFixture(t)
	store := any(x.w.Issuances().GrantKeyStore())
	if _, ok := store.(key.Store); ok {
		t.Fatal("grant key store is a key.Store")
	}
	if _, ok := store.(key.Allocator); ok {
		t.Fatal("grant key store is a key.Allocator")
	}
	if _, ok := store.(interface {
		Delete(context.Context, ...string) error
	}); ok {
		t.Fatal("grant key store deletes keys")
	}
}
