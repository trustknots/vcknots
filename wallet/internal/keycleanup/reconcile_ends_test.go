package keycleanup_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

// stagedRepository logs each discovery listing of Reconcile and fails the
// ones named in fail.
type stagedRepository struct {
	*bolt.Repository
	log  *[]string
	fail map[string]bool
}

var errListing = errors.New("listing refused")

func (r stagedRepository) listed(stage string) error {
	// A queued retirement reads the queue again; the log keeps one line per
	// stage.
	if line := "list " + stage; len(*r.log) == 0 || (*r.log)[len(*r.log)-1] != line {
		*r.log = append(*r.log, line)
	}
	if r.fail[stage] {
		return errListing
	}
	return nil
}

func (r stagedRepository) ListPendingKeyDeletions(ctx context.Context) ([]string, error) {
	if err := r.listed("queue"); err != nil {
		return nil, err
	}
	return r.Repository.ListPendingKeyDeletions(ctx)
}

func (r stagedRepository) ListPendingIssuanceEnds(ctx context.Context) ([]issuance.ID, error) {
	if err := r.listed("ends"); err != nil {
		return nil, err
	}
	return r.Repository.ListPendingIssuanceEnds(ctx)
}

func (r stagedRepository) ListKeyReleases(ctx context.Context) ([]key.AllocationID, error) {
	if err := r.listed("releases"); err != nil {
		return nil, err
	}
	return r.Repository.ListKeyReleases(ctx)
}

// stagedKeys logs each key effect in the order it reached the journal. A
// refused key or allocation ID fails without effect; at runs before the
// effect it names.
type stagedKeys struct {
	keycleanup.Keys
	log    *[]string
	refuse map[string]bool
	at     map[string]func()
}

func (k stagedKeys) effect(name, id string, call func() error) error {
	if hook := k.at[name+" "+id]; hook != nil {
		hook()
	}
	if k.refuse[id] {
		return errEffect
	}
	*k.log = append(*k.log, name+" "+id)
	return call()
}

var errEffect = errors.New("key store refused")

func (k stagedKeys) Delete(ctx context.Context, ids ...string) error {
	return k.effect("delete", strings.Join(ids, ","), func() error { return k.Keys.Delete(ctx, ids...) })
}

func (k stagedKeys) Retire(ctx context.Context, id key.AllocationID, keyID string) error {
	return k.effect("retire", keyID, func() error { return k.Keys.Retire(ctx, id, keyID) })
}

func (k stagedKeys) Release(ctx context.Context, id key.AllocationID) error {
	return k.effect("release", string(id), func() error { return k.Keys.Release(ctx, id) })
}

// stages records one obligation for each stage of Reconcile: a grant key in
// the shared queue, a terminal decision whose holder key no allocation
// records, and an aborted allocation no decision names.
type stages struct {
	queued, ended, released string
}

func recordStages(t *testing.T, n *image) stages {
	t.Helper()
	queued := adoptedGrant(t, n)
	ended := legacyHolder(t, n)
	owner := storage.IssuanceKeyOwner("lone")
	allocate(t, n.repo, n.keys, "lone/holder", owner, key.UseCredentialBinding, 1)
	if _, err := n.repo.AbortKeyAllocation(t.Context(), "lone/holder", owner); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if queue, err := n.repo.ListPendingKeyDeletions(ctx); err != nil || !slices.Equal(queue, []string{queued.target}) {
		t.Fatalf("shared queue = %q, %v; want %q", queue, err, queued.target)
	}
	if ends, err := n.repo.ListPendingIssuanceEnds(ctx); err != nil || !slices.Equal(ends, []issuance.ID{"adopted", "legacy"}) {
		t.Fatalf("pending ends = %q, %v", ends, err)
	}
	if releases, err := n.repo.ListKeyReleases(ctx); err != nil || !slices.Contains(releases, "lone/holder") {
		t.Fatalf("releases = %q, %v", releases, err)
	}
	return stages{queued: queued.target, ended: ended.target, released: "lone/holder"}
}

func (s stages) effects() []string {
	return []string{"retire " + s.queued, "delete " + s.ended, "release " + s.released}
}

// remaining lists the obligations each stage still records.
func remaining(t *testing.T, repo *bolt.Repository) (queue []string, ends []issuance.ID, releases []key.AllocationID) {
	t.Helper()
	var err error
	if queue, err = repo.ListPendingKeyDeletions(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ends, err = repo.ListPendingIssuanceEnds(t.Context()); err != nil {
		t.Fatal(err)
	}
	if releases, err = repo.ListKeyReleases(t.Context()); err != nil {
		t.Fatal(err)
	}
	return queue, ends, releases
}

func reconcileStages(ctx context.Context, n *image, log *[]string, fail, refuse map[string]bool, at map[string]func()) error {
	repo := stagedRepository{n.repo, log, fail}
	return keycleanup.Reconcile(ctx, repo, repo, stagedKeys{n.keys, log, refuse, at})
}

// Reconcile finishes the shared queue, then terminal decisions, then
// aborted allocations, each stage after the previous one's listing and
// effects, and a reopened image finds nothing left.
func TestReconcileOrdersStages(t *testing.T) {
	dir := t.TempDir()
	first := open(t, dir, cuts{})
	s := recordStages(t, first)
	first.stop(t)

	second := open(t, dir, cuts{})
	var log []string
	if err := reconcileStages(t.Context(), second, &log, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"list queue", s.effects()[0], "list ends", s.effects()[1], "list releases", s.effects()[2]}
	if !slices.Equal(log, want) {
		t.Fatalf("reconcile order = %q; want %q", log, want)
	}
	second.stop(t)

	third := open(t, dir, cuts{})
	defer third.stop(t)
	if queue, ends, releases := remaining(t, third.repo); len(queue)+len(ends)+len(releases) != 0 {
		t.Fatalf("after reconcile: queue %q, ends %q, releases %q", queue, ends, releases)
	}
	for _, id := range []string{s.queued, s.ended} {
		if third.signs(t, id) {
			t.Fatalf("key %s still signs", id)
		}
	}
	log = nil
	if err := reconcileStages(t.Context(), third, &log, nil, nil, nil); err != nil || !slices.Equal(log, []string{"list queue", "list ends", "list releases"}) {
		t.Fatalf("clean pass = %q, %v", log, err)
	}
}

// A stage that fails contributes its error and the other stages still
// finish their obligations; only the failed stage's obligation remains.
func TestReconcileJoinsStageErrors(t *testing.T) {
	cases := []struct {
		name   string
		fail   string
		refuse func(stages) string
		want   string
		keep   func(stages, []string, []issuance.ID, []key.AllocationID) bool
	}{
		{
			name: "queue listing", fail: "queue", want: "list retired keys",
			keep: func(s stages, q []string, e []issuance.ID, r []key.AllocationID) bool {
				// The terminal stage still finishes the decision's grant key,
				// and its acknowledgment clears the shared entry too.
				return len(q) == 0 && len(e) == 0 && len(r) == 0
			},
		},
		{
			name: "ends listing", fail: "ends", want: "list pending issuance ends",
			keep: func(s stages, q []string, e []issuance.ID, r []key.AllocationID) bool {
				return len(q) == 0 && slices.Equal(e, []issuance.ID{"legacy"}) && len(r) == 0
			},
		},
		{
			name: "releases listing", fail: "releases", want: "list key releases",
			keep: func(s stages, q []string, e []issuance.ID, r []key.AllocationID) bool {
				return len(q) == 0 && len(e) == 0 && slices.Equal(r, []key.AllocationID{key.AllocationID(s.released)})
			},
		},
		{
			name: "terminal key", refuse: func(s stages) string { return s.ended }, want: "terminal key",
			keep: func(s stages, q []string, e []issuance.ID, r []key.AllocationID) bool {
				return len(q) == 0 && slices.Equal(e, []issuance.ID{"legacy"}) && len(r) == 0
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := open(t, t.TempDir(), cuts{})
			defer n.stop(t)
			s := recordStages(t, n)
			var log []string
			refuse := map[string]bool{}
			if c.refuse != nil {
				refuse[c.refuse(s)] = true
			}
			err := reconcileStages(t.Context(), n, &log, map[string]bool{c.fail: true}, refuse, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("reconcile = %v; want the %s error", err, c.want)
			}
			if !slices.Contains(log, "list releases") {
				t.Fatalf("reconcile stopped before the allocation stage: %q", log)
			}
			if q, e, r := remaining(t, n.repo); !c.keep(s, q, e, r) {
				t.Fatalf("remaining queue %q, ends %q, releases %q", q, e, r)
			}
		})
	}
}

// Cancellation during one stage starts no later stage and leaves each
// unfinished obligation recorded for the next pass.
func TestReconcileCancellation(t *testing.T) {
	for _, during := range []struct {
		name, effect string
	}{
		{name: "queue", effect: "retire"},
		{name: "ends", effect: "delete"},
	} {
		t.Run(during.name, func(t *testing.T) {
			n := open(t, t.TempDir(), cuts{})
			defer n.stop(t)
			s := recordStages(t, n)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			target := map[string]string{"retire": s.queued, "delete": s.ended}[during.effect]
			var log []string
			err := reconcileStages(ctx, n, &log, nil, nil, map[string]func(){during.effect + " " + target: cancel})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled reconcile = %v", err)
			}
			if slices.Contains(log, "list releases") || slices.Contains(log, "release "+s.released) {
				t.Fatalf("cancelled reconcile started the allocation stage: %q", log)
			}
			if during.name == "queue" && slices.Contains(log, "list ends") {
				t.Fatalf("cancelled reconcile started the terminal stage: %q", log)
			}
			if _, _, r := remaining(t, n.repo); !slices.Contains(r, key.AllocationID(s.released)) {
				t.Fatalf("aborted allocation no longer recorded: %q", r)
			}
			// A later pass finishes what the cancelled one left.
			log = nil
			if err := reconcileStages(t.Context(), n, &log, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			if q, e, r := remaining(t, n.repo); len(q)+len(e)+len(r) != 0 {
				t.Fatalf("after the next pass: queue %q, ends %q, releases %q", q, e, r)
			}
		})
	}
}

// Without the capability Reconcile never lists terminal decisions and leaves
// their key work to the flows that hold them.
func TestReconcileWithoutEnds(t *testing.T) {
	n := open(t, t.TempDir(), cuts{})
	defer n.stop(t)
	s := recordStages(t, n)
	var log []string
	repo := stagedRepository{n.repo, &log, nil}
	if err := keycleanup.Reconcile(t.Context(), repo, nil, stagedKeys{n.keys, &log, nil, nil}); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(log, "list ends") || slices.Contains(log, "delete "+s.ended) {
		t.Fatalf("Reconcile without ends reached terminal work: %q", log)
	}
	if _, e, _ := remaining(t, n.repo); !slices.Equal(e, []issuance.ID{"legacy"}) {
		t.Fatalf("pending ends = %q; want the legacy decision kept", e)
	}
}

type overlappingRetirements struct {
	cutRepository
	queued []string
}

func (r *overlappingRetirements) ListPendingKeyDeletions(context.Context) ([]string, error) {
	return slices.Clone(r.queued), nil
}

func (r *overlappingRetirements) AcknowledgeKeyDeletion(_ context.Context, id string) error {
	r.queued = slices.DeleteFunc(r.queued, func(k string) bool { return k == id })
	return nil
}

func TestReconcileAttemptsEachAbortedAllocationOnce(t *testing.T) {
	ctx := t.Context()
	n := open(t, t.TempDir(), cuts{})
	defer n.stop(t)
	const batch, other key.AllocationID = "batch/holder", "other/holder"
	refs, members := allocate(t, n.repo, n.keys, batch, storage.IssuanceKeyOwner("batch"), key.UseCredentialBinding, 2)
	slices.SortFunc(refs, func(a, b key.Ref) int { return strings.Compare(a.ID, b.ID) })
	slices.Sort(members)
	failBound(t, n.repo, "batch", refs...)
	owner := storage.IssuanceKeyOwner("other")
	allocate(t, n.repo, n.keys, other, owner, key.UseCredentialBinding, 1)
	if _, err := n.repo.AbortKeyAllocation(ctx, other, owner); err != nil {
		t.Fatal(err)
	}
	repo := &overlappingRetirements{cutRepository{n.repo, n.cuts}, slices.Clone(members[:1])}
	var attempts []string
	keys := stagedKeys{n.keys, &attempts, map[string]bool{string(batch): true}, map[string]func(){
		"release " + string(batch): func() { attempts = append(attempts, "try "+string(batch)) },
	}}
	if err := keycleanup.Reconcile(ctx, repo, repo, keys); !errors.Is(err, errEffect) {
		t.Fatalf("reconcile = %v; want %v", err, errEffect)
	}
	if want := []string{"try " + string(batch), "release " + string(other)}; !slices.Equal(attempts, want) {
		t.Fatalf("first pass = %q; want %q", attempts, want)
	}
	end, ok, err := n.repo.LookupIssuanceEnd(ctx, "batch")
	if err != nil || !ok || !slices.Equal(end.HolderKeys, members) || !slices.Equal(repo.queued, members[:1]) {
		t.Fatalf("after refusal: end = %+v, %t, %v, queue = %q", end, ok, err, repo.queued)
	}
	if !slices.Equal(n.allocationAcks, []key.AllocationID{other}) {
		t.Fatalf("acknowledged allocations after refusal = %q; want only %q", n.allocationAcks, other)
	}

	attempts = nil
	keys.refuse, keys.at = nil, nil
	if err := keycleanup.Reconcile(ctx, repo, repo, keys); err != nil {
		t.Fatal(err)
	}
	if want := []string{"release " + string(batch)}; !slices.Equal(attempts, want) {
		t.Fatalf("second pass = %q; want %q", attempts, want)
	}
	if _, e, r := remaining(t, n.repo); len(repo.queued)+len(e)+len(r) != 0 || len(n.endAcks) != len(members) {
		t.Fatalf("after retry: queue %q, ends %q, releases %q, terminal acknowledgements %+v", repo.queued, e, r, n.endAcks)
	}
}
