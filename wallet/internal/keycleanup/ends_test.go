package keycleanup_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"go.etcd.io/bbolt"
	"pgregory.net/rapid"
)

// errLost stands for a reply the caller never received.
var errLost = errors.New("reply lost")

// cut places an injected interruption relative to a call's own commit:
// before means the call never reached its store, after means it committed
// and its reply was lost.
type cut int

const (
	uncut cut = iota
	before
	after
)

func interrupt(c cut, call func() error) error {
	switch c {
	case before:
		return context.Canceled
	case after:
		return errors.Join(call(), errLost)
	}
	return call()
}

// cuts are one process image's interruptions and the calls that reached a store.
type cuts struct {
	effect, allocationAck, endAck cut
	allocationAcks                []key.AllocationID
	endAcks                       []storage.IssuanceKeyDeletions
	deletes, retires, releases    []string
}

type cutRepository struct {
	*bolt.Repository
	*cuts
}

func (r cutRepository) AcknowledgeKeyRelease(ctx context.Context, id key.AllocationID) (storage.KeyAllocation, error) {
	var a storage.KeyAllocation
	err := interrupt(r.allocationAck, func() (err error) {
		r.allocationAcks = append(r.allocationAcks, id)
		a, err = r.Repository.AcknowledgeKeyRelease(ctx, id)
		return err
	})
	return a, err
}

func (r cutRepository) AcknowledgeIssuanceKeyDeletions(ctx context.Context, keys storage.IssuanceKeyDeletions) error {
	return interrupt(r.endAck, func() error {
		r.endAcks = append(r.endAcks, keys)
		return r.Repository.AcknowledgeIssuanceKeyDeletions(ctx, keys)
	})
}

// cutKeys is the durable key journal with injected interruptions. It
// counts the effects that reached the journal.
type cutKeys struct {
	keyjournal.Store
	*cuts
}

func (k cutKeys) Delete(ctx context.Context, ids ...string) error {
	return interrupt(k.effect, func() error {
		k.deletes = append(k.deletes, ids...)
		return k.Store.Delete(ctx, ids...)
	})
}

func (k cutKeys) Retire(ctx context.Context, id key.AllocationID, keyID string) error {
	return interrupt(k.effect, func() error {
		k.retires = append(k.retires, string(id)+" "+keyID)
		return k.Store.Retire(ctx, id, keyID)
	})
}

func (k cutKeys) Release(ctx context.Context, id key.AllocationID) error {
	return interrupt(k.effect, func() error {
		k.releases = append(k.releases, string(id))
		return k.Store.Release(ctx, id)
	})
}

// image is one process image: a Repository and a key journal opened from
// their own files, sharing nothing in memory with an earlier image.
type image struct {
	*cuts
	repo *bolt.Repository
	keys keyjournal.Store
}

func open(t *testing.T, dir string, c cuts) *image {
	t.Helper()
	repo, err := bolt.Open(filepath.Join(dir, "repository.db"))
	if err != nil {
		t.Fatal(err)
	}
	return &image{cuts: &c, repo: repo, keys: keyjournal.New(filepath.Join(dir, "keys.json"))}
}

func (n *image) stop(t *testing.T) {
	t.Helper()
	if err := n.repo.Close(); err != nil {
		t.Fatal(err)
	}
}

func (n *image) recover(ctx context.Context) error {
	repo := cutRepository{n.repo, n.cuts}
	return reconcileEnds(ctx, repo, repo, cutKeys{n.keys, n.cuts})
}

type terminalOnly struct{ keycleanup.Repository }

func (terminalOnly) ListPendingKeyDeletions(context.Context) ([]string, error) {
	return nil, nil
}

func (terminalOnly) ListKeyReleases(context.Context) ([]key.AllocationID, error) {
	return nil, nil
}

func reconcileEnds(ctx context.Context, repo keycleanup.Repository, ends keycleanup.Ends, keys keycleanup.Keys) error {
	return keycleanup.Reconcile(ctx, terminalOnly{repo}, ends, keys)
}

// physical counts the effects that reached the key journal.
func (n *image) physical() int {
	return len(n.deletes) + len(n.retires) + len(n.releases)
}

// signs reports whether the journal still signs with id, and fails on any
// refusal other than an invalidated key.
func (n *image) signs(t *testing.T, id string) bool {
	t.Helper()
	_, err := n.keys.Sign(t.Context(), id, key.AlgorithmES256, []byte("probe"))
	if err != nil && !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("Sign(%q) = %v; want a signature or ErrInvalidated", id, err)
	}
	return err == nil
}

// legacyKey generates a key outside any allocation, as earlier releases did.
func (n *image) legacyKey(t *testing.T) key.Ref {
	t.Helper()
	refs, err := n.keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Use: key.UseCredentialBinding, Count: 1})
	if err != nil {
		t.Fatal(err)
	}
	return refs[0]
}

// failBound fails a begun issuance that bound holder keys.
func failBound(t *testing.T, repo *bolt.Repository, id issuance.ID, refs ...key.Ref) storage.IssuanceEnd {
	t.Helper()
	is, err := issuance.Begin(id, "https://issuer.example", nil, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	holders := make([]string, len(refs))
	for n, r := range refs {
		holders[n] = r.ID
	}
	if err := is.BindKeys(refs); err != nil {
		t.Fatal(err)
	}
	end, err := repo.PutIssuanceEnd(t.Context(), storage.IssuanceEndRequest{Record: is.Record(), Mode: issuance.EndModeFail, HasCause: true})
	if err != nil || !slices.Equal(end.HolderKeys, holders) {
		t.Fatalf("PutIssuanceEnd = %+v, %v; want holders %q", end, err, holders)
	}
	return end
}

// allocate records and creates an allocation of count keys.
func allocate(t *testing.T, repo *bolt.Repository, keys keyjournal.Store, id key.AllocationID, owner string, use key.Use, count int) ([]key.Ref, []string) {
	t.Helper()
	spec := key.Spec{Algorithm: key.AlgorithmES256, Use: use, Count: count}
	if _, err := repo.BeginKeyAllocation(t.Context(), storage.KeyAllocation{ID: id, Owner: owner, Spec: spec}); err != nil {
		t.Fatal(err)
	}
	refs, err := keys.Allocate(t.Context(), id, spec)
	if err != nil {
		t.Fatal(err)
	}
	members := make([]string, len(refs))
	for n, r := range refs {
		members[n] = r.ID
	}
	if _, err := repo.RecordAllocatedKeys(t.Context(), id, members); err != nil {
		t.Fatal(err)
	}
	return refs, members
}

// fixture is one kind of terminal key work and what recovery must leave.
type fixture struct {
	id       issuance.ID
	target   string
	gone     []string
	usable   []string
	released key.AllocationID
}

func legacyHolder(t *testing.T, n *image) fixture {
	t.Helper()
	holder := n.legacyKey(t)
	failBound(t, n.repo, "legacy", holder)
	return fixture{id: "legacy", target: holder.ID, gone: []string{holder.ID}}
}

func adoptedGrant(t *testing.T, n *image) fixture {
	t.Helper()
	_, members := allocate(t, n.repo, n.keys, "flow/dpop", storage.FlowKeyOwner("flow"), key.UseDPoP, 2)
	is, err := issuance.Begin("adopted", "https://issuer.example", nil, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := is.Record().Policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("adopted credential")
	record := credential.Record{Schema: credential.RecordSchema, Raw: raw, Dataset: is.Dataset(""), PolicyDigest: digest, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
	rec := is.Record()
	rec.Issued = []issuance.IssuedCredential{{ID: credential.IDFromRaw(raw), PolicyDigest: digest}}
	if _, err := n.repo.Add(t.Context(), []credential.Record{record}, storage.GrantWrite{ID: "adopted-grant", KeyID: members[0], KeyFlow: "flow", Value: []byte("opaque")}, rec.ID); err != nil {
		t.Fatal(err)
	}
	end, err := n.repo.PutIssuanceEnd(t.Context(), storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true})
	if err != nil || !slices.Equal(end.GrantKeys, members[:1]) {
		t.Fatalf("PutIssuanceEnd = %+v, %v; want grant key %q", end, err, members[0])
	}
	// The sibling member was never referenced; retiring one member keeps it.
	return fixture{id: rec.ID, target: members[0], gone: members[:1], usable: members[1:]}
}

func abortedHolder(t *testing.T, n *image) fixture {
	t.Helper()
	refs, members := allocate(t, n.repo, n.keys, "aborted/holder", storage.IssuanceKeyOwner("aborted"), key.UseCredentialBinding, 2)
	failBound(t, n.repo, "aborted", refs[0])
	a, ok, err := n.repo.LookupKeyAllocation(t.Context(), "aborted/holder")
	if err != nil || !ok || a.State != storage.KeyAllocationAborted {
		t.Fatalf("holder allocation = %+v, %t, %v; want aborted", a, ok, err)
	}
	return fixture{id: "aborted", target: members[0], gone: members, released: "aborted/holder"}
}

// counts are the additional calls a recovery makes: physical effects,
// allocation acknowledgments and end acknowledgments.
type counts struct{ physical, allocationAcks, endAcks int }

func (n *image) counts() counts {
	return counts{n.physical(), len(n.allocationAcks), len(n.endAcks)}
}

func TestRecoverIssuanceEndsAfterIndependentReopen(t *testing.T) {
	type stop struct {
		name  string
		cuts  cuts
		after counts
	}
	interrupted := func(c cuts) bool { return c.effect != uncut || c.allocationAck != uncut || c.endAck != uncut }
	singleKey := []stop{
		{"decision committed before the effect", cuts{}, counts{1, 0, 1}},
		{"effect done and its reply lost", cuts{effect: after}, counts{1, 0, 1}},
		{"end acknowledgment refused before commit", cuts{endAck: before}, counts{1, 0, 1}},
		{"end acknowledgment committed and its reply lost", cuts{endAck: after}, counts{0, 0, 0}},
	}
	batch := []stop{
		{"decision committed before the release", cuts{}, counts{1, 1, 1}},
		{"release done and its reply lost", cuts{effect: after}, counts{1, 1, 1}},
		{"allocation acknowledgment refused before commit", cuts{allocationAck: before}, counts{1, 1, 1}},
		{"allocation acknowledgment committed and its reply lost", cuts{allocationAck: after}, counts{0, 0, 1}},
		{"end acknowledgment refused before commit", cuts{endAck: before}, counts{0, 0, 1}},
		{"end acknowledgment committed and its reply lost", cuts{endAck: after}, counts{0, 0, 0}},
	}
	for _, kind := range []struct {
		name  string
		setup func(*testing.T, *image) fixture
		stops []stop
	}{
		{"legacy Delete", legacyHolder, singleKey},
		{"adopted member Retire", adoptedGrant, singleKey},
		{"aborted batch Release", abortedHolder, batch},
	} {
		for _, s := range kind.stops {
			t.Run(kind.name+"/"+s.name, func(t *testing.T) {
				dir := t.TempDir()
				first := open(t, dir, s.cuts)
				f := kind.setup(t, first)
				if interrupted(s.cuts) {
					if err := first.recover(t.Context()); err == nil {
						t.Fatal("interrupted recovery reported success")
					}
				}
				first.stop(t)

				second := open(t, dir, cuts{})
				if f.released != "" && !interrupted(s.cuts) && !second.signs(t, f.target) {
					t.Fatal("the batch was released before recovery")
				}
				if err := second.recover(t.Context()); err != nil {
					t.Fatal(err)
				}
				if got := second.counts(); got != s.after {
					t.Fatalf("calls after reopening = %+v; want %+v", got, s.after)
				}
				if s.after.endAcks == 1 && !slices.EqualFunc(second.endAcks, []storage.IssuanceKeyDeletions{ackOf(t, f)}, equalKeys) {
					t.Fatalf("end acknowledgment = %+v; want only %q", second.endAcks, f.target)
				}
				if f.released != "" && s.after.allocationAcks == 1 && !slices.Equal(second.allocationAcks, []key.AllocationID{f.released}) {
					t.Fatalf("allocation acknowledgment = %q; want %q", second.allocationAcks, f.released)
				}
				assertRecovered(t, second, f)
				second.stop(t)

				third := open(t, dir, cuts{})
				defer third.stop(t)
				if err := third.recover(t.Context()); err != nil || third.counts() != (counts{}) {
					t.Fatalf("clean pass = %v, %+v; want no calls", err, third.counts())
				}
			})
		}
	}
}

// ackOf is the acknowledgment the fixture's end owes for its target key.
func ackOf(t *testing.T, f fixture) storage.IssuanceKeyDeletions {
	t.Helper()
	if f.id == "adopted" {
		return storage.IssuanceKeyDeletions{ID: f.id, GrantKeys: []string{f.target}}
	}
	return storage.IssuanceKeyDeletions{ID: f.id, HolderKeys: []string{f.target}}
}

func assertRecovered(t *testing.T, n *image, f fixture) {
	t.Helper()
	for _, k := range f.gone {
		if n.signs(t, k) {
			t.Fatalf("key %q still signs", k)
		}
	}
	for _, k := range f.usable {
		if !n.signs(t, k) {
			t.Fatalf("independent key %q no longer signs", k)
		}
	}
	end, ok, err := n.repo.LookupIssuanceEnd(t.Context(), f.id)
	if err != nil || !ok || end.State != issuance.StateFailed || len(end.HolderKeys)+len(end.GrantKeys) != 0 {
		t.Fatalf("end = %+v, %t, %v; want the failure, clean", end, ok, err)
	}
	ids, err := n.repo.ListPendingIssuanceEnds(t.Context())
	if err != nil || len(ids) != 0 {
		t.Fatalf("pending ends = %q, %v; want none", ids, err)
	}
	if f.released != "" {
		a, ok, err := n.repo.LookupKeyAllocation(t.Context(), f.released)
		if err != nil || !ok || a.State != storage.KeyAllocationReleased {
			t.Fatalf("allocation = %+v, %t, %v; want released", a, ok, err)
		}
	}
}

// A use reservation on one member of an aborted batch stops that batch's
// release and its end acknowledgment while independent work finishes.
func TestRecoverIssuanceEndsBusyBatch(t *testing.T) {
	n := open(t, t.TempDir(), cuts{})
	defer n.stop(t)
	legacy := legacyHolder(t, n)
	aborted := abortedHolder(t, n)
	busy, err := n.repo.ReserveKeyUse(t.Context(), aborted.gone[1])
	if err != nil {
		t.Fatal(err)
	}
	err = n.recover(t.Context())
	busy()
	if !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("recovery = %v; want the busy member's conflict", err)
	}
	if len(n.releases) != 0 || len(n.allocationAcks) != 0 || !slices.EqualFunc(n.endAcks, []storage.IssuanceKeyDeletions{ackOf(t, legacy)}, equalKeys) {
		t.Fatalf("release=%q allocation acks=%q end acks=%+v; want only the legacy end", n.releases, n.allocationAcks, n.endAcks)
	}
	if !n.signs(t, aborted.gone[0]) || !n.signs(t, aborted.gone[1]) {
		t.Fatal("a busy batch lost a member")
	}
	ids, err := n.repo.ListPendingIssuanceEnds(t.Context())
	if err != nil || !slices.Equal(ids, []issuance.ID{aborted.id}) {
		t.Fatalf("pending ends = %q, %v; want only the busy batch's end", ids, err)
	}
	if err := n.recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(n.releases) != 1 || len(n.allocationAcks) != 1 || len(n.endAcks) != 2 {
		t.Fatalf("release=%q allocation acks=%q end acks=%+v; want one release once available", n.releases, n.allocationAcks, n.endAcks)
	}
	assertRecovered(t, n, aborted)
}

// endRows writes terminal rows as an earlier release may have left them.
func endRows(t *testing.T, path string, rows map[string]string) {
	t.Helper()
	db, err := bbolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		for id, raw := range rows {
			if err := tx.Bucket([]byte("issuance_ends")).Put([]byte(id), []byte(raw)); err != nil {
				return err
			}
		}
		return nil
	})
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
}

// endRow is a failed terminal row naming its holder and grant keys, as an
// earlier release may have left it.
func endRow(t *testing.T, id string, holders, grants []string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"id": id, "mode": "fail", "state": "failed", "dataset": "historical", "credential_ids": []string{},
		"by_user": false, "failure": "observed_failure", "holder_keys": holders, "grant_keys": grants,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Each end that names a key is its own obligation: both are acknowledged,
// and the second removal finds the key already gone.
func TestRecoverIssuanceEndsKeyInTwoEnds(t *testing.T) {
	dir := t.TempDir()
	n := open(t, dir, cuts{})
	shared := n.legacyKey(t).ID
	n.stop(t)
	endRows(t, filepath.Join(dir, "repository.db"), map[string]string{
		"first":  endRow(t, "first", []string{shared}, []string{}),
		"second": endRow(t, "second", []string{shared}, []string{}),
	})
	n = open(t, dir, cuts{})
	defer n.stop(t)
	if err := n.recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []storage.IssuanceKeyDeletions{{ID: "first", HolderKeys: []string{shared}}, {ID: "second", HolderKeys: []string{shared}}}
	if !slices.Equal(n.deletes, []string{shared, shared}) || !slices.EqualFunc(n.endAcks, want, equalKeys) {
		t.Fatalf("deletes=%q end acks=%+v; want one delete and one acknowledgment per end", n.deletes, n.endAcks)
	}
	if n.signs(t, shared) {
		t.Fatal("shared key still signs")
	}
}

func equalKeys(a, b storage.IssuanceKeyDeletions) bool {
	return a.ID == b.ID && slices.Equal(a.HolderKeys, b.HolderKeys) && slices.Equal(a.GrantKeys, b.GrantKeys)
}

// One key in both roles of an end is one effect and one acknowledgment naming both.
func TestRecoverIssuanceEndsBothRoles(t *testing.T) {
	dir := t.TempDir()
	n := open(t, dir, cuts{})
	both := n.legacyKey(t).ID
	n.stop(t)
	endRows(t, filepath.Join(dir, "repository.db"), map[string]string{"end": endRow(t, "end", []string{both}, []string{both})})
	db, err := bbolt.Open(filepath.Join(dir, "repository.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(db.Update(func(tx *bbolt.Tx) error { return tx.Bucket([]byte("grant_keys")).Put([]byte(both), []byte{1}) }), db.Close()); err != nil {
		t.Fatal(err)
	}
	n = open(t, dir, cuts{})
	defer n.stop(t)
	if err := n.recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []storage.IssuanceKeyDeletions{{ID: "end", HolderKeys: []string{both}, GrantKeys: []string{both}}}
	if !slices.Equal(n.deletes, []string{both}) || !slices.EqualFunc(n.endAcks, want, equalKeys) {
		t.Fatalf("deletes=%q end acks=%+v; want one of each naming both roles", n.deletes, n.endAcks)
	}
	if queued, err := n.repo.ListPendingKeyDeletions(t.Context()); err != nil || len(queued) != 0 {
		t.Fatalf("shared queue = %q, %v; want the grant role cleared", queued, err)
	}
	if n.signs(t, both) {
		t.Fatal("key still signs")
	}
}

// staleEnds lets a test change the Repository between the listing and a reread.
type staleEnds struct {
	cutRepository
	list         func(context.Context) ([]issuance.ID, error)
	beforeReread func()
	lookups      int
	// alter changes the lookups of issuance alterID, numbered from 1.
	alterID issuance.ID
	alter   func(lookup int, end *storage.IssuanceEnd)
	altered int
}

func (e *staleEnds) ListPendingIssuanceEnds(ctx context.Context) ([]issuance.ID, error) {
	if e.list != nil {
		return e.list(ctx)
	}
	return e.cutRepository.ListPendingIssuanceEnds(ctx)
}

func (e *staleEnds) LookupIssuanceEnd(ctx context.Context, id issuance.ID) (storage.IssuanceEnd, bool, error) {
	e.lookups++
	if e.lookups == 2 && e.beforeReread != nil {
		e.beforeReread()
	}
	end, ok, err := e.cutRepository.LookupIssuanceEnd(ctx, id)
	if e.alter != nil && id == e.alterID {
		e.altered++
		e.alter(e.altered, &end)
	}
	return end, ok, err
}

func TestRecoverIssuanceEndsTreatsTheListingAsAHint(t *testing.T) {
	setup := func(t *testing.T) (*image, *staleEnds, fixture) {
		n := open(t, t.TempDir(), cuts{})
		t.Cleanup(func() { n.stop(t) })
		f := adoptedGrant(t, n)
		return n, &staleEnds{cutRepository: cutRepository{n.repo, n.cuts}}, f
	}
	t.Run("work another acknowledgment cleared after the listing", func(t *testing.T) {
		n, ends, f := setup(t)
		ends.beforeReread = func() {
			if err := n.repo.AcknowledgeKeyDeletion(t.Context(), f.target); err != nil {
				t.Fatal(err)
			}
		}
		if err := reconcileEnds(t.Context(), ends, ends, cutKeys{n.keys, n.cuts}); err != nil {
			t.Fatal(err)
		}
		if n.physical() != 0 || len(n.endAcks) != 0 {
			t.Fatalf("physical=%d end acks=%+v; want no effect for cleared work", n.physical(), n.endAcks)
		}
	})
	t.Run("a reread naming another issuance", func(t *testing.T) {
		n, ends, _ := setup(t)
		ends.alterID = "adopted"
		ends.alter = func(lookup int, end *storage.IssuanceEnd) {
			if lookup == 2 {
				end.ID = "other"
			}
		}
		err := reconcileEnds(t.Context(), ends, ends, cutKeys{n.keys, n.cuts})
		if !errors.Is(err, credential.ErrSchema) || n.physical() != 0 || len(n.endAcks) != 0 {
			t.Fatalf("recovery = %v, physical=%d acks=%+v; want ErrSchema and no effect", err, n.physical(), n.endAcks)
		}
	})
	for name, listing := range map[string][]issuance.ID{
		"unsorted":  {"zeta", "adopted"},
		"duplicate": {"adopted", "adopted"},
		"empty ID":  {"", "adopted"},
		"NUL":       {"adopted", "adopted\x00"},
		"invalid":   {"adopted", "\xff"},
	} {
		t.Run("a malformed listing: "+name, func(t *testing.T) {
			n, ends, _ := setup(t)
			ends.list = func(context.Context) ([]issuance.ID, error) { return listing, nil }
			err := reconcileEnds(t.Context(), ends, ends, cutKeys{n.keys, n.cuts})
			if !errors.Is(err, credential.ErrSchema) || n.physical() != 0 || len(n.endAcks) != 0 || ends.lookups != 0 {
				t.Fatalf("recovery = %v, physical=%d acks=%+v lookups=%d; want ErrSchema before any read", err, n.physical(), n.endAcks, ends.lookups)
			}
		})
	}
	t.Run("a failed listing", func(t *testing.T) {
		n, ends, _ := setup(t)
		failure := errors.New("listing unavailable")
		ends.list = func(context.Context) ([]issuance.ID, error) { return []issuance.ID{"adopted"}, failure }
		err := reconcileEnds(t.Context(), ends, ends, cutKeys{n.keys, n.cuts})
		if !errors.Is(err, failure) || n.physical() != 0 || ends.lookups != 0 {
			t.Fatalf("recovery = %v, physical=%d lookups=%d; want the failure and no effect", err, n.physical(), ends.lookups)
		}
	})
	t.Run("a listed end that vanished", func(t *testing.T) {
		n, ends, _ := setup(t)
		ends.list = func(context.Context) ([]issuance.ID, error) { return []issuance.ID{"absent", "adopted"}, nil }
		err := reconcileEnds(t.Context(), ends, ends, cutKeys{n.keys, n.cuts})
		if !errors.Is(err, storage.ErrNotFound) || len(n.endAcks) != 1 {
			t.Fatalf("recovery = %v, acks=%+v; want ErrNotFound and the other end finished", err, n.endAcks)
		}
	})
}

// cancelKeys cancels the recovery once its first effect is done.
type cancelKeys struct {
	cutKeys
	cancel context.CancelFunc
}

func (k cancelKeys) Retire(ctx context.Context, id key.AllocationID, keyID string) error {
	defer k.cancel()
	return k.cutKeys.Retire(ctx, id, keyID)
}

func TestRecoverIssuanceEndsCancellation(t *testing.T) {
	n := open(t, t.TempDir(), cuts{})
	defer n.stop(t)
	legacy := legacyHolder(t, n)
	adopted := adoptedGrant(t, n)
	ctx, cancel := context.WithCancel(t.Context())
	ends := &staleEnds{cutRepository: cutRepository{n.repo, n.cuts}}
	err := reconcileEnds(ctx, ends, ends, cancelKeys{cutKeys{n.keys, n.cuts}, cancel})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("recovery = %v; want cancellation", err)
	}
	// "adopted" sorts first: its Retire is done and acknowledged, and the
	// legacy end is not even read after the cancellation.
	if !slices.EqualFunc(n.endAcks, []storage.IssuanceKeyDeletions{ackOf(t, adopted)}, equalKeys) || n.physical() != 1 || !n.signs(t, legacy.target) || ends.lookups != 2 {
		t.Fatalf("end acks=%+v physical=%d; want only the effect done before cancellation", n.endAcks, n.physical())
	}
}

func TestRecoverIssuanceEndsWithoutKeyStore(t *testing.T) {
	n := open(t, t.TempDir(), cuts{})
	defer n.stop(t)
	repo := cutRepository{n.repo, n.cuts}
	if err := reconcileEnds(t.Context(), repo, repo, nil); err != nil {
		t.Fatalf("recovery without work = %v; want nil", err)
	}
	legacyHolder(t, n)
	if err := reconcileEnds(t.Context(), repo, repo, nil); !errors.Is(err, errconfig.ErrConfig) {
		t.Fatalf("recovery = %v; want ErrConfig", err)
	}
	ids, err := n.repo.ListPendingIssuanceEnds(t.Context())
	if err != nil || !slices.Equal(ids, []issuance.ID{"legacy"}) {
		t.Fatalf("pending ends = %q, %v; want the work kept", ids, err)
	}
}

// TestRecoverIssuanceEndsProperty draws the kinds of terminal work and one
// interruption of the first recovery, then checks that a fresh image over
// the reopened stores finishes everything and a later pass has nothing to do.
func TestRecoverIssuanceEndsProperty(t *testing.T) {
	setups := []func(*testing.T, *image) fixture{legacyHolder, adoptedGrant, abortedHolder}
	rapid.Check(t, func(rt *rapid.T) {
		dir, err := os.MkdirTemp(t.TempDir(), "image")
		if err != nil {
			rt.Fatal(err)
		}
		chosen := rapid.SliceOfNDistinct(rapid.IntRange(0, len(setups)-1), 1, len(setups), rapid.ID[int]).Draw(rt, "kinds")
		c := cuts{}
		at := []*cut{&c.effect, &c.allocationAck, &c.endAck}
		*at[rapid.IntRange(0, len(at)-1).Draw(rt, "call")] = rapid.SampledFrom([]cut{uncut, before, after}).Draw(rt, "cut")
		first := open(t, dir, c)
		var fixtures []fixture
		for _, n := range chosen {
			fixtures = append(fixtures, setups[n](t, first))
		}
		if err := first.recover(t.Context()); err != nil && !errors.Is(err, errLost) && !errors.Is(err, context.Canceled) {
			rt.Fatalf("interrupted recovery = %v; want only the injected interruption", err)
		}
		first.stop(t)

		second := open(t, dir, cuts{})
		if err := second.recover(t.Context()); err != nil {
			rt.Fatalf("recovery after reopening = %v", err)
		}
		for _, f := range fixtures {
			assertRecovered(t, second, f)
		}
		if len(second.releases) > 1 || len(second.allocationAcks) > 1 {
			rt.Fatalf("release=%q allocation acks=%q; want at most one each", second.releases, second.allocationAcks)
		}
		second.stop(t)
		third := open(t, dir, cuts{})
		defer third.stop(t)
		if err := third.recover(t.Context()); err != nil || third.counts() != (counts{}) {
			rt.Fatalf("clean pass = %v, %+v; want no calls", err, third.counts())
		}
	})
}

// An injected Ends that returns anything but a valid retained decision,
// on the first read or on the reread under reservation, authorizes no
// effect or acknowledgment for that decision; a valid decision still
// finishes.
func TestRecoverIssuanceEndsRefusesInvalidDecisions(t *testing.T) {
	for name, invalid := range map[string]func(*storage.IssuanceEnd){
		"new decision":         func(e *storage.IssuanceEnd) { e.NewDecision = true },
		"nonterminal state":    func(e *storage.IssuanceEnd) { e.State = issuance.StateStarted },
		"unknown mode":         func(e *storage.IssuanceEnd) { e.Mode = "unknown" },
		"repeated holder role": func(e *storage.IssuanceEnd) { e.HolderKeys = append(e.HolderKeys, e.GrantKeys[0], e.GrantKeys[0]) },
		"empty grant role":     func(e *storage.IssuanceEnd) { e.GrantKeys = append([]string{""}, e.GrantKeys...) },
	} {
		for _, read := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s on read %d", name, read), func(t *testing.T) {
				n := open(t, t.TempDir(), cuts{})
				defer n.stop(t)
				adopted := adoptedGrant(t, n)
				legacy := legacyHolder(t, n)
				ends := &staleEnds{cutRepository: cutRepository{n.repo, n.cuts}, alterID: adopted.id}
				ends.alter = func(lookup int, end *storage.IssuanceEnd) {
					if lookup == read {
						invalid(end)
					}
				}
				err := reconcileEnds(t.Context(), ends, ends, cutKeys{n.keys, n.cuts})
				if !errors.Is(err, credential.ErrSchema) {
					t.Fatalf("recovery = %v; want ErrSchema", err)
				}
				if len(n.retires) != 0 || !n.signs(t, adopted.target) {
					t.Fatalf("retires=%q; want no effect on the refused decision", n.retires)
				}
				if !slices.EqualFunc(n.endAcks, []storage.IssuanceKeyDeletions{ackOf(t, legacy)}, equalKeys) || n.signs(t, legacy.target) {
					t.Fatalf("end acks=%+v; want only the valid decision finished", n.endAcks)
				}
			})
		}
	}
}
