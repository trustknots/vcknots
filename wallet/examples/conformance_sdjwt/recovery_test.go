package main

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/profile/haip"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
	"go.etcd.io/bbolt"
)

// The tests here stop a Wallet at one durable boundary of a key allocation,
// close both the bbolt Repository and the bbolt key store, and continue in
// a new process image: new stores opened on the same files, a new Wallet and
// only what a host saved before the stop.

// errLost stands for a reply the caller never received.
var errLost = errors.New("reply lost")

// cut says where an injected interruption falls relative to a call's own
// commit: before means the call never reached its store, after means the
// store committed and its reply was lost.
type cut int

const (
	uncut cut = iota
	before
	after
)

// interrupt fails a call at its cut and reports whether the call proceeds to the store.
func interrupt(c cut) (proceed bool, err error) {
	switch c {
	case before:
		return false, context.Canceled
	case after:
		return true, errLost
	}
	return true, nil
}

// cuts are the interruptions one process image injects and the calls that
// reached its key store, with the batch whose reply was lost.
type cuts struct {
	prepare, record, acknowledge       cut
	allocate, release, retire          cut
	keyCalls                           int
	allocations, releases, retirements []string
	lost                               []key.Ref
}

// cutKeys is the durable key store with injected interruptions. It records
// every call that reached the store.
type cutKeys struct {
	*diskKeys
	*cuts
}

func (s cutKeys) Algorithms(ctx context.Context) ([]key.Algorithm, error) {
	s.keyCalls++
	return s.diskKeys.Algorithms(ctx)
}

func (s cutKeys) Generate(ctx context.Context, spec key.Spec) ([]key.Ref, error) {
	s.keyCalls++
	return s.diskKeys.Generate(ctx, spec)
}

func (s cutKeys) Sign(ctx context.Context, id string, alg key.Algorithm, input []byte) ([]byte, error) {
	s.keyCalls++
	return s.diskKeys.Sign(ctx, id, alg, input)
}

func (s cutKeys) Delete(ctx context.Context, ids ...string) error {
	s.keyCalls++
	return s.diskKeys.Delete(ctx, ids...)
}

func (s cutKeys) Allocate(ctx context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	s.keyCalls++
	proceed, cutErr := interrupt(s.allocate)
	if !proceed {
		return nil, cutErr
	}
	s.allocations = append(s.allocations, string(id))
	refs, err := s.diskKeys.Allocate(ctx, id, spec)
	if err == nil && cutErr != nil {
		s.cuts.lost = refs
		return nil, cutErr
	}
	return refs, err
}

func (s cutKeys) Release(ctx context.Context, id key.AllocationID) error {
	s.keyCalls++
	proceed, cutErr := interrupt(s.release)
	if !proceed {
		return cutErr
	}
	s.releases = append(s.releases, string(id))
	return errors.Join(s.diskKeys.Release(ctx, id), cutErr)
}

func (s cutKeys) Retire(ctx context.Context, id key.AllocationID, keyID string) error {
	s.keyCalls++
	proceed, cutErr := interrupt(s.retire)
	if !proceed {
		return cutErr
	}
	s.retirements = append(s.retirements, string(id)+" "+keyID)
	return errors.Join(s.diskKeys.Retire(ctx, id, keyID), cutErr)
}

// cutRepository is the bbolt Repository with injected interruptions.
type cutRepository struct {
	*bolt.Repository
	*cuts
}

func (r cutRepository) BeginKeyAllocation(ctx context.Context, a wallet.KeyAllocation) (wallet.KeyAllocation, error) {
	proceed, cutErr := interrupt(r.prepare)
	if !proceed {
		return wallet.KeyAllocation{}, cutErr
	}
	prepared, err := r.Repository.BeginKeyAllocation(ctx, a)
	if err != nil {
		return prepared, err
	}
	return prepared, cutErr
}

func (r cutRepository) RecordAllocatedKeys(ctx context.Context, id key.AllocationID, keys []string) (wallet.KeyAllocation, error) {
	proceed, cutErr := interrupt(r.record)
	if !proceed {
		return wallet.KeyAllocation{}, cutErr
	}
	recorded, err := r.Repository.RecordAllocatedKeys(ctx, id, keys)
	if err != nil {
		return recorded, err
	}
	return recorded, cutErr
}

func (r cutRepository) AcknowledgeKeyRelease(ctx context.Context, id key.AllocationID) (wallet.KeyAllocation, error) {
	proceed, cutErr := interrupt(r.acknowledge)
	if !proceed {
		return wallet.KeyAllocation{}, cutErr
	}
	a, err := r.Repository.AcknowledgeKeyRelease(ctx, id)
	if err != nil {
		return a, err
	}
	return a, cutErr
}

// image is one process image of the example Wallet over the stores in dir.
type image struct {
	*cuts
	repo   *bolt.Repository
	keys   *diskKeys
	wallet *wallet.Wallet
	issuer *oid4vci.Client
	http   *http.Client
}

// start opens the stores in dir and composes the standard profile with DPoP,
// as newRuntime does, around stores that inject c.
func start(t *testing.T, f tlsFixture, dir string, c cuts) *image {
	t.Helper()
	keys, err := openKeys(filepath.Join(dir, "keys.db"))
	require.NoError(t, err)
	repo, err := bolt.Open(filepath.Join(dir, "credentials.db"))
	require.NoError(t, err)
	client, err := httpClient(f.certPath)
	require.NoError(t, err)
	client.Transport.(*http.Transport).DialContext = (&net.Dialer{}).DialContext //nolint:errcheck // httpClient constructs an *http.Transport.
	certs, err := certificates(f.certPath)
	require.NoError(t, err)
	var trusted []trust.Root
	for _, cert := range certs {
		trusted = append(trusted, trust.Root{Certificate: cert.Raw})
	}
	roots, err := static.New(map[trust.Purpose][]trust.Root{trust.PurposeIssuerKeys: trusted, trust.PurposeStatusLists: trusted})
	require.NoError(t, err)
	n := &image{cuts: &c, repo: repo, keys: keys, http: client}
	wo, vci, _, err := haip.Preset(haip.Config{Repository: cutRepository{repo, n.cuts}, Keys: cutKeys{keys, n.cuts}, Roots: roots, HTTPClient: client, Logger: slog.New(slog.DiscardHandler)})
	require.NoError(t, err)
	vci.RequireClientAuthentication, vci.RequirePAR, vci.RequireScopeAuthorization, vci.RequireAuthorizationResponseIssuer = false, false, false, false
	vci.DPoP = oid4vci.DPoPPolicyRequired
	n.wallet, err = wallet.New(wo)
	require.NoError(t, err)
	n.issuer, err = oid4vci.New(n.wallet, vci)
	require.NoError(t, err)
	return n
}

// stop closes every store of the image, as a process exit would.
func (n *image) stop(t *testing.T) {
	t.Helper()
	n.http.CloseIdleConnections()
	require.NoError(t, errors.Join(n.repo.Close(), n.keys.Close()))
}

// physical returns every allocation the key store journal holds and the number of private keys it holds.
func (n *image) physical(t *testing.T) (map[string]diskAllocation, int) {
	t.Helper()
	allocations := map[string]diskAllocation{}
	held := 0
	require.NoError(t, n.keys.db.View(func(tx *bbolt.Tx) error {
		held = tx.Bucket(keysBucket).Stats().KeyN
		return tx.Bucket(allocationsBucket).ForEach(func(id, raw []byte) error {
			var a diskAllocation
			if err := json.Unmarshal(raw, &a); err != nil {
				return err
			}
			allocations[string(id)] = a
			return nil
		})
	}))
	return allocations, held
}

// saved is the issuance checkpoint a host stores, as bytes.
func saved(t *testing.T, is *issuance.Issuance) []byte {
	t.Helper()
	raw, err := json.Marshal(is.Record())
	require.NoError(t, err)
	return raw
}

// restored rebuilds an issuance from a host checkpoint.
func restored(t *testing.T, raw []byte) *issuance.Issuance {
	t.Helper()
	var rec issuance.Record
	require.NoError(t, json.Unmarshal(raw, &rec))
	is, err := issuance.Restore(rec)
	require.NoError(t, err)
	return is
}

var holderSpec = key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding}

func holderAllocation(is *issuance.Issuance) key.AllocationID {
	return key.AllocationID("issuance/" + string(is.ID()) + "/holder")
}

// proves signs through the Wallet's holder proof entry point with every
// bound key and verifies each signature with the key's own public key.
func proves(t *testing.T, w *wallet.Wallet, is *issuance.Issuance, refs []key.Ref) {
	t.Helper()
	for _, ref := range refs {
		signature, err := w.Issuances().SignHolderProof(t.Context(), is, ref.ID, []byte("holder proof"))
		require.NoError(t, err)
		require.NoError(t, ref.VerifySignature([]byte("holder proof"), signature))
	}
}

func keyIDs(refs []key.Ref) []string {
	ids := make([]string, len(refs))
	for n, ref := range refs {
		ids[n] = ref.ID
	}
	return ids
}

func allocation(t *testing.T, n *image, id key.AllocationID) wallet.KeyAllocation {
	t.Helper()
	a, ok, err := n.repo.LookupKeyAllocation(t.Context(), id)
	require.NoError(t, err)
	require.True(t, ok, "allocation %s is not recorded", id)
	return a
}

// A holder key allocation interrupted before, inside or after its physical
// commit continues in a new process image with the saved issuance: the
// retry creates the batch at most once, the reopened Repository records it,
// and the keys sign through the Wallet's holder proof entry point.
func TestHolderAllocationRecoversAfterReopen(t *testing.T) {
	cleanEnvironment(t)
	f := newTLSFixture(t, http.NotFoundHandler())
	for _, tc := range []struct {
		name string
		cut  cuts
		// intent, batch and recorded are the state the reopen finds: a durable
		// intent, a physical batch, and the batch recorded in the Repository.
		intent, batch, recorded bool
		// lost says a store committed the interrupted call and its reply was lost.
		lost bool
	}{
		{name: "before durable intent", cut: cuts{prepare: before}},
		{name: "after durable intent before reply", cut: cuts{prepare: after}, intent: true, lost: true},
		{name: "before physical commit", cut: cuts{allocate: before}, intent: true},
		{name: "after physical commit before reply", cut: cuts{allocate: after}, intent: true, batch: true, lost: true},
		{name: "after the batch is recorded before reply", cut: cuts{record: after}, intent: true, batch: true, recorded: true, lost: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := privateTempDir(t)
			first := start(t, f, dir, tc.cut)
			is, err := first.wallet.Issuances().Begin(f.server.URL, []string{"urn:example:degree"})
			require.NoError(t, err)
			checkpoint := saved(t, is)
			refs, err := first.wallet.Issuances().BindKeys(t.Context(), is, holderSpec)
			cause := context.Canceled
			if tc.lost {
				cause = errLost
			}
			require.ErrorIs(t, err, cause, "the caller keeps the interruption's own cause")
			require.Empty(t, refs, "an interrupted allocation returns no partial batch")
			require.Empty(t, is.BoundKeys())
			lost := first.lost
			first.stop(t)

			require.Equal(t, tc.batch, len(first.allocations) == 1, "calls that reached the key store")
			second := start(t, f, dir, cuts{})
			id := holderAllocation(is)
			a, ok, err := second.repo.LookupKeyAllocation(t.Context(), id)
			require.NoError(t, err)
			require.Equal(t, tc.intent, ok, "durable intent after reopen")
			journal, held := second.physical(t)
			if ok {
				require.Equal(t, wallet.KeyAllocationPending, a.State)
				if tc.recorded {
					require.Equal(t, journal[string(id)].Keys, a.Keys, "the Repository recorded the batch before the reply was lost")
				} else {
					require.Empty(t, a.Keys, "the Repository never learned the batch")
				}
			}
			if tc.batch {
				require.Len(t, journal, 1)
				if lost != nil {
					require.Equal(t, keyIDs(lost), journal[string(id)].Keys)
				}
				require.Equal(t, 2, held)
			} else {
				require.Empty(t, journal)
				require.Zero(t, held)
			}

			retry := restored(t, checkpoint)
			if tc.intent {
				// The recorded intent fixes the Spec: another one reuses no batch and creates none.
				_, err = second.wallet.Issuances().BindKeys(t.Context(), retry, key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding})
				require.Error(t, err)
				again, againHeld := second.physical(t)
				require.Equal(t, journal, again)
				require.Equal(t, held, againHeld)
				retry = restored(t, checkpoint)
			}
			refs, err = second.wallet.Issuances().BindKeys(t.Context(), retry, holderSpec)
			require.NoError(t, err)
			if tc.batch {
				require.Equal(t, journal[string(id)].Keys, keyIDs(refs), "the retry returns the batch committed before the lost reply")
			}
			require.Equal(t, []string{string(id)}, second.allocations)
			journal, held = second.physical(t)
			require.Len(t, journal, 1)
			require.Equal(t, keyIDs(refs), journal[string(id)].Keys)
			require.Equal(t, 2, held)
			require.Equal(t, keyIDs(refs), allocation(t, second, id).Keys)
			proves(t, second.wallet, retry, refs)
			bound := saved(t, retry)
			second.stop(t)

			third := start(t, f, dir, cuts{})
			defer third.stop(t)
			reloaded := restored(t, bound)
			require.Equal(t, refs, reloaded.BoundKeys())
			proves(t, third.wallet, reloaded, reloaded.BoundKeys())
			require.Empty(t, third.allocations)
		})
	}
}

// issued is the Credential Response a local issuer returns for refs: one
// SD-JWT VC bound to each key.
func issued(t *testing.T, f tlsFixture, refs []key.Ref) wallet.Batch {
	t.Helper()
	batch := wallet.Batch{Format: "dc+sd-jwt", ConfigurationID: "degree"}
	for _, ref := range refs {
		var public map[string]any
		require.NoError(t, json.Unmarshal(ref.Public.JWK(), &public))
		batch.Credentials = append(batch.Credentials, boundCredential(t, f, public))
	}
	return batch
}

func boundKeysOf(t *testing.T, w *wallet.Wallet) []string {
	t.Helper()
	rows, err := w.Credentials().List(t.Context())
	require.NoError(t, err)
	var bound []string
	for _, row := range rows {
		bound = append(bound, row.Record().BoundKey)
	}
	slices.Sort(bound)
	return bound
}

// adopted begins an issuance, binds two holder keys and stores their
// credentials, returning the issuance, its keys and the checkpoint the host
// saved after binding.
func adopted(t *testing.T, f tlsFixture, n *image) (*issuance.Issuance, []key.Ref, []byte, []credential.ID) {
	t.Helper()
	is, err := n.wallet.Issuances().Begin(f.server.URL, []string{"urn:example:degree"})
	require.NoError(t, err)
	refs, err := n.wallet.Issuances().BindKeys(t.Context(), is, holderSpec)
	require.NoError(t, err)
	checkpoint := saved(t, is)
	result, err := n.wallet.Issuances().ReceiveIssuedBatch(t.Context(), is, issued(t, f, refs))
	require.NoError(t, err)
	require.Len(t, result.Events, 2)
	require.Equal(t, wallet.KeyAllocationAdopted, allocation(t, n, holderAllocation(is)).State)
	stored := make([]credential.ID, len(result.Events))
	for i, event := range result.Events {
		stored[i] = event.ID
	}
	return is, refs, checkpoint, stored
}

// A host that stopped after the Repository adopted the batch and before it
// saved the issuance retries from its earlier checkpoint. The Wallet reports
// the stored result, creates no batch and keeps the adopted keys.
func TestAdoptionRecoversWithoutHostCheckpoint(t *testing.T) {
	cleanEnvironment(t)
	f := newTLSFixture(t, http.NotFoundHandler())
	dir := privateTempDir(t)
	first := start(t, f, dir, cuts{})
	is, refs, checkpoint, stored := adopted(t, f, first)
	batch := issued(t, f, refs)
	first.stop(t)

	second := start(t, f, dir, cuts{})
	defer second.stop(t)
	retry := restored(t, checkpoint)
	require.Equal(t, refs, retry.BoundKeys())
	result, err := second.wallet.Issuances().ReceiveIssuedBatch(t.Context(), retry, batch)
	// The completed decision is reported again, without its events or any key work.
	require.ErrorIs(t, err, issuance.ErrTransition)
	require.Empty(t, result.Events)
	require.NotNil(t, result.Terminal)
	require.False(t, result.Terminal.NewDecision)
	require.Equal(t, issuance.StateCompleted, result.Terminal.State)
	require.Equal(t, stored, result.Terminal.CredentialIDs)
	require.Empty(t, result.Terminal.HolderKeys)
	require.NoError(t, second.wallet.ReconcileKeyCleanup(t.Context()))
	require.Empty(t, second.allocations)
	require.Empty(t, second.releases)
	require.Empty(t, second.retirements)
	a := allocation(t, second, holderAllocation(is))
	require.Equal(t, wallet.KeyAllocationAdopted, a.State)
	require.Equal(t, keyIDs(refs), a.Keys)
	want := keyIDs(refs)
	slices.Sort(want)
	require.Equal(t, want, boundKeysOf(t, second.wallet))
	journal, held := second.physical(t)
	require.Len(t, journal, 1)
	require.Equal(t, 2, held)
	for _, ref := range refs {
		signature, err := second.wallet.Issuances().GrantKeyStore().Sign(t.Context(), ref.ID, ref.Algorithm, []byte("adopted"))
		require.NoError(t, err)
		require.NoError(t, ref.VerifySignature([]byte("adopted"), signature))
	}
}

func releasesOf(t *testing.T, n *image) []key.AllocationID {
	t.Helper()
	ids, err := n.repo.ListKeyReleases(t.Context())
	require.NoError(t, err)
	return ids
}

// An aborted allocation is released by the Wallet's cleanup entry point in
// later process images, without the issuance or its checkpoint: the
// Repository keeps the release queued before the physical release and after
// it until the acknowledgement commits, every retry names the same
// allocation, and the release tombstone fences a retry from a stale
// checkpoint, which creates no key.
func TestAbortedAllocationReleasesAcrossReopens(t *testing.T) {
	cleanEnvironment(t)
	f := newTLSFixture(t, http.NotFoundHandler())
	dir := privateTempDir(t)
	first := start(t, f, dir, cuts{release: before})
	is, err := first.wallet.Issuances().Begin(f.server.URL, []string{"urn:example:degree"})
	require.NoError(t, err)
	fresh := saved(t, is)
	refs, err := first.wallet.Issuances().BindKeys(t.Context(), is, holderSpec)
	require.NoError(t, err)
	_, err = first.wallet.Issuances().Fail(t.Context(), is, errors.New("holder declined"))
	require.ErrorIs(t, err, context.Canceled)
	id := holderAllocation(is)
	first.stop(t)

	// The abort is durable and the keys still exist.
	second := start(t, f, dir, cuts{release: after})
	require.Equal(t, wallet.KeyAllocationAborted, allocation(t, second, id).State)
	require.Equal(t, []key.AllocationID{id}, releasesOf(t, second))
	journal, held := second.physical(t)
	require.False(t, journal[string(id)].Released)
	require.Equal(t, 2, held)
	require.ErrorIs(t, second.wallet.ReconcileKeyCleanup(t.Context()), errLost)
	require.Equal(t, []string{string(id)}, second.releases)
	end, ok, err := second.repo.LookupIssuanceEnd(t.Context(), is.ID())
	require.NoError(t, err)
	require.True(t, ok)
	require.ElementsMatch(t, keyIDs(refs), end.HolderKeys)
	second.stop(t)

	// The store released the batch; the Repository has not acknowledged it.
	third := start(t, f, dir, cuts{acknowledge: after})
	require.Equal(t, wallet.KeyAllocationAborted, allocation(t, third, id).State)
	require.Equal(t, []key.AllocationID{id}, releasesOf(t, third))
	journal, held = third.physical(t)
	require.True(t, journal[string(id)].Released)
	require.Zero(t, held)
	for _, ref := range refs {
		_, err := third.keys.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("released"))
		require.ErrorIs(t, err, key.ErrInvalidated)
	}
	require.ErrorIs(t, third.wallet.ReconcileKeyCleanup(t.Context()), errLost)
	require.Equal(t, []string{string(id)}, third.releases, "a repeat release names the same allocation")
	third.stop(t)

	// The acknowledgement committed before its reply was lost.
	fourth := start(t, f, dir, cuts{})
	defer fourth.stop(t)
	require.Equal(t, wallet.KeyAllocationReleased, allocation(t, fourth, id).State)
	require.Empty(t, releasesOf(t, fourth))
	require.NoError(t, fourth.wallet.ReconcileKeyCleanup(t.Context()))
	require.Empty(t, fourth.releases)
	pending, err := fourth.repo.ListPendingIssuanceEnds(t.Context())
	require.NoError(t, err)
	require.Empty(t, pending)
	stale := restored(t, fresh)
	_, err = fourth.wallet.Issuances().BindKeys(t.Context(), stale, holderSpec)
	require.ErrorIs(t, err, issuance.ErrTransition)
	require.Empty(t, stale.BoundKeys())
	require.Empty(t, fourth.allocations, "a stale checkpoint creates no key")
	_, err = fourth.keys.Allocate(t.Context(), id, holderSpec)
	require.ErrorIs(t, err, key.ErrInvalidated, "the store fences the released allocation")
	after, held := fourth.physical(t)
	require.Equal(t, journal, after)
	require.Zero(t, held)
}

// snapshot is the state a refused write must leave unchanged.
type snapshot struct {
	bound      []string
	allocation wallet.KeyAllocation
	grantKeys  []string
	releases   []key.AllocationID
	journal    map[string]diskAllocation
	held       int
}

func snapshotOf(t *testing.T, n *image, id key.AllocationID) snapshot {
	t.Helper()
	grantKeys, err := n.repo.ListPendingKeyDeletions(t.Context())
	require.NoError(t, err)
	journal, held := n.physical(t)
	return snapshot{boundKeysOf(t, n.wallet), allocation(t, n, id), grantKeys, releasesOf(t, n), journal, held}
}

// After a reopen, only the issuance that owns a pending allocation adopts its
// keys, and only into a holder slot: a standalone import and another
// issuance are refused and change no credential, grant, allocation or key.
func TestPendingAllocationAuthorityAfterReopen(t *testing.T) {
	cleanEnvironment(t)
	f := newTLSFixture(t, http.NotFoundHandler())
	dir := privateTempDir(t)
	first := start(t, f, dir, cuts{})
	is, err := first.wallet.Issuances().Begin(f.server.URL, []string{"urn:example:degree"})
	require.NoError(t, err)
	refs, err := first.wallet.Issuances().BindKeys(t.Context(), is, holderSpec)
	require.NoError(t, err)
	checkpoint := saved(t, is)
	id := holderAllocation(is)
	first.stop(t)

	second := start(t, f, dir, cuts{})
	before := snapshotOf(t, second, id)
	require.Equal(t, wallet.KeyAllocationPending, before.allocation.State)
	require.Equal(t, keyIDs(refs), before.allocation.Keys)
	batch := issued(t, f, refs)

	// A standalone import has no allocation authority, even holding the key.
	_, err = second.wallet.Credentials().Import(t.Context(), batch.Credentials[0], "dc+sd-jwt", refs[0])
	require.ErrorIs(t, err, wallet.ErrConflict)
	require.Equal(t, before, snapshotOf(t, second, id))

	// Another issuance cannot take the owner's keys: it never bound them.
	other, err := second.wallet.Issuances().Begin(f.server.URL, []string{"urn:example:degree"})
	require.NoError(t, err)
	_, err = second.wallet.Issuances().ReceiveIssuedBatch(t.Context(), other, batch)
	require.ErrorIs(t, err, credential.ErrRefused)
	require.Equal(t, before, snapshotOf(t, second, id))
	second.stop(t)

	third := start(t, f, dir, cuts{})
	defer third.stop(t)
	require.Equal(t, before, snapshotOf(t, third, id))
	owner := restored(t, checkpoint)
	result, err := third.wallet.Issuances().ReceiveIssuedBatch(t.Context(), owner, batch)
	require.NoError(t, err)
	require.Len(t, result.Events, 2)
	a := allocation(t, third, id)
	require.Equal(t, wallet.KeyAllocationAdopted, a.State)
	require.Equal(t, keyIDs(refs), a.Keys)
	want := keyIDs(refs)
	slices.Sort(want)
	require.Equal(t, want, boundKeysOf(t, third.wallet))
	require.Empty(t, third.allocations)
}

func signs(t *testing.T, n *image, ref key.Ref) {
	t.Helper()
	signature, err := n.wallet.Issuances().GrantKeyStore().Sign(t.Context(), ref.ID, ref.Algorithm, []byte("sibling"))
	require.NoError(t, err)
	require.NoError(t, ref.VerifySignature([]byte("sibling"), signature))
}

// Deleting one credential of an adopted batch retires its key alone. A
// retirement whose reply was lost is replayed by the cleanup entry point of
// a later process image with the same allocation and key; a late release of
// the whole batch is refused; the sibling key keeps signing.
func TestMemberRetirementKeepsSiblingAcrossReopens(t *testing.T) {
	cleanEnvironment(t)
	f := newTLSFixture(t, http.NotFoundHandler())
	dir := privateTempDir(t)
	first := start(t, f, dir, cuts{})
	is, refs, _, stored := adopted(t, f, first)
	id := holderAllocation(is)
	first.stop(t)

	second := start(t, f, dir, cuts{retire: after})
	deleted, err := second.wallet.Credentials().Get(t.Context(), stored[0])
	require.NoError(t, err)
	retired := slices.IndexFunc(refs, func(ref key.Ref) bool { return ref.ID == deleted.Record().BoundKey })
	require.NotEqual(t, -1, retired)
	sibling := refs[1-retired]
	keyCalls := second.keyCalls
	event, err := second.wallet.Credentials().Delete(t.Context(), stored[0])
	require.NoError(t, err)
	require.Equal(t, credential.DeletionEvent{ID: stored[0], Dataset: deleted.Record().Dataset}, event)
	require.Equal(t, keyCalls, second.keyCalls, "Delete calls no key store operation")
	require.Equal(t, []string{sibling.ID}, boundKeysOf(t, second.wallet))
	pending, err := second.repo.ListPendingKeyDeletions(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{refs[retired].ID}, pending)
	require.Empty(t, releasesOf(t, second))

	err = second.wallet.ReconcileKeyCleanup(t.Context())
	require.ErrorIs(t, err, errLost)
	require.EqualError(t, err, "retire allocated key: reply lost")
	want := []string{string(id) + " " + refs[retired].ID}
	require.Equal(t, want, second.retirements)
	second.stop(t)

	third := start(t, f, dir, cuts{})
	pending, err = third.repo.ListPendingKeyDeletions(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{refs[retired].ID}, pending, "the Repository has not acknowledged the retirement")
	journal, held := third.physical(t)
	require.Equal(t, []string{refs[retired].ID}, journal[string(id)].Retired)
	require.Equal(t, 1, held)
	require.Error(t, third.keys.Release(t.Context(), id), "a late batch release removes nothing from an adopted batch")
	_, err = third.keys.Allocate(t.Context(), id, holderSpec)
	require.ErrorIs(t, err, key.ErrInvalidated, "a retired batch is never returned again")
	signs(t, third, sibling)
	require.NoError(t, third.wallet.ReconcileKeyCleanup(t.Context()))
	require.Equal(t, want, third.retirements, "the replay names the same allocation and key")
	third.stop(t)

	fourth := start(t, f, dir, cuts{})
	defer fourth.stop(t)
	pending, err = fourth.repo.ListPendingKeyDeletions(t.Context())
	require.NoError(t, err)
	require.Empty(t, pending)
	a := allocation(t, fourth, id)
	require.Equal(t, wallet.KeyAllocationAdopted, a.State)
	require.Equal(t, keyIDs(refs), a.Keys)
	require.Equal(t, []string{sibling.ID}, boundKeysOf(t, fourth.wallet))
	_, held = fourth.physical(t)
	require.Equal(t, 1, held)
	signs(t, fourth, sibling)
	_, err = fourth.keys.Sign(t.Context(), refs[retired].ID, refs[retired].Algorithm, []byte("retired"))
	require.ErrorIs(t, err, key.ErrInvalidated)
	require.NoError(t, fourth.wallet.ReconcileKeyCleanup(t.Context()))
	require.Empty(t, fourth.retirements)
	require.Empty(t, fourth.releases)
}

// issuerFixture is a local Credential Issuer for the pre-authorized grant
// that requires DPoP, counts its token and credential requests and records
// the keys the Wallet proved.
type issuerFixture struct {
	tlsFixture
	tokens, credentials atomic.Int32
	dpop, holder        atomic.Value // RFC 7638 thumbprints
}

func newIssuerFixture(t *testing.T) *issuerFixture {
	t.Helper()
	i := &issuerFixture{}
	i.tlsFixture = newTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		url := i.server.URL
		switch r.URL.Path {
		case "/.well-known/openid-credential-issuer":
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"credential_issuer": url, "credential_endpoint": url + "/credential", "credential_configurations_supported": map[string]any{"degree": map[string]any{"format": "dc+sd-jwt", "vct": "urn:example:degree", "cryptographic_binding_methods_supported": []string{"jwk"}, "proof_types_supported": map[string]any{"jwt": map[string]any{"proof_signing_alg_values_supported": []string{"ES256"}}}}}}))
		case "/.well-known/oauth-authorization-server":
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"grant_types_supported": []string{"urn:ietf:params:oauth:grant-type:pre-authorized_code"}, "issuer": url, "token_endpoint": url + "/token", "pre-authorized_grant_anonymous_access_supported": true, "dpop_signing_alg_values_supported": []string{"ES256"}}))
		case "/token":
			i.tokens.Add(1)
			proof, err := jose.ParseSignedCompact(r.Header.Get("DPoP"), []jose.SignatureAlgorithm{jose.ES256})
			require.NoError(t, err)
			public := proof.Signatures[0].Header.JSONWebKey
			_, err = proof.Verify(public.Key)
			require.NoError(t, err)
			i.dpop.Store(thumbprint(t, public.Key))
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "DPoP", "expires_in": 300, "refresh_token": "refresh"}))
		case "/credential":
			i.credentials.Add(1)
			checkSenderProof(t, r, url+"/credential", i.dpop.Load().(string)) //nolint:errcheck // The token request stored a thumbprint.
			var body struct {
				Proofs struct {
					JWT []string `json:"jwt"`
				} `json:"proofs"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			require.Len(t, body.Proofs.JWT, 1)
			proof, err := jose.ParseSignedCompact(body.Proofs.JWT[0], []jose.SignatureAlgorithm{jose.ES256})
			require.NoError(t, err)
			holder := proof.Signatures[0].Header.JSONWebKey
			_, err = proof.Verify(holder.Key)
			require.NoError(t, err)
			i.holder.Store(thumbprint(t, holder.Key))
			raw := boundCredential(t, i.tlsFixture, publicMap(t, *holder))
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"credentials": []any{map[string]any{"credential": string(raw)}}}))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	return i
}

func thumbprint(t *testing.T, public any) string {
	t.Helper()
	sum, err := (&jose.JSONWebKey{Key: public}).Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(sum)
}

func refThumbprint(t *testing.T, ref key.Ref) string {
	t.Helper()
	thumb, err := ref.Public.Thumbprint()
	require.NoError(t, err)
	return thumb
}

func (i *issuerFixture) offer(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"credential_issuer": i.server.URL, "credential_configuration_ids": []string{"degree"}, "grants": map[string]any{"urn:ietf:params:oauth:grant-type:pre-authorized_code": map[string]any{"pre-authorized_code": "code"}}})
	require.NoError(t, err)
	return "openid-credential-offer://?" + url.Values{"credential_offer": {string(raw)}}.Encode()
}

// A Flow whose DPoP or holder key allocation lost its reply continues from
// a saved checkpoint in a new process image. The retry uses the key the
// store committed, creates no other key, and repeats no token request; the
// interrupted allocations reach the issuer only once they succeed. The DPoP
// allocation belongs to the Flow, so the checkpoint saved before the call
// names it. The holder allocation belongs to the Issuance that
// RequestCredentials begins, so the host saves the checkpoint after the
// failed call, as it does after every call. The stored grant adopts the
// DPoP key because the token response carries a refresh token.
//
// This test assumes that host behaviour. A checkpoint saved only before
// RequestCredentials names no Issuance, so a retry from it begins another
// one and leaves the first holder allocation Pending without recorded keys,
// out of the cleanup operation's reach. That open gap is the credential
// request's to close; this test neither covers nor reproduces it.
func TestFlowAllocationsRecoverWithoutRepeatingExchange(t *testing.T) {
	cleanEnvironment(t)
	i := newIssuerFixture(t)
	dir := privateTempDir(t)

	first := start(t, i.tlsFixture, dir, cuts{allocate: after})
	flow, err := first.issuer.ReceiveOffer(t.Context(), i.offer(t))
	require.NoError(t, err)
	offered, err := flow.Checkpoint()
	require.NoError(t, err)
	require.ErrorIs(t, flow.RequestToken(t.Context(), ""), errLost)
	require.Zero(t, i.tokens.Load(), "no token request without the DPoP key")
	require.Len(t, first.lost, 1)
	dpop := first.lost[0]
	first.stop(t)

	second := start(t, i.tlsFixture, dir, cuts{})
	flow, err = second.issuer.Restore(offered)
	require.NoError(t, err)
	require.NoError(t, flow.RequestToken(t.Context(), ""))
	require.EqualValues(t, 1, i.tokens.Load())
	require.Equal(t, refThumbprint(t, dpop), i.dpop.Load(), "the token request proves the key committed before the lost reply")
	require.Len(t, second.allocations, 1)
	journal, held := second.physical(t)
	require.Len(t, journal, 1)
	require.Equal(t, 1, held)
	tokened, err := flow.Checkpoint()
	require.NoError(t, err)
	second.stop(t)

	third := start(t, i.tlsFixture, dir, cuts{allocate: after})
	flow, err = third.issuer.Restore(tokened)
	require.NoError(t, err)
	require.ErrorIs(t, flow.RequestCredentials(t.Context()), errLost)
	require.Zero(t, i.credentials.Load(), "no credential request without the holder key")
	require.Len(t, third.lost, 1)
	holder := third.lost[0]
	failed, err := flow.Checkpoint()
	require.NoError(t, err)
	third.stop(t)

	fourth := start(t, i.tlsFixture, dir, cuts{})
	flow, err = fourth.issuer.Restore(failed)
	require.NoError(t, err)
	require.NoError(t, flow.RequestCredentials(t.Context()))
	require.EqualValues(t, 1, i.tokens.Load(), "allocation retries never repeat the token exchange")
	require.EqualValues(t, 1, i.credentials.Load())
	require.Equal(t, refThumbprint(t, holder), i.holder.Load())
	require.Equal(t, []string{holder.ID}, boundKeysOf(t, fourth.wallet))
	journal, held = fourth.physical(t)
	require.Len(t, journal, 2)
	require.Equal(t, 2, held)
	for _, ref := range []key.Ref{dpop, holder} {
		a, ok, err := fourth.repo.KeyAllocationOf(t.Context(), ref.ID)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, wallet.KeyAllocationAdopted, a.State, "allocation %s", a.ID)
	}
	fourth.stop(t)

	fifth := start(t, i.tlsFixture, dir, cuts{})
	defer fifth.stop(t)
	require.NoError(t, fifth.wallet.ReconcileKeyCleanup(t.Context()))
	signs(t, fifth, holder)
	signs(t, fifth, dpop)
	require.Empty(t, fifth.allocations)
	require.Empty(t, fifth.releases)
}
