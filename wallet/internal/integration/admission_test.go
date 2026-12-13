package integration_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// admissionClock is the Repository's clock; the Wallet's verification clock stays fixed.
type admissionClock struct {
	mu        sync.Mutex
	now       time.Time
	forbidden bool
	t         *testing.T
}

func (c *admissionClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.forbidden {
		c.t.Error("a clockless recovery read the Repository clock")
	}
	return c.now
}

func (c *admissionClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now, c.forbidden = now, false
}

// Forbid fails the test on every read until the next Set.
func (c *admissionClock) Forbid() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forbidden = true
}

// countingAdmissions counts the writes an admitted issuance makes and can
// lose a committed reply or move the clock after a commit.
type countingAdmissions struct {
	*mem.Repository
	adds, admittedAdds, admittedEnds int
	loseAddReply                     bool
	afterAdd                         func()
}

func (r *countingAdmissions) Add(ctx context.Context, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, error) {
	r.adds++
	return r.Repository.Add(ctx, records, grant, id)
}

func (r *countingAdmissions) AddAdmitted(ctx context.Context, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, error) {
	r.admittedAdds++
	version, err := r.Repository.AddAdmitted(ctx, ref, records, grant, id)
	if r.afterAdd != nil {
		r.afterAdd()
	}
	if err == nil && r.loseAddReply {
		r.loseAddReply = false
		return 0, porterr.ErrUnavailable
	}
	return version, err
}

func (r *countingAdmissions) PutIssuanceEndAdmitted(ctx context.Context, ref issuance.AdmissionRef, request storage.IssuanceEndRequest) (storage.IssuanceEnd, error) {
	r.admittedEnds++
	return r.Repository.PutIssuanceEndAdmitted(ctx, ref, request)
}

type admissionFixture struct {
	keys      *useCaseKeys
	w         *wallet.Wallet
	repo      *countingAdmissions
	clock     *admissionClock
	ref       issuance.AdmissionRef
	admission storage.Admission
}

func newAdmissionFixture(t *testing.T) admissionFixture {
	t.Helper()
	o, _, _ := scenario.Options(t)
	keys := &useCaseKeys{AllocatingStore: o.Keys}
	o.Keys = keys
	clock := &admissionClock{now: repotest.AdmissionEpoch, t: t}
	repo := &countingAdmissions{Repository: mem.New(mem.WithClock(clock.Now))}
	o.Repository = repo
	o.AdmissionLifetime = 2 * time.Hour
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := repo.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	request := wallet.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), NotAfter: repotest.AdmissionEpoch.Add(time.Hour), Kind: storage.AdmissionInitial}
	result, err := w.Issuances().AllocateAdmission(t.Context(), request)
	if err != nil || result.Status != storage.AdmissionActive {
		t.Fatalf("AllocateAdmission = %+v, %v", result, err)
	}
	return admissionFixture{keys: keys, w: w, repo: repo, clock: clock, ref: result.Admission.Ref, admission: result.Admission}
}

// admittedBatch begins an admitted issuance, binds its keys and returns a
// batch received under its admission.
func (f admissionFixture) admittedBatch(t *testing.T, count int) (*issuance.Issuance, wallet.Batch) {
	t.Helper()
	is, err := f.w.Issuances().BeginAdmitted(t.Context(), f.ref, "https://issuer.example", []string{"type"})
	if err != nil {
		t.Fatal(err)
	}
	if admitted, ok := is.Admission(); !ok || admitted.Ref != f.ref || !admitted.Deadline.Equal(f.admission.Deadline) {
		t.Fatalf("issuance admission = %+v, %t", admitted, ok)
	}
	refs, err := f.w.Issuances().BindKeys(t.Context(), is, key.Spec{Algorithm: key.AlgorithmEdDSA, Count: count, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	ref := f.ref
	batch := wallet.Batch{Admission: &ref, Format: "signed", CredentialIdentifier: "configuration", Grant: []byte("first grant")}
	for n, bound := range refs {
		batch.Credentials = append(batch.Credentials, scenario.Sign(t, scenario.Payload{Name: string(rune('A' + n)), Types: []string{"type"}, Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: bound.Public}}))
	}
	return is, batch
}

func storedRaws(t *testing.T, repo storage.Repository) [][]byte {
	t.Helper()
	records, err := repo.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	raws := make([][]byte, len(records))
	for n, r := range records {
		raws[n] = r.Raw
	}
	slices.SortFunc(raws, func(a, b []byte) int { return slices.Compare(a, b) })
	return raws
}

// The admitted route stores the same credentials and events as the legacy
// route, through AddAdmitted and the admitted End, on the admission's own grant.
func TestAdmittedReceiveMatchesLegacy(t *testing.T) {
	legacy := newAdmissionFixture(t)
	is, _, batch := issuanceBatch(t, legacy.w, 2)
	legacyResult, err := legacy.w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if err != nil || len(legacyResult.Events) != 2 || legacy.repo.adds != 1 || legacy.repo.admittedAdds != 0 {
		t.Fatalf("legacy Receive = %+v, %v; adds %d/%d", legacyResult, err, legacy.repo.adds, legacy.repo.admittedAdds)
	}

	if again, err := legacy.w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); !errors.Is(err, issuance.ErrTransition) || len(again.Events) != 0 {
		t.Fatalf("legacy repeat Receive = %+v, %v", again, err)
	}

	admitted := newAdmissionFixture(t)
	is, batch = admitted.admittedBatch(t, 2)
	result, err := admitted.w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if err != nil || len(result.Events) != 2 || is.State() != issuance.StateCompleted {
		t.Fatalf("admitted Receive = %+v, %v, state %v", result, err, is.State())
	}
	if admitted.repo.adds != 0 || admitted.repo.admittedAdds != 1 || admitted.repo.admittedEnds != 1 {
		t.Fatalf("admitted writes = Add %d, AddAdmitted %d, End %d", admitted.repo.adds, admitted.repo.admittedAdds, admitted.repo.admittedEnds)
	}
	if result.GrantVersion == 0 || len(storedRaws(t, admitted.repo)) != len(storedRaws(t, legacy.repo)) {
		t.Fatalf("admitted grant version %d; stored %d, legacy %d", result.GrantVersion, len(storedRaws(t, admitted.repo)), len(storedRaws(t, legacy.repo)))
	}
	grant, ok, err := admitted.repo.LookupGrant(t.Context(), result.Events[0].Dataset)
	if err != nil || !ok || grant.ID != admitted.admission.GrantID || grant.Version != result.GrantVersion {
		t.Fatalf("grant = %+v, %t, %v; want the admission's grant %s", grant, ok, err, admitted.admission.GrantID)
	}
	receipt, ok, err := admitted.w.Issuances().LookupAddReceipt(t.Context(), admitted.ref, is.ID())
	want := []credential.ID{credential.IDFromRaw(batch.Credentials[0]), credential.IDFromRaw(batch.Credentials[1])}
	if err != nil || !ok || !slices.Equal(receipt.Credentials, want) || receipt.GrantVersion != result.GrantVersion {
		t.Fatalf("receipt = %+v, %t, %v", receipt, ok, err)
	}
}

// A lost Add reply is recovered by the same batch: the receipt replays and
// the events are emitted once.
func TestAdmittedReceiveRecoversALostAddReply(t *testing.T) {
	f := newAdmissionFixture(t)
	is, batch := f.admittedBatch(t, 2)
	f.repo.loseAddReply = true
	if _, err := f.w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("Receive with a lost reply = %v", err)
	}
	if is.State() != issuance.StateStarted {
		t.Fatalf("state after a lost reply = %v", is.State())
	}
	stored := storedRaws(t, f.repo)
	result, err := f.w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if err != nil || len(result.Events) != 2 || is.State() != issuance.StateCompleted {
		t.Fatalf("retry = %+v, %v", result, err)
	}
	if f.repo.admittedAdds != 2 || len(storedRaws(t, f.repo)) != len(stored) {
		t.Fatalf("retry wrote again: AddAdmitted %d, stored %d then %d", f.repo.admittedAdds, len(stored), len(storedRaws(t, f.repo)))
	}
	// A finished issuance refuses another Receive with ErrTransition, as on
	// the legacy route, and replays no event.
	again, err := f.w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if !errors.Is(err, issuance.ErrTransition) || len(again.Events) != 0 {
		t.Fatalf("a decided issuance replayed events: %+v, %v", again, err)
	}
}

// After the deadline the Wallet makes no new Add or End: it keeps the
// issuance, its batch and keys, and the expiry reads back without a clock.
func TestAdmittedReceiveStopsAtTheDeadline(t *testing.T) {
	f := newAdmissionFixture(t)
	is, batch := f.admittedBatch(t, 1)
	f.clock.Set(f.admission.Deadline)
	if _, err := f.w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); !errors.Is(err, storage.ErrAdmissionExpired) {
		t.Fatalf("Receive at the deadline = %v", err)
	}
	if f.repo.admittedAdds+f.repo.adds+f.repo.admittedEnds != 0 || is.State() != issuance.StateStarted || len(storedRaws(t, f.repo)) != 0 {
		t.Fatalf("expired Receive wrote: Add %d/%d End %d, state %v", f.repo.adds, f.repo.admittedAdds, f.repo.admittedEnds, is.State())
	}
	if _, ok, err := f.repo.LookupIssuanceEnd(t.Context(), is.ID()); err != nil || ok {
		t.Fatalf("End after expiry = %t, %v", ok, err)
	}
	observation, err := f.w.Issuances().GetAdmission(t.Context(), f.ref)
	if err != nil || observation.Status != storage.AdmissionExpired {
		t.Fatalf("GetAdmission = %+v, %v", observation, err)
	}
	if _, err := f.w.Issuances().BeginAdmitted(t.Context(), f.ref, "https://issuer.example", []string{"type"}); !errors.Is(err, storage.ErrAdmissionExpired) {
		t.Fatalf("BeginAdmitted after expiry = %v", err)
	}
}

// When the deadline passes between Add and the first End, the records stay,
// the receipt answers, and no End or event follows, also on retry.
func TestAdmittedReceiveHoldsBetweenAddAndEnd(t *testing.T) {
	f := newAdmissionFixture(t)
	is, batch := f.admittedBatch(t, 1)
	f.repo.afterAdd = func() { f.clock.Set(f.admission.Deadline) }
	result, err := f.w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if !errors.Is(err, storage.ErrAdmissionExpired) || len(result.Events) != 0 {
		t.Fatalf("Receive across the deadline = %+v, %v", result, err)
	}
	if _, ok, err := f.repo.LookupIssuanceEnd(t.Context(), is.ID()); err != nil || ok {
		t.Fatalf("End after expiry = %t, %v", ok, err)
	}
	if len(storedRaws(t, f.repo)) != 1 {
		t.Fatal("the committed Add was lost")
	}
	if _, ok, err := f.w.Issuances().LookupAddReceipt(t.Context(), f.ref, is.ID()); err != nil || !ok {
		t.Fatalf("receipt = %t, %v", ok, err)
	}
	f.repo.afterAdd = nil
	if again, err := f.w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); !errors.Is(err, storage.ErrAdmissionExpired) || len(again.Events) != 0 {
		t.Fatalf("retry after expiry = %+v, %v", again, err)
	}
	if f.repo.admittedAdds != 1 || f.repo.admittedEnds != 1 {
		t.Fatalf("writes = AddAdmitted %d, End %d", f.repo.admittedAdds, f.repo.admittedEnds)
	}
}

// A batch must carry the issuance's own admission, and a legacy issuance
// refuses an admitted batch, before any write.
func TestAdmittedReceiveBindsTheBatchToItsAdmission(t *testing.T) {
	f := newAdmissionFixture(t)
	is, batch := f.admittedBatch(t, 1)
	missing := batch
	missing.Admission = nil
	if _, err := f.w.Issuances().ReceiveIssuedBatch(t.Context(), is, missing); !errors.Is(err, issuance.ErrMalformed) {
		t.Fatalf("batch without admission = %v", err)
	}
	other := f.ref
	other.ID = issuance.AdmissionID(2)
	foreign := batch
	foreign.Admission = &other
	if _, err := f.w.Issuances().ReceiveIssuedBatch(t.Context(), is, foreign); !errors.Is(err, issuance.ErrMalformed) {
		t.Fatalf("batch under another admission = %v", err)
	}
	legacy, _, legacyBatch := issuanceBatch(t, f.w, 1)
	legacyBatch.Admission = &f.ref
	if _, err := f.w.Issuances().ReceiveIssuedBatch(t.Context(), legacy, legacyBatch); !errors.Is(err, issuance.ErrMalformed) {
		t.Fatalf("admitted batch for a legacy issuance = %v", err)
	}
	if f.repo.adds+f.repo.admittedAdds+f.repo.admittedEnds != 0 {
		t.Fatalf("refused batches wrote: Add %d/%d End %d", f.repo.adds, f.repo.admittedAdds, f.repo.admittedEnds)
	}
}

// A Repository without the admission capability refuses admitted work as
// configuration; standalone grant-free Receive is unchanged on both.
func TestAdmissionNeedsTheRepositoryCapability(t *testing.T) {
	o, _, _ := scenario.Options(t)
	o.Repository = struct{ wallet.Repository }{mem.New()}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Issuances().AllocateAdmission(t.Context(), wallet.CreationRequest{}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("AllocateAdmission without the capability = %v", err)
	}
	ref := issuance.AdmissionRef{Namespace: "0123456789abcdef0123456789abcdef", ID: issuance.AdmissionID(1)}
	if _, err := w.Issuances().BeginAdmitted(t.Context(), ref, "https://issuer.example", []string{"type"}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("BeginAdmitted without the capability = %v", err)
	}
	for name, receiver := range map[string]*wallet.Wallet{"ordinary": w, "admitting": newAdmissionFixture(t).w} {
		raw := scenario.Sign(t, scenario.Payload{Name: "Ada", Types: []string{"type"}})
		if _, err := receiver.Credentials().Receive(t.Context(), raw, "signed", credential.Expectation{Dataset: "standalone"}); err != nil {
			t.Fatalf("%s grant-free Receive = %v", name, err)
		}
	}
}

// Recovery after the deadline observes and settles without the clock: the
// admission, the Add receipt, and a refresh rotation at its original CAS,
// which only its own admission can replay.
func TestAdmittedRecoveryIsClockless(t *testing.T) {
	f := newAdmissionFixture(t)
	is, batch := f.admittedBatch(t, 1)
	result, err := f.w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if err != nil {
		t.Fatal(err)
	}
	dataset := result.Events[0].Dataset
	namespace := f.ref.Namespace
	refresh := func(n byte) storage.Admission {
		t.Helper()
		created, err := f.w.Issuances().AllocateAdmission(t.Context(), wallet.CreationRequest{
			Namespace: namespace, RetryID: repotest.RetryID(n), NotAfter: repotest.AdmissionEpoch.Add(time.Hour), Kind: storage.AdmissionRefresh, Dataset: dataset,
		})
		if err != nil {
			t.Fatal(err)
		}
		return created.Admission
	}
	own, competitor := refresh(2), refresh(3)
	if own.GrantVersion != result.GrantVersion || own.GrantID != f.admission.GrantID {
		t.Fatalf("refresh captured %s at %d; want %s at %d", own.GrantID, own.GrantVersion, f.admission.GrantID, result.GrantVersion)
	}
	update := wallet.GrantUpdate{ID: own.GrantID, Expect: own.GrantVersion, ExpectDatasets: own.GrantDatasets, Value: []byte("rotated")}

	f.clock.Set(own.Deadline)
	if _, err := f.w.Issuances().BeginAdmitted(t.Context(), own.Ref, "https://issuer.example", nil); !errors.Is(err, storage.ErrAdmissionExpired) {
		t.Fatalf("normal work after expiry = %v", err)
	}
	f.clock.Forbid()
	if observation, err := f.w.Issuances().GetAdmission(t.Context(), own.Ref); err != nil || observation.Status != storage.AdmissionExpired {
		t.Fatalf("GetAdmission = %+v, %v", observation, err)
	}
	if receipt, ok, err := f.w.Issuances().LookupAddReceipt(t.Context(), f.ref, is.ID()); err != nil || !ok || receipt.GrantVersion != result.GrantVersion {
		t.Fatalf("LookupAddReceipt = %+v, %t, %v", receipt, ok, err)
	}
	rotated, err := f.w.Issuances().PutAdmittedRefreshGrant(t.Context(), own.Ref, update)
	if err != nil || rotated <= own.GrantVersion {
		t.Fatalf("PutAdmittedRefreshGrant = %d, %v", rotated, err)
	}
	if again, err := f.w.Issuances().PutAdmittedRefreshGrant(t.Context(), own.Ref, update); err != nil || again != rotated {
		t.Fatalf("exact retry = %d, %v; want %d", again, err, rotated)
	}
	if version, err := f.w.Issuances().PutAdmittedRefreshGrant(t.Context(), competitor.Ref, update); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("competing admission = %d, %v; want a conflict", version, err)
	}
	grant, ok, err := f.w.Issuances().LookupRefreshGrant(t.Context(), dataset)
	if err != nil || !ok || grant.Version != rotated || string(grant.Value) != "rotated" {
		t.Fatalf("grant = %+v, %t, %v", grant, ok, err)
	}
}

// Cleanup a decided End already authorized finishes after the deadline
// through the shared cleanup path, with no new key allocation.
func TestAdmittedKeyCleanupFinishesAfterTheDeadline(t *testing.T) {
	f := newAdmissionFixture(t)
	is, batch := f.admittedBatch(t, 1)
	holder := is.BoundKeys()[0].ID
	batch.Credentials = [][]byte{scenario.Sign(t, scenario.Payload{Name: "Ada", Types: []string{"other"}})}
	f.keys.refused = map[string]bool{holder: true}
	if _, err := f.w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); err == nil {
		t.Fatal("a refused batch was accepted")
	}
	end, ok, err := f.repo.LookupIssuanceEnd(t.Context(), is.ID())
	if err != nil || !ok || end.State != issuance.StateFailed {
		t.Fatalf("End = %+v, %t, %v; want the failure decided while active", end, ok, err)
	}
	if f.keys.releases != 0 {
		t.Fatalf("releases = %d before the refusal lifted", f.keys.releases)
	}
	generated := f.keys.generates
	f.clock.Set(f.admission.Deadline)
	if _, err := f.w.Issuances().BeginAdmitted(t.Context(), f.ref, "https://issuer.example", nil); !errors.Is(err, storage.ErrAdmissionExpired) {
		t.Fatalf("admission still active: %v", err)
	}
	f.keys.refused = nil
	if err := f.w.ReconcileKeyCleanup(t.Context()); err != nil {
		t.Fatalf("ReconcileKeyCleanup after expiry = %v", err)
	}
	if f.keys.releases != 1 || f.keys.generates != generated {
		t.Fatalf("releases %d, allocations %d then %d", f.keys.releases, generated, f.keys.generates)
	}
}
