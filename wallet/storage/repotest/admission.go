package repotest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// testClock is the time an AdmissionRepository under test reads. A forbidden
// clock fails the test when read, which shows a route decides without time.
type testClock struct {
	t         *testing.T
	mu        sync.Mutex
	now       time.Time
	forbidden bool
	reads     int
}

// Now returns the clock's time, or fails the test while it is forbidden.
func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.forbidden {
		c.t.Error("a clockless route read the clock")
	}
	c.reads++
	return c.now
}

// Set moves the clock to now and allows reads.
func (c *testClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now, c.forbidden = now, false
}

// Forbid makes every later read fail the test until the next Set.
func (c *testClock) Forbid() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forbidden = true
}

// AdmissionEpoch is the first time TestAdmission sets.
var AdmissionEpoch = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

// RetryID returns a valid creation RetryID made from n.
func RetryID(n byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32))
}

// TestAdmission runs the admission contract against a fresh repository that
// open returns for each subtest. The repository must read only clock.
func TestAdmission(t *testing.T, open func(t *testing.T, clock func() time.Time) storage.AdmissionRepository) {
	setup := func(t *testing.T) (storage.AdmissionRepository, *testClock, string) {
		t.Helper()
		clock := &testClock{t: t, now: AdmissionEpoch}
		repo := open(t, clock.Now)
		namespace, err := repo.AdmissionNamespace(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return repo, clock, namespace
	}
	initial := func(namespace string, n byte) storage.CreationRequest {
		return storage.CreationRequest{Namespace: namespace, RetryID: RetryID(n), NotAfter: AdmissionEpoch.Add(time.Hour), Kind: storage.AdmissionInitial}
	}
	policy := storage.AdmissionPolicy{Lifetime: 2 * time.Hour}
	allocate := func(t *testing.T, repo storage.AdmissionRepository, request storage.CreationRequest) storage.Admission {
		t.Helper()
		result, err := repo.AllocateAdmission(t.Context(), request, policy)
		if err != nil || result.Status != storage.AdmissionActive {
			t.Fatalf("AllocateAdmission = %+v, %v", result, err)
		}
		return result.Admission
	}

	t.Run("an ordinary read observes an admitted Add", func(t *testing.T) {
		repo, _, namespace := setup(t)
		admission := allocate(t, repo, initial(namespace, 1))
		rec, records := terminalBatch(t, "")
		if _, err := repo.AddAdmitted(t.Context(), admission.Ref, records, storage.GrantWrite{}, rec.ID); err != nil {
			t.Fatal(err)
		}
		// The admission decisions and the ordinary calls share one store.
		for _, record := range records {
			stored, err := repo.Get(t.Context(), id(record))
			if err != nil || id(stored) != id(record) || stored.Dataset != record.Dataset {
				t.Fatalf("ordinary read of an admitted Add = %+v, %v", stored, err)
			}
		}
	})

	t.Run("a host seam reports which decisions replayed", func(t *testing.T) {
		repo, clock, namespace := setup(t)
		outcomes, ok := repo.(interface {
			AllocateAdmissionOutcome(ctx context.Context, request storage.CreationRequest, policy storage.AdmissionPolicy) (storage.AdmissionResult, bool, error)
			AddAdmittedOutcome(ctx context.Context, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, bool, error)
		})
		if !ok {
			t.Skip("the repository reports no host outcomes")
		}
		request := initial(namespace, 1)
		for n, want := range []bool{false, true} {
			if result, replay, err := outcomes.AllocateAdmissionOutcome(t.Context(), request, policy); err != nil || replay != want || result.Status != storage.AdmissionActive {
				t.Fatalf("allocation %d = %+v, replay %t, %v; want replay %t", n, result, replay, err, want)
			}
		}
		admission := allocate(t, repo, request)
		rec, records := terminalBatch(t, "")
		for n, want := range []bool{false, true} {
			if _, replay, err := outcomes.AddAdmittedOutcome(t.Context(), admission.Ref, records, storage.GrantWrite{}, rec.ID); err != nil || replay != want {
				t.Fatalf("Add %d = replay %t, %v; want replay %t", n, replay, err, want)
			}
		}
		clock.Set(admission.Deadline)
		if _, replay, err := outcomes.AddAdmittedOutcome(t.Context(), admission.Ref, records, storage.GrantWrite{}, rec.ID); err != nil || !replay {
			t.Fatalf("exact retry after the deadline = replay %t, %v", replay, err)
		}
		other, _ := terminalBatch(t, "-other")
		if _, replay, err := outcomes.AddAdmittedOutcome(t.Context(), admission.Ref, records[:1], storage.GrantWrite{}, other.ID); !errors.Is(err, storage.ErrAdmissionExpired) || replay {
			t.Fatalf("a new Add after the deadline = replay %t, %v", replay, err)
		}
	})

	t.Run("creation is fixed by its first commit", func(t *testing.T) {
		repo, clock, namespace := setup(t)
		request := initial(namespace, 1)
		first := allocate(t, repo, request)
		if !first.Origin.Equal(AdmissionEpoch) || !first.Deadline.Equal(AdmissionEpoch.Add(2*time.Hour)) || first.Ref.Namespace != namespace {
			t.Fatalf("admission = %+v", first)
		}
		clock.Set(AdmissionEpoch.Add(90 * time.Minute))
		// An exact retry answers from its memo, even after its window closed,
		// and a longer policy does not extend the deadline.
		again, err := repo.AllocateAdmission(t.Context(), request, storage.AdmissionPolicy{Lifetime: 300 * time.Hour})
		if err != nil || again.Admission.Ref != first.Ref || !again.Admission.Deadline.Equal(first.Deadline) {
			t.Fatalf("exact retry = %+v, %v", again, err)
		}
		altered := request
		altered.NotAfter = altered.NotAfter.Add(-time.Minute)
		if _, err := repo.AllocateAdmission(t.Context(), altered, policy); !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("altered retry = %v", err)
		}
		if _, err := repo.AllocateAdmission(t.Context(), initial(namespace, 2), policy); !errors.Is(err, storage.ErrAdmissionClosed) {
			t.Fatalf("unseen request after NotAfter = %v", err)
		}
		foreign := initial(namespace, 3)
		foreign.Namespace = "00000000000000000000000000000000"
		if foreign.Namespace == namespace {
			foreign.Namespace = "11111111111111111111111111111111"
		}
		if _, err := repo.AllocateAdmission(t.Context(), foreign, policy); !errors.Is(err, storage.ErrAdmissionClosed) {
			t.Fatalf("foreign namespace = %v", err)
		}
	})

	t.Run("expiry commits at the deadline and reads back without a clock", func(t *testing.T) {
		repo, clock, namespace := setup(t)
		admission := allocate(t, repo, initial(namespace, 1))
		clock.Set(admission.Deadline.Add(-time.Nanosecond))
		if result, err := repo.UpdateAdmissionStatus(t.Context(), admission.Ref); err != nil || result.Status != storage.AdmissionActive {
			t.Fatalf("UpdateAdmissionStatus before the deadline = %+v, %v", result, err)
		}
		clock.Set(admission.Deadline)
		if result, err := repo.UpdateAdmissionStatus(t.Context(), admission.Ref); err != nil || result.Status != storage.AdmissionExpired {
			t.Fatalf("UpdateAdmissionStatus at the deadline = %+v, %v", result, err)
		}
		// A clock rolled back cannot revive the admission.
		clock.Set(AdmissionEpoch)
		if result, err := repo.UpdateAdmissionStatus(t.Context(), admission.Ref); err != nil || result.Status != storage.AdmissionExpired {
			t.Fatalf("UpdateAdmissionStatus after a rollback = %+v, %v", result, err)
		}
		clock.Forbid()
		observation, err := repo.GetAdmission(t.Context(), admission.Ref)
		if err != nil || observation.Status != storage.AdmissionExpired || !observation.RecoveryPending || observation.Admission.Ref != admission.Ref {
			t.Fatalf("GetAdmission = %+v, %v", observation, err)
		}
		unknown := admission.Ref
		unknown.ID = issuance.AdmissionID(99)
		if _, err := repo.GetAdmission(t.Context(), unknown); !errors.Is(err, storage.ErrAdmissionClosed) {
			t.Fatalf("unknown admission = %v", err)
		}
	})

	t.Run("admitted Add records an exact receipt and replays it", func(t *testing.T) {
		repo, clock, namespace := setup(t)
		admission := allocate(t, repo, initial(namespace, 1))
		one, two := fixture(t, "one"), fixture(t, "two")
		records := []credential.Record{two, one}
		version, err := repo.AddAdmitted(t.Context(), admission.Ref, records, storage.GrantWrite{}, "child-1")
		if err != nil || version != 0 {
			t.Fatalf("AddAdmitted = %d, %v", version, err)
		}
		stored := record(t, repo, one)
		clock.Forbid()
		receipt, ok, err := repo.LookupAddReceipt(t.Context(), admission.Ref, "child-1")
		if err != nil || !ok || receipt.Issuance != "child-1" || !slices.Equal(receipt.Credentials, []credential.ID{id(two), id(one)}) || receipt.GrantID != "" {
			t.Fatalf("LookupAddReceipt = %+v, %t, %v", receipt, ok, err)
		}
		clock.Set(AdmissionEpoch.Add(time.Minute))
		if version, err := repo.AddAdmitted(t.Context(), admission.Ref, records, storage.GrantWrite{}, "child-1"); err != nil || version != 0 {
			t.Fatalf("exact replay = %d, %v", version, err)
		}
		if again := record(t, repo, one); again.Version != stored.Version {
			t.Fatalf("replay rewrote the record: %d then %d", stored.Version, again.Version)
		}
		// The same child cannot store a different batch, nor the same batch reordered.
		if _, err := repo.AddAdmitted(t.Context(), admission.Ref, []credential.Record{one, two}, storage.GrantWrite{}, "child-1"); !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("reordered batch = %v", err)
		}
		// A different issuance has no receipt of its own.
		other := allocate(t, repo, initial(namespace, 2))
		if _, ok, err := repo.LookupAddReceipt(t.Context(), other.Ref, "child-1"); err != nil || ok {
			t.Fatalf("receipt under another admission = %t, %v", ok, err)
		}
	})

	t.Run("an Add after the deadline commits expiry and writes no record", func(t *testing.T) {
		repo, clock, namespace := setup(t)
		admission := allocate(t, repo, initial(namespace, 1))
		clock.Set(admission.Deadline)
		one := fixture(t, "one")
		if _, err := repo.AddAdmitted(t.Context(), admission.Ref, []credential.Record{one}, storage.GrantWrite{}, "child-1"); !errors.Is(err, storage.ErrAdmissionExpired) {
			t.Fatalf("AddAdmitted after the deadline = %v", err)
		}
		if _, err := repo.Get(t.Context(), id(one)); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("record after expiry = %v", err)
		}
		clock.Forbid()
		if observation, err := repo.GetAdmission(t.Context(), admission.Ref); err != nil || observation.Status != storage.AdmissionExpired {
			t.Fatalf("expiry was not committed: %+v, %v", observation, err)
		}
		if _, ok, err := repo.LookupAddReceipt(t.Context(), admission.Ref, "child-1"); err != nil || ok {
			t.Fatalf("receipt after expiry = %t, %v", ok, err)
		}
	})

	t.Run("a grant-free import needs no admission or clock", func(t *testing.T) {
		repo, clock, _ := setup(t)
		clock.Forbid()
		one := fixture(t, "one")
		if version, err := repo.AddAdmitted(t.Context(), issuance.AdmissionRef{}, []credential.Record{one}, storage.GrantWrite{}, ""); err != nil || version != 0 {
			t.Fatalf("grant-free import = %d, %v", version, err)
		}
		record(t, repo, one)
		clock.Set(AdmissionEpoch)
		// An issuance write without its admission is malformed, not an import.
		if _, err := repo.AddAdmitted(t.Context(), issuance.AdmissionRef{}, []credential.Record{fixture(t, "two")}, storage.GrantWrite{}, "child-1"); !errors.Is(err, credential.ErrMalformed) {
			t.Fatalf("issuance Add without admission = %v", err)
		}
	})

	t.Run("an initial admission activates only its own reserved grant", func(t *testing.T) {
		repo, _, namespace := setup(t)
		admission := allocate(t, repo, initial(namespace, 1))
		other := allocate(t, repo, initial(namespace, 2))
		one := fixture(t, "one")
		foreign := storage.GrantWrite{ID: other.GrantID, KeyID: "dpop", Value: []byte("token")}
		if _, err := repo.AddAdmitted(t.Context(), admission.Ref, []credential.Record{one}, foreign, "child-1"); !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("Add on another admission's grant = %v", err)
		}
		own := storage.GrantWrite{ID: admission.GrantID, KeyID: "dpop", Value: []byte("token")}
		version, err := repo.AddAdmitted(t.Context(), admission.Ref, []credential.Record{one}, own, "child-1")
		if err != nil || version == 0 {
			t.Fatalf("Add on the reserved grant = %d, %v", version, err)
		}
		if g := grant(t, repo, one.Dataset); g.ID != admission.GrantID || g.Version != version {
			t.Fatalf("grant = %+v; want %s at %d", g, admission.GrantID, version)
		}
		receipt, ok, err := repo.LookupAddReceipt(t.Context(), admission.Ref, "child-1")
		if err != nil || !ok || receipt.GrantID != admission.GrantID || receipt.GrantVersion != version {
			t.Fatalf("receipt = %+v, %t, %v", receipt, ok, err)
		}
		if replay, err := repo.AddAdmitted(t.Context(), admission.Ref, []credential.Record{one}, own, "child-1"); err != nil || replay != version {
			t.Fatalf("replay = %d, %v; want %d", replay, err, version)
		}
	})

	t.Run("a refresh settles at its original CAS without a clock", func(t *testing.T) {
		repo, clock, namespace := setup(t)
		first := allocate(t, repo, initial(namespace, 1))
		one := fixture(t, "one")
		version, err := repo.AddAdmitted(t.Context(), first.Ref, []credential.Record{one}, storage.GrantWrite{ID: first.GrantID, KeyID: "dpop", Value: []byte("token")}, "child-1")
		if err != nil {
			t.Fatal(err)
		}
		request := storage.CreationRequest{Namespace: namespace, RetryID: RetryID(2), NotAfter: AdmissionEpoch.Add(time.Hour), Kind: storage.AdmissionRefresh, Dataset: one.Dataset}
		refresh := allocate(t, repo, request)
		if refresh.GrantID != first.GrantID || refresh.GrantVersion != version || !slices.Equal(refresh.GrantDatasets, []credential.DatasetID{one.Dataset}) {
			t.Fatalf("refresh admission = %+v", refresh)
		}
		competing := request
		competing.RetryID = RetryID(3)
		competitor := allocate(t, repo, competing)
		update := storage.GrantUpdate{ID: refresh.GrantID, Expect: refresh.GrantVersion, ExpectDatasets: refresh.GrantDatasets, Value: []byte("rotated")}
		// The settlement is allowed after expiry and reads no clock.
		clock.Set(refresh.Deadline)
		if result, err := repo.UpdateAdmissionStatus(t.Context(), refresh.Ref); err != nil || result.Status != storage.AdmissionExpired {
			t.Fatalf("UpdateAdmissionStatus = %+v, %v", result, err)
		}
		clock.Forbid()
		rotated, err := repo.PutAdmittedRefreshGrant(t.Context(), refresh.Ref, update)
		if err != nil || rotated <= version {
			t.Fatalf("PutAdmittedRefreshGrant = %d, %v", rotated, err)
		}
		if again, err := repo.PutAdmittedRefreshGrant(t.Context(), refresh.Ref, update); err != nil || again != rotated {
			t.Fatalf("exact retry = %d, %v; want %d", again, err, rotated)
		}
		changed := update
		changed.Value = []byte("other")
		if _, err := repo.PutAdmittedRefreshGrant(t.Context(), refresh.Ref, changed); !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("altered retry = %v", err)
		}
		// Another admission that captured the same version and membership is
		// not the receipt's writer: its equal update meets the moved CAS.
		if version, err := repo.PutAdmittedRefreshGrant(t.Context(), competitor.Ref, update); !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("a competing admission = %d, %v; want a conflict", version, err)
		}
	})

	t.Run("a first End needs a live admission and a stored End replays", func(t *testing.T) {
		repo, clock, namespace := setup(t)
		admission := allocate(t, repo, initial(namespace, 1))
		rec, records := terminalBatch(t, "")
		if _, err := repo.AddAdmitted(t.Context(), admission.Ref, records, storage.GrantWrite{}, rec.ID); err != nil {
			t.Fatal(err)
		}
		request := storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeReconcile}
		end, err := repo.PutIssuanceEndAdmitted(t.Context(), admission.Ref, request)
		if err != nil || !end.NewDecision || end.State != issuance.StateCompleted || !slices.Equal(end.CredentialIDs, []credential.ID{id(records[0]), id(records[1])}) {
			t.Fatalf("first End = %+v, %v", end, err)
		}
		clock.Set(admission.Deadline)
		if replay, err := repo.PutIssuanceEndAdmitted(t.Context(), admission.Ref, request); !errors.Is(err, issuance.ErrTransition) || replay.NewDecision || replay.State != issuance.StateCompleted {
			t.Fatalf("End replay after expiry = %+v, %v", replay, err)
		}
	})

	t.Run("a first End after the deadline commits expiry and writes nothing else", func(t *testing.T) {
		repo, clock, namespace := setup(t)
		admission := allocate(t, repo, initial(namespace, 1))
		rec, records := terminalBatch(t, "")
		if _, err := repo.AddAdmitted(t.Context(), admission.Ref, records, storage.GrantWrite{}, rec.ID); err != nil {
			t.Fatal(err)
		}
		clock.Set(admission.Deadline)
		for _, mode := range []issuance.EndMode{issuance.EndModeReconcile, issuance.EndModeFail} {
			request := storage.IssuanceEndRequest{Record: rec, Mode: mode, HasCause: mode != issuance.EndModeReconcile}
			if end, err := repo.PutIssuanceEndAdmitted(t.Context(), admission.Ref, request); !errors.Is(err, storage.ErrAdmissionExpired) {
				t.Fatalf("%s after the deadline = %+v, %v", mode, end, err)
			}
		}
		if end, ok, err := repo.LookupIssuanceEnd(t.Context(), rec.ID); err != nil || ok {
			t.Fatalf("End after expiry = %+v, %t, %v", end, ok, err)
		}
		for _, r := range records {
			record(t, repo, r)
		}
		clock.Forbid()
		if observation, err := repo.GetAdmission(t.Context(), admission.Ref); err != nil || observation.Status != storage.AdmissionExpired {
			t.Fatalf("expiry was not committed: %+v, %v", observation, err)
		}
	})

	t.Run("each send of a target child claims once and binds its answer", func(t *testing.T) {
		repo, clock, namespace := setup(t)
		admission := allocate(t, repo, initial(namespace, 1))
		ref := admission.Ref
		c1, records := terminalBatch(t, "-1")
		c1Fresh := c1
		c1Fresh.Issued = nil
		c2, _ := terminalBatch(t, "-2")
		c2.Issued = nil
		digest, err := c1.Policy.Digest()
		if err != nil {
			t.Fatal(err)
		}
		// Configuration targets: each child's batch writes the child's own Dataset.
		target := storage.Target{Issuer: c1.CredentialIssuer, Configuration: "pid", Kind: storage.SelectorConfiguration, Selector: "pid", Format: "dc+sd-jwt", PolicyDigest: digest}
		second := target
		second.Configuration, second.Selector = "degree", "degree"
		plan := []storage.Target{target, second}
		records = ofTarget(records, target)

		resolution, err := repo.ReserveTarget(t.Context(), storage.TargetRequest{Ref: ref, FlowID: "flow", Entry: storage.EntryRequest, Plan: plan, Candidate: &c1Fresh})
		if err != nil || resolution.Slot == nil || resolution.Slot.Child.ID != c1.ID || resolution.Action != storage.ActionRequest || resolution.Disposition != storage.TargetContinue {
			t.Fatalf("ReserveTarget = %+v, %v", resolution, err)
		}
		// A competing candidate for the occurrence gets the winner back and
		// is reserved nowhere.
		other := c2
		if again, err := repo.ReserveTarget(t.Context(), storage.TargetRequest{Ref: ref, FlowID: "flow", Entry: storage.EntryRequest, Plan: plan, Candidate: &other}); err != nil || again.Slot == nil || again.Slot.Child.ID != c1.ID {
			t.Fatalf("a competing child for the same occurrence = %+v, %v", again, err)
		}
		one := storage.TargetAt{Child: c1.ID}
		claim := func(observed uint64, dispatch string) (storage.ClaimOutcome, storage.TargetSlot, error) {
			return repo.ClaimTargetDispatch(t.Context(), ref, one, observed, storage.OperationRequest, dispatch)
		}
		if outcome, slot, err := claim(0, "send-1"); err != nil || outcome != storage.ClaimGranted || slot.Attempt != 1 {
			t.Fatalf("first claim = %v, %+v, %v", outcome, slot, err)
		}
		if outcome, _, err := claim(0, "send-1"); err != nil || outcome != storage.ClaimReplayed {
			t.Fatalf("repeated claim = %v, %v; want a replay that permits nothing", outcome, err)
		}
		if _, _, err := claim(0, "send-2"); !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("a second send from the same observation = %v", err)
		}
		// A verified challenge, such as invalid_nonce or a DPoP nonce, makes
		// only the next claim eligible: the retry sends under its own claim.
		clock.Forbid()
		if _, err := repo.RecordTargetOutcome(t.Context(), ref, one, 1, "send-1", storage.TargetOutcome{Kind: storage.OutcomeRetry}); err != nil {
			t.Fatal(err)
		}
		clock.Set(AdmissionEpoch.Add(time.Minute))
		if outcome, slot, err := claim(1, "send-2"); err != nil || outcome != storage.ClaimGranted || slot.Attempt != 2 {
			t.Fatalf("retry claim = %v, %+v, %v", outcome, slot, err)
		}
		response := receivedResponse(ref, one, 2, "send-2", records)
		clock.Forbid()
		received := storage.TargetOutcome{Kind: storage.OutcomeReceived, Response: response}
		if slot, err := repo.RecordTargetOutcome(t.Context(), ref, one, 2, "send-2", received); err != nil || slot.Phase != storage.TargetReceived || slot.Response != response {
			t.Fatalf("received = %+v, %v", slot, err)
		}
		if _, err := repo.RecordTargetOutcome(t.Context(), ref, one, 2, "send-2", received); err != nil {
			t.Fatalf("the same answer replays: %v", err)
		}
		for name, c := range map[string]struct {
			attempt  uint64
			dispatch string
			outcome  storage.TargetOutcome
		}{
			"another response":       {2, "send-2", storage.TargetOutcome{Kind: storage.OutcomeReceived, Response: sha256.Sum256([]byte("other"))}},
			"an answer to attempt 1": {1, "send-1", received},
			"another dispatch":       {2, "send-3", received},
		} {
			if _, err := repo.RecordTargetOutcome(t.Context(), ref, one, c.attempt, c.dispatch, c.outcome); !errors.Is(err, storage.ErrConflict) {
				t.Errorf("%s = %v", name, err)
			}
		}
		clock.Set(AdmissionEpoch.Add(2 * time.Minute))
		// The phase permits an Add, but only of the batch the answer
		// recorded, in its order.
		for name, batch := range map[string][]credential.Record{
			"reordered":       {records[1], records[0]},
			"a part":          records[:1],
			"a doubled batch": {records[0], records[1], records[0]},
			"another batch":   {fixture(t, "other")},
		} {
			if _, err := repo.AddAdmitted(t.Context(), ref, batch, storage.GrantWrite{}, c1.ID); !errors.Is(err, storage.ErrConflict) {
				t.Errorf("Add of %s = %v, want ErrConflict", name, err)
			}
		}
		if _, ok, err := repo.LookupAddReceipt(t.Context(), ref, c1.ID); err != nil || ok {
			t.Fatalf("a refused Add left a receipt: %v, %v", ok, err)
		}
		version, err := repo.AddAdmitted(t.Context(), ref, records, storage.GrantWrite{}, c1.ID)
		if err != nil {
			t.Fatal(err)
		}
		// Its exact retry replays from the receipt, a contract of its own.
		if replay, err := repo.AddAdmitted(t.Context(), ref, records, storage.GrantWrite{}, c1.ID); err != nil || replay != version {
			t.Fatalf("exact Add replay = %d, %v; want %d", replay, err, version)
		}
		if _, err := repo.PutIssuanceEndAdmitted(t.Context(), ref, storage.IssuanceEndRequest{Record: c1, Mode: issuance.EndModeReconcile}); err != nil {
			t.Fatal(err)
		}
		advanced, err := repo.AdvanceTarget(t.Context(), ref, one, &c2)
		if err != nil || advanced.Position != 1 || advanced.Slot == nil || advanced.Slot.Child.ID != c2.ID {
			t.Fatalf("AdvanceTarget = %+v, %v", advanced, err)
		}

		clock.Set(admission.Deadline)
		two := storage.TargetAt{Position: 1, Child: c2.ID}
		if outcome, _, err := repo.ClaimTargetDispatch(t.Context(), ref, two, 0, storage.OperationRequest, "send-4"); err != nil || outcome != storage.ClaimExpired {
			t.Fatalf("claim after the deadline = %v, %v; want no permission", outcome, err)
		}
		clock.Forbid()
		if observation, err := repo.GetAdmission(t.Context(), ref); err != nil || observation.Status != storage.AdmissionExpired {
			t.Fatalf("expiry was not committed: %+v, %v", observation, err)
		}
	})

	t.Run("a target child's first Add needs the batch its answer recorded", func(t *testing.T) {
		repo, clock, namespace := setup(t)
		// received reserves a fresh child under a new admission, sends once
		// and records the answer for that send.
		received := func(n byte, answer func(issuance.AdmissionRef, storage.TargetAt, []credential.Record) [sha256.Size]byte) (storage.Admission, issuance.ID, []credential.Record) {
			t.Helper()
			child, records := terminalBatch(t, "-"+string(rune('a'+n)))
			child.Issued = nil
			digest, err := child.Policy.Digest()
			if err != nil {
				t.Fatal(err)
			}
			plan := []storage.Target{{Issuer: child.CredentialIssuer, Configuration: "pid", Kind: storage.SelectorConfiguration, Selector: "pid", Format: "dc+sd-jwt", PolicyDigest: digest}}
			records = ofTarget(records, plan[0])
			clock.Set(AdmissionEpoch)
			admission := allocate(t, repo, initial(namespace, n))
			ref := admission.Ref
			child.Admission = &issuance.Admitted{Ref: ref, Deadline: admission.Deadline}
			if _, err := repo.ReserveTarget(t.Context(), storage.TargetRequest{Ref: ref, FlowID: "flow", Entry: storage.EntryRequest, Plan: plan, Candidate: &child}); err != nil {
				t.Fatal(err)
			}
			at := storage.TargetAt{Child: child.ID}
			if outcome, _, err := repo.ClaimTargetDispatch(t.Context(), ref, at, 0, storage.OperationRequest, "send-1"); err != nil || outcome != storage.ClaimGranted {
				t.Fatalf("claim = %v, %v", outcome, err)
			}
			if _, err := repo.RecordTargetOutcome(t.Context(), ref, at, 1, "send-1", storage.TargetOutcome{Kind: storage.OutcomeReceived, Response: answer(ref, at, records)}); err != nil {
				t.Fatal(err)
			}
			return admission, child.ID, records
		}
		unwritten := func(ref issuance.AdmissionRef, child issuance.ID, records []credential.Record) {
			t.Helper()
			if _, ok, err := repo.LookupAddReceipt(t.Context(), ref, child); err != nil || ok {
				t.Fatalf("receipt after a refused Add: %v, %v", ok, err)
			}
			for _, record := range records {
				if _, err := repo.Get(t.Context(), credential.IDFromRaw(record.Raw)); !errors.Is(err, storage.ErrNotFound) {
					t.Fatalf("record after a refused Add: %v", err)
				}
			}
		}

		n := byte(0)
		for name, answer := range map[string]func(issuance.AdmissionRef, storage.TargetAt, []credential.Record) [sha256.Size]byte{
			// A slot recorded before the normalized identity holds the
			// transport hash; its first Add holds.
			"a transport hash": func(issuance.AdmissionRef, storage.TargetAt, []credential.Record) [sha256.Size]byte {
				return sha256.Sum256([]byte("credential response"))
			},
			"another attempt": func(ref issuance.AdmissionRef, at storage.TargetAt, records []credential.Record) [sha256.Size]byte {
				return receivedResponse(ref, at, 2, "send-1", records)
			},
			"another dispatch": func(ref issuance.AdmissionRef, at storage.TargetAt, records []credential.Record) [sha256.Size]byte {
				return receivedResponse(ref, at, 1, "send-2", records)
			},
			"another occurrence": func(ref issuance.AdmissionRef, at storage.TargetAt, records []credential.Record) [sha256.Size]byte {
				at.Position = 1
				return receivedResponse(ref, at, 1, "send-1", records)
			},
			"another admission": func(ref issuance.AdmissionRef, at storage.TargetAt, records []credential.Record) [sha256.Size]byte {
				ref.ID += "-other"
				return receivedResponse(ref, at, 1, "send-1", records)
			},
		} {
			n++
			admission, child, records := received(n, answer)
			ref := admission.Ref
			clock.Set(AdmissionEpoch.Add(time.Minute))
			if _, err := repo.AddAdmitted(t.Context(), ref, records, storage.GrantWrite{}, child); !errors.Is(err, storage.ErrConflict) {
				t.Errorf("Add under %s = %v, want ErrConflict", name, err)
			}
			unwritten(ref, child, records)
			if observation, err := repo.GetAdmission(t.Context(), ref); err != nil || observation.Status != storage.AdmissionActive {
				t.Fatalf("%s: admission after the refusal = %+v, %v", name, observation, err)
			}
		}

		// The recorded batch for another Dataset or target holds without effects.
		n++
		admission, child, records := received(n, func(ref issuance.AdmissionRef, at storage.TargetAt, records []credential.Record) [sha256.Size]byte {
			return receivedResponse(ref, at, 1, "send-1", records)
		})
		// The same bytes for another Dataset or target fact never write.
		for name, change := range map[string]func(*credential.Record){
			"Dataset":       func(r *credential.Record) { r.Dataset += "-other" },
			"format":        func(r *credential.Record) { r.Format = "jwt_vc_json" },
			"issuer":        func(r *credential.Record) { r.Issuance.CredentialIssuer = "https://other.example" },
			"configuration": func(r *credential.Record) { r.Issuance.ConfigurationID = "other" },
			"policy":        func(r *credential.Record) { r.PolicyDigest = "other" },
		} {
			// One record of the batch differs; a Dataset is the batch's own.
			foreign := slices.Clone(records)
			change(&foreign[1])
			if name == "Dataset" {
				change(&foreign[0])
			}
			if _, err := repo.AddAdmitted(t.Context(), admission.Ref, foreign, storage.GrantWrite{}, child); !errors.Is(err, storage.ErrConflict) {
				t.Errorf("Add with another %s = %v, want ErrConflict", name, err)
			}
			unwritten(admission.Ref, child, records)
		}
		version, err := repo.AddAdmitted(t.Context(), admission.Ref, records, storage.GrantWrite{}, child)
		if err != nil {
			t.Fatalf("Add of the recorded batch for its target = %v", err)
		}
		if replay, err := repo.AddAdmitted(t.Context(), admission.Ref, records, storage.GrantWrite{}, child); err != nil || replay != version {
			t.Fatalf("exact replay = %d, %v; want %d", replay, err, version)
		}

		q := storage.TargetRequest{Ref: admission.Ref, Entry: storage.EntryDeferred, FlowID: "flow", Observed: storage.TargetAt{Child: child}}
		resolution, err := repo.ReserveTarget(t.Context(), q)
		if err != nil || resolution.Action != storage.ActionSettle || resolution.Receipt == nil ||
			resolution.Receipt.Issuance != child || len(resolution.Receipt.Credentials) != 2 {
			t.Fatalf("candidate resolution = %+v, %v", resolution, err)
		}
		recover := storage.IssuanceEndRequest{Record: resolution.Slot.Child, Mode: storage.EndModeRecoverTarget}
		end, err := repo.PutIssuanceEndAdmitted(t.Context(), admission.Ref, recover)
		if err != nil || !end.NewDecision || end.State != issuance.StateCompleted ||
			!slices.Equal(end.CredentialIDs, resolution.Receipt.Credentials) {
			t.Fatalf("candidate End = %+v, %v", end, err)
		}
		resolution, err = repo.ReserveTarget(t.Context(), q)
		if err != nil || resolution.Action != storage.ActionAdvance || resolution.End == nil ||
			resolution.End.NewDecision || !slices.Equal(resolution.End.CredentialIDs, end.CredentialIDs) {
			t.Fatalf("candidate advance resolution = %+v, %v", resolution, err)
		}
		settledRef := admission.Ref

		// The recorded batch past the deadline commits expiry and writes nothing.
		admission, child, records = received(100, func(ref issuance.AdmissionRef, at storage.TargetAt, records []credential.Record) [sha256.Size]byte {
			return receivedResponse(ref, at, 1, "send-1", records)
		})
		clock.Set(admission.Deadline)
		if _, err := repo.AddAdmitted(t.Context(), admission.Ref, records, storage.GrantWrite{}, child); !errors.Is(err, storage.ErrAdmissionExpired) {
			t.Fatalf("Add after the deadline = %v, want ErrAdmissionExpired", err)
		}
		unwritten(admission.Ref, child, records)
		if replay, err := repo.PutIssuanceEndAdmitted(t.Context(), settledRef, recover); err != nil ||
			replay.NewDecision || replay.ID != end.ID || !slices.Equal(replay.CredentialIDs, end.CredentialIDs) {
			t.Fatalf("candidate End replay after expiry = %+v, %v", replay, err)
		}
	})
}

// receivedResponse is the identity of the response that held records at at.
func receivedResponse(ref issuance.AdmissionRef, at storage.TargetAt, attempt uint64, dispatch string, records []credential.Record) [sha256.Size]byte {
	r := storage.ReceivedResponse{Admission: ref, Position: at.Position, Child: at.Child, Attempt: attempt, Dispatch: dispatch}
	for _, record := range records {
		r.Credentials = append(r.Credentials, credential.IDFromRaw(record.Raw))
	}
	return r.Digest()
}

// ofTarget is records as the child of target receives them: in its format,
// from its issuer and configuration, under its policy.
func ofTarget(records []credential.Record, target storage.Target) []credential.Record {
	records = slices.Clone(records)
	for n := range records {
		records[n].Format, records[n].PolicyDigest = target.Format, target.PolicyDigest
		records[n].Issuance.CredentialIssuer, records[n].Issuance.ConfigurationID = target.Issuer, target.Configuration
	}
	return records
}
