package repository

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

var testPolicy = credential.Policy{Formats: []string{"dc+sd-jwt"}, RequireKeyBinding: true}

// d1 and d2 are the Datasets the children of the identifier targets "one"
// and "two" write.
var d1, d2 = originDataset("one"), originDataset("two")

// targetDataset is the Dataset a slot's child writes for target.
func targetDataset(slot TargetSlot, target Target) credential.DatasetID {
	child, err := issuance.Restore(slot.Child)
	if err != nil {
		panic(err)
	}
	identifier := ""
	if target.Kind == SelectorIdentifier {
		identifier = target.Selector
	}
	return child.Dataset(identifier)
}

// foreignFacts each move a record of a pinned target to other facts while
// keeping its bytes.
var foreignFacts = []struct {
	name   string
	change func(*credential.Record)
}{
	{"Dataset", func(r *credential.Record) { r.Dataset += "-other" }},
	{"format", func(r *credential.Record) { r.Format = "jwt_vc_json" }},
	{"issuer", func(r *credential.Record) { r.Issuance.CredentialIssuer = "https://other.example" }},
	{"configuration", func(r *credential.Record) { r.Issuance.ConfigurationID = "other" }},
	{"policy", func(r *credential.Record) { r.PolicyDigest = "other" }},
}

// targetRec is rec for the targets these tests pin: their format, issuer,
// configuration and policy.
func targetRec(raw string, dataset credential.DatasetID, bound string) credential.Record {
	record := rec(raw, dataset, bound)
	digest, err := testPolicy.Digest()
	if err != nil {
		panic(err)
	}
	record.Format, record.PolicyDigest = "dc+sd-jwt", digest
	record.Issuance = credential.IssuanceSnapshot{CredentialIssuer: "https://issuer.example", ConfigurationID: "pid"}
	return record
}

func originDataset(selector string) credential.DatasetID {
	child, err := issuance.Begin("dataset", "https://issuer.example", []string{"urn:pid"}, testPolicy)
	if err != nil {
		panic(err)
	}
	return child.Dataset(selector)
}

func policyDigest(t fataler) string {
	t.Helper()
	digest, err := testPolicy.Digest()
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	return digest
}

func identifierTarget(t fataler, selector string) Target {
	return Target{
		Issuer: "https://issuer.example", Configuration: "pid", Kind: SelectorIdentifier, Selector: selector,
		Format: "dc+sd-jwt", Types: []string{"urn:pid"}, PolicyDigest: policyDigest(t),
	}
}

func configurationTarget(t fataler) Target {
	target := identifierTarget(t, "pid")
	target.Kind = SelectorConfiguration
	return target
}

// starting returns the Record Begin gives a child for target.
func starting(t fataler, id issuance.ID, target Target) issuance.Record {
	t.Helper()
	child, err := issuance.Begin(id, target.Issuer, target.Types, testPolicy)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	return child.Record()
}

// refreshing returns a refresh child's starting Record for admission.
func refreshing(t fataler, id issuance.ID, target Target, admission storage.Admission, version uint64) issuance.Record {
	t.Helper()
	record := starting(t, id, target)
	record.Refresh = &issuance.RefreshContext{
		GrantID: admission.GrantID, ConfigurationID: target.Configuration, Format: target.Format, Dataset: admission.Dataset, Version: version,
	}
	return record
}

func resolveQuery(ref issuance.AdmissionRef, plan []Target, candidate *issuance.Record) TargetRequest {
	return TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest, Plan: plan, Candidate: candidate}
}

func mustResolve(t fataler, a AdmissionState, s State, q TargetRequest, now time.Time) (AdmissionState, TargetDecision) {
	t.Helper()
	resolution, change, err := ReserveTarget(a, s, q, at(now))
	if err != nil {
		t.Fatalf("ReserveTarget = %v", err)
	}
	a, _ = apply(a, s, AdmittedChange{Admission: change})
	if err := ValidateAdmissionState(a, s); err != nil {
		t.Fatalf("state after ReserveTarget: %v", err)
	}
	return a, resolution
}

func mustClaim(t fataler, a AdmissionState, s State, ref issuance.AdmissionRef, pos TargetAt, observed uint64, operation TargetOperation, dispatch string, now time.Time) (AdmissionState, ClaimOutcome, TargetSlot) {
	t.Helper()
	outcome, slot, change, err := ClaimTargetDispatch(a, s, ref, pos, observed, operation, dispatch, at(now))
	if err != nil {
		t.Fatalf("ClaimTargetDispatch = %v", err)
	}
	a, _ = apply(a, s, AdmittedChange{Admission: change})
	return a, outcome, slot
}

func mustRecord(t fataler, a AdmissionState, s State, ref issuance.AdmissionRef, pos TargetAt, attempt uint64, dispatch string, outcome TargetOutcome) (AdmissionState, TargetSlot) {
	t.Helper()
	slot, change, err := RecordTargetOutcome(a, s, ref, pos, attempt, dispatch, outcome, a.Generation)
	if err != nil {
		t.Fatalf("RecordTargetOutcome = %v", err)
	}
	a, _ = apply(a, s, AdmittedChange{Admission: change})
	if err := ValidateAdmissionState(a, s); err != nil {
		t.Fatalf("state after RecordTargetOutcome: %v", err)
	}
	return a, slot
}

func mustAdvance(t fataler, a AdmissionState, s State, ref issuance.AdmissionRef, pos TargetAt, next *issuance.Record, now time.Time) (AdmissionState, TargetDecision) {
	t.Helper()
	resolution, change, err := AdvanceTarget(a, s, ref, pos, next, at(now))
	if err != nil {
		t.Fatalf("AdvanceTarget = %v", err)
	}
	a, _ = apply(a, s, AdmittedChange{Admission: change})
	if err := ValidateAdmissionState(a, s); err != nil {
		t.Fatalf("state after AdvanceTarget: %v", err)
	}
	return a, resolution
}

func response(n byte) [sha256.Size]byte { return sha256.Sum256([]byte{n}) }

// receivedOf is the received outcome of the response that holds raws at pos.
func receivedOf(ref issuance.AdmissionRef, pos TargetAt, attempt uint64, dispatch string, raws ...string) TargetOutcome {
	r := storage.ReceivedResponse{Admission: ref, Position: pos.Position, Child: pos.Child, Attempt: attempt, Dispatch: dispatch}
	for _, raw := range raws {
		r.Credentials = append(r.Credentials, ID([]byte(raw)))
	}
	return TargetOutcome{Kind: OutcomeReceived, Response: r.Digest()}
}

// completed records the End a completed child's Settle writes for its batch.
func completed(s State, child issuance.ID, dataset credential.DatasetID, raws ...string) State {
	s.Ends = cloneEnds(s.Ends)
	end := storage.IssuanceEnd{ID: child, Mode: issuance.EndModeReconcile, State: issuance.StateCompleted, Dataset: dataset}
	for _, raw := range raws {
		end.CredentialIDs = append(end.CredentialIDs, ID([]byte(raw)))
	}
	s.Ends[child] = end
	return s
}

func failed(s State, child issuance.ID) State {
	s.Ends = cloneEnds(s.Ends)
	s.Ends[child] = storage.IssuanceEnd{ID: child, Mode: issuance.EndModeFail, State: issuance.StateFailed, Failure: issuance.EndFailureObservedFailure}
	return s
}

func cloneEnds(ends map[issuance.ID]storage.IssuanceEnd) map[issuance.ID]storage.IssuanceEnd {
	clone := make(map[issuance.ID]storage.IssuanceEnd, len(ends)+1)
	for id, end := range ends {
		clone[id] = end
	}
	return clone
}

func decided(resolution TargetDecision) string {
	return fmt.Sprintf("action %d disposition %d reason %d", resolution.Action, resolution.Disposition, resolution.Reason)
}

func want(t *testing.T, resolution TargetDecision, action TargetAction, disposition TargetDisposition, reason TargetReason) {
	t.Helper()
	if resolution.Action != action || resolution.Disposition != disposition || resolution.Reason != reason {
		t.Fatalf("resolution %s, want action %d disposition %d reason %d", decided(resolution), action, disposition, reason)
	}
}

// The first verified plan is pinned once; an equal retry gets the winning
// child whatever ID it proposes, and other plans or facts refuse.
func TestReserveTargetPinsPlanAndReservesOnce(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	plan := []Target{identifierTarget(t, "one"), identifierTarget(t, "two")}

	unplanned, change, err := ReserveTarget(a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest}, at(epoch))
	if err != nil || len(change.Admissions) != 0 {
		t.Fatalf("no plan = %+v, %+v, %v", unplanned, change, err)
	}
	want(t, unplanned, ActionNone, TargetHold, ReasonNoPlan)

	// A candidate alone never reserves: the plan must come first.
	candidate := starting(t, "child-1", plan[0])
	if _, change, err := ReserveTarget(a, s, resolveQuery(ref, nil, &candidate), at(epoch)); err != nil || len(change.Admissions) != 0 {
		t.Fatalf("candidate without plan wrote %+v, %v", change, err)
	}

	a, first := mustResolve(t, a, s, resolveQuery(ref, plan, &candidate), epoch)
	want(t, first, ActionRequest, TargetContinue, ReasonNone)
	if first.Position != 0 || first.Slot == nil || first.Slot.Child.ID != "child-1" || first.Slot.Phase != TargetReserved || !samePlan(first.Plan, plan) {
		t.Fatalf("first resolution = %+v", first)
	}

	other := starting(t, "child-other", plan[0])
	retried, change, err := ReserveTarget(a, s, resolveQuery(ref, plan, &other), at(epoch.Add(time.Minute)))
	if err != nil || len(change.Admissions) != 0 {
		t.Fatalf("equal retry wrote %+v, %v", change, err)
	}
	if !reflect.DeepEqual(retried, first) {
		t.Fatalf("equal retry = %+v, want %+v", retried, first)
	}

	wrongIssuer := starting(t, "child-x", Target{Issuer: "https://other.example", Types: plan[0].Types})
	for name, q := range map[string]TargetRequest{
		"reordered plan":   resolveQuery(ref, []Target{plan[1], plan[0]}, nil),
		"shorter plan":     resolveQuery(ref, plan[:1], nil),
		"other selector":   resolveQuery(ref, []Target{identifierTarget(t, "three"), plan[1]}, nil),
		"other kind":       resolveQuery(ref, []Target{configurationTarget(t), plan[1]}, nil),
		"candidate facts":  resolveQuery(ref, nil, &wrongIssuer),
		"observed ahead":   {Ref: ref, FlowID: "flow", Entry: EntryRequest, Observed: TargetAt{Position: 1}},
		"observed foreign": {Ref: ref, FlowID: "flow", Entry: EntryRequest, Observed: TargetAt{Child: "child-other"}},
	} {
		if _, _, err := ReserveTarget(a, s, q, at(epoch)); !errors.Is(err, storage.ErrConflict) {
			t.Errorf("%s: %v, want ErrConflict", name, err)
		}
	}
	bound := candidate
	bound.BoundKeys = []key.Ref{{ID: "k"}}
	for name, q := range map[string]TargetRequest{
		"empty plan":          resolveQuery(ref, []Target{}, nil),
		"configuration alias": resolveQuery(ref, []Target{{Issuer: "i", Configuration: "c", Kind: SelectorConfiguration, Selector: "d", Format: "f", PolicyDigest: "p"}}, nil),
		"unknown entry":       {Ref: ref},
		"bound candidate":     resolveQuery(ref, nil, &bound),
		"negative position":   {Ref: ref, FlowID: "flow", Entry: EntryRequest, Observed: TargetAt{Position: -1}},
	} {
		if _, _, err := ReserveTarget(a, s, q, at(epoch)); !errors.Is(err, credential.ErrMalformed) {
			t.Errorf("%s: %v, want ErrMalformed", name, err)
		}
	}
}

// One request carries two identifiers of one configuration through a
// dispatch, its response, Add, End and advance into the second target, whose
// resolution carries the first child's receipt for the grant join.
func TestTargetNormalSequence(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	plan := []Target{identifierTarget(t, "one"), identifierTarget(t, "two")}
	c1, c2 := starting(t, "child-1", plan[0]), starting(t, "child-2", plan[1])
	a, _ = mustResolve(t, a, s, resolveQuery(ref, plan, &c1), epoch)
	one := TargetAt{Position: 0, Child: "child-1"}

	a, granted, _ := mustClaim(t, a, s, ref, one, 0, OperationRequest, "send-1", epoch)
	if granted != ClaimGranted {
		t.Fatalf("claim = %d", granted)
	}
	a, replayed, _ := mustClaim(t, a, s, ref, one, 0, OperationRequest, "send-1", epoch)
	if replayed != ClaimReplayed {
		t.Fatalf("claim replay = %d", replayed)
	}
	for observed, dispatch := range map[uint64]string{0: "send-2", 1: "send-2", 2: "send-1"} {
		if _, _, _, err := ClaimTargetDispatch(a, s, ref, one, observed, OperationRequest, dispatch, at(epoch)); !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("claim of attempt %d by %s = %v", observed, dispatch, err)
		}
	}
	// A restored host that only saw the plan holds: the send's outcome is unknown.
	_, held := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest}, epoch)
	want(t, held, ActionNone, TargetHold, ReasonDispatchUnknown)
	if held.Slot.Dispatch != "send-1" || held.Slot.Operation != OperationRequest {
		t.Fatalf("hold lacks the dispatch to reconcile: %+v", held.Slot)
	}

	got := receivedOf(ref, one, 1, "send-1", "one")
	if _, _, err := RecordTargetOutcome(a, s, ref, one, 1, "send-9", got, a.Generation); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("outcome for another dispatch = %v", err)
	}
	if _, _, err := RecordTargetOutcome(a, s, ref, one, 1, "send-1", got, a.Generation+1); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("outcome from a stale writer = %v", err)
	}
	a, received := mustRecord(t, a, s, ref, one, 1, "send-1", got)
	if received.Phase != TargetReceived || received.Response != got.Response {
		t.Fatalf("recorded slot = %+v", received)
	}
	if _, change, err := RecordTargetOutcome(a, s, ref, one, 1, "send-1", got, a.Generation); err != nil || len(change.Admissions) != 0 {
		t.Fatalf("outcome replay wrote %+v, %v", change, err)
	}
	_, receive := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest}, epoch)
	want(t, receive, ActionReceive, TargetContinue, ReasonNone)
	if _, _, err := RecordTargetOutcome(a, s, ref, one, 1, "send-1", TargetOutcome{Kind: OutcomeReceived, Response: response(2)}, a.Generation); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("a second response for one dispatch = %v", err)
	}

	// The first Add must be the batch that answer recorded, with the Dataset
	// and target facts the child and its pinned target decide, whatever the
	// phase allows.
	for _, fact := range foreignFacts {
		record := targetRec("one", d1, "h1")
		fact.change(&record)
		if _, change, err := AddAdmitted(a, s, ref, []credential.Record{record}, first(admission), "child-1", at(epoch)); !errors.Is(err, storage.ErrConflict) || change.Store != nil || len(change.Admission.Admissions) != 0 {
			t.Fatalf("another %s = %+v, %v; want a refusal without effects", fact.name, change, err)
		}
	}
	for name, records := range map[string][]credential.Record{
		"another batch":       {targetRec("other", d1, "h1")},
		"an extra credential": {targetRec("one", d1, "h1"), targetRec("two", d1, "h2")},
	} {
		if _, change, err := AddAdmitted(a, s, ref, records, first(admission), "child-1", at(epoch)); !errors.Is(err, storage.ErrConflict) || change.Store != nil || len(change.Admission.Admissions) != 0 {
			t.Fatalf("%s = %+v, %v; want a refusal without effects", name, change, err)
		}
	}
	a, s, _ = mustAdd(t, a, s, ref, []credential.Record{targetRec("one", d1, "h1")}, first(admission), "child-1", epoch)
	_, settle := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest}, epoch)
	want(t, settle, ActionSettle, TargetContinue, ReasonNone)

	before := cloneRow(a.Admissions[ref.ID])
	unended, change, err := AdvanceTarget(a, s, ref, one, &c2, at(epoch))
	if err != nil || len(change.Admissions) != 0 {
		t.Fatalf("advance without End wrote %+v, %v", change, err)
	}
	want(t, unended, ActionNone, TargetHold, ReasonEndMissing)
	if wrong := completed(s, "child-1", d1, "other"); true {
		if _, _, err := AdvanceTarget(a, wrong, ref, one, nil, at(epoch)); !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("End with other credentials = %v", err)
		}
	}

	s = completed(s, "child-1", d1, "one")
	_, ready := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest}, epoch)
	want(t, ready, ActionAdvance, TargetContinue, ReasonNone)
	a, second := mustAdvance(t, a, s, ref, one, &c2, epoch)
	want(t, second, ActionRequest, TargetContinue, ReasonNone)
	receipt := a.Admissions[ref.ID].Adds["child-1"]
	if second.Position != 1 || second.Slot.Child.ID != "child-2" || second.Join == nil || !reflect.DeepEqual(*second.Join, receipt) || second.Join.GrantID != admission.GrantID {
		t.Fatalf("second target = %+v, join %+v", second, second.Join)
	}
	if !reflect.DeepEqual(a.Admissions[ref.ID].Adds, before.Adds) {
		t.Fatal("advance rewrote the Add receipts")
	}

	// The host's checkpoint still shows target one: it adopts target two.
	_, stale := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest, Observed: one}, epoch)
	if !stale.Superseded || stale.Position != 1 || stale.Slot.Child.ID != "child-2" {
		t.Fatalf("stale host = %+v", stale)
	}
	repeated, change, err := AdvanceTarget(a, s, ref, one, &c2, at(epoch))
	if err != nil || len(change.Admissions) != 0 || repeated.Position != 1 || repeated.Slot.Child.ID != "child-2" {
		t.Fatalf("repeated advance = %+v, %+v, %v", repeated, change, err)
	}

	// A verified challenge lets the same child send again under a new dispatch.
	two := TargetAt{Position: 1, Child: "child-2"}
	a, _, _ = mustClaim(t, a, s, ref, two, 0, OperationRequest, "send-3", epoch)
	a, _ = mustRecord(t, a, s, ref, two, 1, "send-3", TargetOutcome{Kind: OutcomeRetry})
	_, retry := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest}, epoch)
	want(t, retry, ActionRequest, TargetContinue, ReasonNone)
	if _, _, _, err := ClaimTargetDispatch(a, s, ref, two, 1, OperationRequest, "send-3", at(epoch)); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("reused dispatch = %v", err)
	}
	a, _, _ = mustClaim(t, a, s, ref, two, 1, OperationRequest, "send-4", epoch)
	// The answer to the first send arrives late: it matches no current attempt.
	if _, _, err := RecordTargetOutcome(a, s, ref, two, 1, "send-3", TargetOutcome{Kind: OutcomeReceived, Response: response(3)}, a.Generation); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("late answer to an old attempt = %v", err)
	}
	s = failed(s, "child-2")
	a, done := mustAdvance(t, a, s, ref, two, nil, epoch)
	want(t, done, ActionNone, TargetFinish, ReasonPlanDone)
	if done.Position != 2 || done.Slot != nil {
		t.Fatalf("finished plan = %+v", done)
	}
	if _, _, err := AdvanceTarget(a, s, ref, TargetAt{Position: 2, Child: "child-3"}, nil, at(epoch)); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("advance past the plan = %v", err)
	}
}

// The deferred entry polls only its own deferred child; the normal entry
// exposes the wait, and a deferred call after the child completed finishes.
func TestTargetDeferredEntry(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	plan := []Target{configurationTarget(t), identifierTarget(t, "two")}
	c1 := starting(t, "child-1", plan[0])
	// The configuration target's child writes its own batch Dataset.
	c1Dataset := targetDataset(TargetSlot{Child: c1}, plan[0])
	a, _ = mustResolve(t, a, s, resolveQuery(ref, plan, &c1), epoch)
	one := TargetAt{Child: "child-1"}

	_, nothing := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryDeferred}, epoch)
	want(t, nothing, ActionNone, TargetFinish, ReasonNothingToPoll)

	a, _, _ = mustClaim(t, a, s, ref, one, 0, OperationRequest, "send-1", epoch)
	if _, _, _, err := ClaimTargetDispatch(a, s, ref, one, 1, OperationPoll, "poll-0", at(epoch)); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("poll before deferral = %v", err)
	}
	later := time.Date(2026, 12, 1, 0, 5, 0, 0, time.FixedZone("x", 3600))
	a, _ = mustRecord(t, a, s, ref, one, 1, "send-1", TargetOutcome{Kind: OutcomeDeferred, Transaction: "tx-1", NotBefore: later})

	_, normal := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest}, epoch)
	want(t, normal, ActionNone, TargetFinish, ReasonDeferred)
	_, poll := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryDeferred}, epoch)
	want(t, poll, ActionPoll, TargetContinue, ReasonNone)
	if poll.Slot.Transaction != "tx-1" || !poll.Slot.NotBefore.Equal(later) || poll.Slot.NotBefore.Location() != time.UTC {
		t.Fatalf("poll evidence = %+v", poll.Slot)
	}
	if _, _, _, err := ClaimTargetDispatch(a, s, ref, one, 1, OperationRequest, "send-2", at(epoch)); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("resend of a deferred child = %v", err)
	}

	// Polls progress over several attempts: a deferral again, a verified DPoP
	// challenge that keeps the transaction and time, then the batch.
	a, _, _ = mustClaim(t, a, s, ref, one, 1, OperationPoll, "poll-1", later)
	if _, _, err := RecordTargetOutcome(a, s, ref, one, 2, "poll-1", TargetOutcome{Kind: OutcomeDeferred, Transaction: "tx-2", NotBefore: later}, a.Generation); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("poll deferral with another transaction = %v", err)
	}
	again := later.Add(time.Minute)
	a, _ = mustRecord(t, a, s, ref, one, 2, "poll-1", TargetOutcome{Kind: OutcomeDeferred, Transaction: "tx-1", NotBefore: again})
	// The deferral and a challenge leave the same next phase; only the same
	// answer replays, and neither stands for the other.
	deferral := TargetOutcome{Kind: OutcomeDeferred, Transaction: "tx-1", NotBefore: again}
	sameAnswer := func(attempt uint64, dispatch string, replay, other TargetOutcome) {
		t.Helper()
		if _, change, err := RecordTargetOutcome(a, s, ref, one, attempt, dispatch, replay, a.Generation); err != nil || !change.Empty() {
			t.Fatalf("replay of answer %d = %+v, %v", replay.Kind, change, err)
		}
		if _, _, err := RecordTargetOutcome(a, s, ref, one, attempt, dispatch, other, a.Generation); !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("answer %d after answer %d = %v", other.Kind, replay.Kind, err)
		}
	}
	sameAnswer(2, "poll-1", deferral, TargetOutcome{Kind: OutcomeRetry})
	a, _, _ = mustClaim(t, a, s, ref, one, 2, OperationPoll, "poll-2", again)
	a, challenged := mustRecord(t, a, s, ref, one, 3, "poll-2", TargetOutcome{Kind: OutcomeRetry})
	sameAnswer(3, "poll-2", TargetOutcome{Kind: OutcomeRetry}, deferral)
	if challenged.Phase != TargetDeferred || challenged.Transaction != "tx-1" || !challenged.NotBefore.Equal(again) || challenged.Attempt != 3 {
		t.Fatalf("challenged poll = %+v", challenged)
	}
	_, eligible := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryDeferred}, again)
	want(t, eligible, ActionPoll, TargetContinue, ReasonNone)
	// A caller that observed the deferral before the challenge is stale even
	// though the slot is deferred again.
	before := cloneRow(a.Admissions[ref.ID])
	if _, _, _, err := ClaimTargetDispatch(a, s, ref, one, 2, OperationPoll, "poll-9", at(again)); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("claim from an old observation = %v", err)
	}
	// The next attempt may reuse the ID of an older one; a late answer to
	// that older attempt still matches nothing current.
	a, _, _ = mustClaim(t, a, s, ref, one, 3, OperationPoll, "poll-1", again)
	if _, _, err := RecordTargetOutcome(a, s, ref, one, 2, "poll-1", TargetOutcome{Kind: OutcomeReceived, Response: response(6)}, a.Generation); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("answer to an old attempt = %v", err)
	}
	if _, _, err := RecordTargetOutcome(a, s, ref, one, 3, "poll-2", TargetOutcome{Kind: OutcomeReceived, Response: response(6)}, a.Generation); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("answer by the previous dispatch = %v", err)
	}
	if got := a.Admissions[ref.ID].Targets.Slots[0]; got.Attempt != before.Targets.Slots[0].Attempt+1 || got.Dispatch != "poll-1" {
		t.Fatalf("old observations or answers changed the slot: %+v", got)
	}
	a, _ = mustRecord(t, a, s, ref, one, 4, "poll-1", receivedOf(ref, one, 4, "poll-1", "one"))
	a, s, _ = mustAdd(t, a, s, ref, []credential.Record{targetRec("one", c1Dataset, "h1")}, first(admission), "child-1", epoch)
	s = completed(s, "child-1", c1Dataset, "one")
	a, _ = mustAdvance(t, a, s, ref, one, nil, epoch)

	// The deferred call restored from before completion adopts the new
	// position and polls nothing; target two is not reserved by it either.
	c2 := starting(t, "child-2", plan[1])
	stale, change, err := ReserveTarget(a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryDeferred, Observed: one, Candidate: &c2}, at(epoch))
	if err != nil || len(change.Admissions) != 0 {
		t.Fatalf("stale deferred call wrote %+v, %v", change, err)
	}
	want(t, stale, ActionNone, TargetFinish, ReasonNothingToPoll)
	if !stale.Superseded || stale.Position != 1 || stale.Slot != nil {
		t.Fatalf("stale deferred call = %+v", stale)
	}

	// A request entry restored from the old observation returns the current
	// position. Its candidate described the old occurrence: it reserves
	// nothing and is not compared, so another type raises no conflict.
	oldKind := starting(t, "child-9", plan[0])
	for _, candidate := range []*issuance.Record{&c2, &oldKind} {
		got, change, err := ReserveTarget(a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest, Observed: one, Candidate: candidate}, at(epoch))
		if err != nil || len(change.Admissions) != 0 {
			t.Fatalf("stale request with %s wrote %+v, %v", candidate.ID, change, err)
		}
		want(t, got, ActionNone, TargetHold, ReasonNoCandidate)
		if !got.Superseded || got.Position != 1 || got.Slot != nil {
			t.Fatalf("stale request with %s = %+v", candidate.ID, got)
		}
	}
	// Resolving again at the current position reserves the successor; a
	// stale call with a mismatched candidate still only reads it.
	a, adopted := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest, Observed: TargetAt{Position: 1}, Candidate: &c2}, epoch)
	want(t, adopted, ActionRequest, TargetContinue, ReasonNone)
	got, change, err := ReserveTarget(a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest, Observed: one, Candidate: &oldKind}, at(epoch))
	if err != nil || len(change.Admissions) != 0 || !got.Superseded || got.Slot == nil || got.Slot.Child.ID != "child-2" {
		t.Fatalf("stale request after the successor's reservation = %+v, %+v, %v", got, change, err)
	}
	want(t, got, ActionRequest, TargetContinue, ReasonNone)
	// Whatever the successor has reached, the stale deferred call finishes
	// with the successor's snapshot and directs none of its effects.
	two := TargetAt{Position: 1, Child: "child-2"}
	staleFinishes := func(stage string, current TargetAction) {
		t.Helper()
		got, change, err := ReserveTarget(a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryDeferred, Observed: one}, at(epoch))
		if err != nil || len(change.Admissions) != 0 {
			t.Fatalf("%s: stale deferred call wrote %+v, %v", stage, change, err)
		}
		want(t, got, ActionNone, TargetFinish, ReasonSuperseded)
		if !got.Superseded || got.Slot == nil || got.Slot.Child.ID != "child-2" {
			t.Fatalf("%s: stale deferred call = %+v", stage, got)
		}
		_, fresh := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryDeferred, Observed: two}, epoch)
		want(t, fresh, current, TargetContinue, ReasonNone)
	}
	a, _, _ = mustClaim(t, a, s, ref, two, 0, OperationRequest, "send-2", epoch)
	a, _ = mustRecord(t, a, s, ref, two, 1, "send-2", TargetOutcome{Kind: OutcomeDeferred, Transaction: "tx-2", NotBefore: epoch})
	staleFinishes("deferred successor", ActionPoll)
	a, _, _ = mustClaim(t, a, s, ref, two, 1, OperationPoll, "poll-2", epoch)
	a, _ = mustRecord(t, a, s, ref, two, 2, "poll-2", receivedOf(ref, two, 2, "poll-2", "two"))
	a, s, _ = mustAdd(t, a, s, ref, []credential.Record{targetRec("two", d2, "h2")}, storage.GrantWrite{}, "child-2", epoch)
	staleFinishes("successor with a receipt", ActionSettle)
	s = completed(s, "child-2", d2, "two")
	staleFinishes("ended successor", ActionAdvance)
}

// A refresh pins its one target with the original capture: the grant, its
// captured version and the selected Dataset. A later version cannot take over.
func TestTargetRefresh(t *testing.T) {
	a, s, admission := refreshAdmission(t, "")
	ref := admission.Ref
	target := configurationTarget(t)
	if _, _, err := ReserveTarget(a, s, resolveQuery(ref, []Target{target, target}, nil), at(epoch)); !errors.Is(err, credential.ErrMalformed) {
		t.Fatalf("two refresh targets = %v", err)
	}
	plain := starting(t, "refresh-1", target)
	later := refreshing(t, "refresh-1", target, admission, admission.GrantVersion+1)
	otherFormat := refreshing(t, "refresh-1", target, admission, admission.GrantVersion)
	otherFormat.Refresh.Format = "jwt_vc_json"
	for name, candidate := range map[string]issuance.Record{"no capture": plain, "later version": later, "other format": otherFormat} {
		if _, _, err := ReserveTarget(a, s, resolveQuery(ref, []Target{target}, &candidate), at(epoch)); !errors.Is(err, storage.ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
	original := refreshing(t, "refresh-1", target, admission, admission.GrantVersion)
	a, resolution := mustResolve(t, a, s, resolveQuery(ref, []Target{target}, &original), epoch)
	want(t, resolution, ActionRequest, TargetContinue, ReasonNone)
	if resolution.Kind != storage.AdmissionRefresh || resolution.GrantID != "shared" || resolution.GrantVersion != 3 || *resolution.Slot.Child.Refresh != *original.Refresh {
		t.Fatalf("refresh resolution = %+v", resolution)
	}
	// A fresh BeginRefresh proposes another ID for the same capture: the winner stays.
	fresh := refreshing(t, "refresh-2", target, admission, admission.GrantVersion)
	_, again := mustResolve(t, a, s, resolveQuery(ref, []Target{target}, &fresh), epoch)
	if again.Slot.Child.ID != "refresh-1" {
		t.Fatalf("fresh BeginRefresh took over: %+v", again.Slot)
	}
}

// The one ownership gate: a child may not spell anything the store holds,
// and a reserved child writes only under its own admission.
func TestTargetOwnershipGate(t *testing.T) {
	a, s, admission := admitted(t)
	a, s, second := mustAllocate(t, a, s, initial(2, epoch.Add(hour)), epoch)
	plan := []Target{identifierTarget(t, "one")}
	c1 := starting(t, "child-1", plan[0])
	a, _ = mustResolve(t, a, s, resolveQuery(admission.Ref, plan, &c1), epoch)
	a, s, _ = mustAdd(t, a, s, second.Admission.Ref, []credential.Record{targetRec("direct", "d9", "h9")}, storage.GrantWrite{}, "direct-child", epoch)
	s.Ends = cloneEnds(s.Ends)
	s.Ends["ended"] = storage.IssuanceEnd{ID: "ended", Mode: issuance.EndModeFail, State: issuance.StateFailed, Failure: issuance.EndFailureObservedFailure}
	s.Allocations = map[key.AllocationID]storage.KeyAllocation{"alloc": {ID: "alloc", Owner: storage.IssuanceKeyOwner("lost-child"), State: storage.KeyAllocationPending}}

	for _, id := range []issuance.ID{"child-1", "direct-child", "ended", "alloc", "lost-child", "a/1", issuance.ID(admission.GrantID), issuance.ID(second.Admission.GrantID)} {
		candidate := starting(t, id, plan[0])
		_, change, err := ReserveTarget(a, s, resolveQuery(second.Admission.Ref, plan, &candidate), at(epoch))
		if !errors.Is(err, storage.ErrConflict) || len(change.Admissions) != 0 {
			t.Errorf("candidate %q = %v, %+v", id, err, change)
		}
	}
	if _, _, err := AddAdmitted(a, s, second.Admission.Ref, []credential.Record{targetRec("x", d1, "h1")}, storage.GrantWrite{}, "child-1", at(epoch)); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("Add of another admission's child = %v", err)
	}
	owner, position, ok := TargetOwner(a, "child-1")
	if !ok || owner != admission.Ref || position != 0 {
		t.Fatalf("owner = %+v %d %t", owner, position, ok)
	}
	if _, _, ok := TargetOwner(a, "direct-child"); ok {
		t.Fatal("a direct child has a target owner")
	}
}

// After the deadline nothing new starts: resolution commits the expiry and
// reserves nothing, a claim sends nothing, and evidence can still be recorded.
func TestTargetExpiry(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	plan := []Target{identifierTarget(t, "one"), identifierTarget(t, "two")}
	c1 := starting(t, "child-1", plan[0])
	a, _ = mustResolve(t, a, s, resolveQuery(ref, plan, &c1), epoch)
	one := TargetAt{Child: "child-1"}
	a, _, _ = mustClaim(t, a, s, ref, one, 0, OperationRequest, "send-1", epoch)

	expired, change, err := ReserveTarget(a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest}, at(admission.Deadline))
	if err != nil || change.Admissions[ref.ID] == nil || change.Admissions[ref.ID].Status != storage.AdmissionExpired || expired.Status != storage.AdmissionExpired {
		t.Fatalf("expiry = %+v, %+v, %v", expired, change, err)
	}
	a, _ = apply(a, s, AdmittedChange{Admission: change})
	a, _ = mustRecord(t, a, s, ref, one, 1, "send-1", TargetOutcome{Kind: OutcomeReceived, Response: response(1)})
	_, received := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest}, admission.Deadline)
	want(t, received, ActionNone, TargetHold, ReasonExpired)

	a, s, _ = mustAdd(t, a, s, ref, nil, storage.GrantWrite{}, "", admission.Deadline)
	s = failed(s, "child-1")
	c2 := starting(t, "child-2", plan[1])
	_, past := mustAdvance(t, a, s, ref, one, &c2, admission.Deadline)
	want(t, past, ActionNone, TargetHold, ReasonExpired)
	if past.Position != 1 || past.Slot != nil {
		t.Fatalf("expired advance reserved a child: %+v", past)
	}

	b, s2, other := admitted(t)
	b, _ = mustResolve(t, b, s2, resolveQuery(other.Ref, plan, &c1), epoch)
	outcome, _, change, err := ClaimTargetDispatch(b, s2, other.Ref, one, 0, OperationRequest, "send-1", at(other.Deadline))
	if err != nil || outcome != ClaimExpired || change.Admissions[other.Ref.ID].Targets.Slots[0].Phase != TargetReserved {
		t.Fatalf("claim after deadline = %d, %+v, %v", outcome, change, err)
	}
}

// Values cross the boundary by copy: changing a candidate, a plan or a
// resolution after the call leaves the stored state as it was.
func TestTargetValuesAreOwned(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	plan := []Target{identifierTarget(t, "one")}
	c1 := starting(t, "child-1", plan[0])
	a, resolution := mustResolve(t, a, s, resolveQuery(ref, plan, &c1), epoch)
	stored := cloneRow(a.Admissions[ref.ID])

	plan[0].Types[0] = "changed"
	c1.Types[0], c1.Policy.Formats[0] = "changed", "changed"
	resolution.Plan[0].Types[0] = "changed"
	resolution.Slot.Child.Policy.Formats[0] = "changed"
	resolution.Slot.Child.Types[0] = "changed"
	if !reflect.DeepEqual(a.Admissions[ref.ID], stored) {
		t.Fatal("a caller's change reached the stored row")
	}
	again := cloneRow(a.Admissions[ref.ID])
	again.Targets.Plan[0].Issuer = "changed"
	if a.Admissions[ref.ID].Targets.Plan[0].Issuer == "changed" {
		t.Fatal("cloneRow shares the plan")
	}
}

// ValidateAdmissionState refuses target state no decision leaves.
func TestValidateTargets(t *testing.T) {
	a, s, admission := admitted(t)
	a, s, second := mustAllocate(t, a, s, initial(2, epoch.Add(hour)), epoch)
	ref := admission.Ref
	plan := []Target{identifierTarget(t, "one"), identifierTarget(t, "two")}
	c1 := starting(t, "child-1", plan[0])
	a, _ = mustResolve(t, a, s, resolveQuery(ref, plan, &c1), epoch)
	if err := ValidateAdmissionState(a, s); err != nil {
		t.Fatal(err)
	}
	broken := map[string]func(*AdmissionState){
		"empty plan":  func(a *AdmissionState) { targets(a, ref).Plan = []Target{} },
		"empty slots": func(a *AdmissionState) { targets(a, ref).Slots = []TargetSlot{} },
		"more slots":  func(a *AdmissionState) { p := targets(a, ref); p.Slots = append(p.Slots, p.Slots[0], p.Slots[0]) },
		"slot after open": func(a *AdmissionState) {
			p := targets(a, ref)
			p.Slots = append(p.Slots, slotFor(t, "child-2", plan[1]))
		},
		"child for target": func(a *AdmissionState) { targets(a, ref).Slots[0].Child.Types = []string{"other"} },
		"no dispatch":      func(a *AdmissionState) { targets(a, ref).Slots[0].Phase = TargetDispatched },
		"stray response":   func(a *AdmissionState) { targets(a, ref).Slots[0].Response = response(1) },
		"stray outcome":    func(a *AdmissionState) { targets(a, ref).Slots[0].Outcome = issuance.StateFailed },
		"stray answer":     func(a *AdmissionState) { targets(a, ref).Slots[0].Answer = OutcomeRetry },
		"ended no receipt": func(a *AdmissionState) {
			slot := &targets(a, ref).Slots[0]
			slot.Phase, slot.Outcome = TargetEnded, issuance.StateCompleted
		},
		"deferred local time": func(a *AdmissionState) {
			slot := &targets(a, ref).Slots[0]
			slot.Phase, slot.Dispatch, slot.Operation, slot.Transaction = TargetDeferred, "d", OperationRequest, "tx"
			slot.NotBefore = epoch.In(time.FixedZone("x", 3600))
		},
		"child twice": func(a *AdmissionState) {
			row := a.Admissions[second.Admission.Ref.ID]
			row.Targets = &TargetProgress{Plan: plan[:1], Slots: []TargetSlot{slotFor(t, "child-1", plan[0])}}
			a.Admissions[second.Admission.Ref.ID] = row
		},
		"foreign receipt": func(a *AdmissionState) {
			row := a.Admissions[second.Admission.Ref.ID]
			row.Adds["child-1"] = storage.AddReceipt{Request: response(1), Issuance: "child-1", Dataset: d1, Credentials: []credential.ID{ID([]byte("x"))}}
			a.Admissions[second.Admission.Ref.ID] = row
		},
		"child spells admission": func(a *AdmissionState) { targets(a, ref).Slots[0].Child.ID = "a/2" },
		"receipt before an answer": func(a *AdmissionState) {
			row := a.Admissions[ref.ID]
			row.Adds["child-1"] = storage.AddReceipt{Request: response(1), Issuance: "child-1", Dataset: d1, Credentials: []credential.ID{ID([]byte("x"))}}
			a.Admissions[ref.ID] = row
		},
	}
	for name, breakState := range broken {
		damaged := cloneAdmissions(a)
		breakState(&damaged)
		if err := ValidateAdmissionState(damaged, s); !errors.Is(err, credential.ErrSchema) {
			t.Errorf("%s: %v, want ErrSchema", name, err)
		}
	}
	// An ended slot keeps the evidence its advance used: the End with the
	// same outcome and, when completed, the receipt for that Dataset and batch.
	a, _, _ = mustClaim(t, a, s, ref, TargetAt{Child: "child-1"}, 0, OperationRequest, "send-1", epoch)
	a, _ = mustRecord(t, a, s, ref, TargetAt{Child: "child-1"}, 1, "send-1", receivedOf(ref, TargetAt{Child: "child-1"}, 1, "send-1", "one"))
	a, s, _ = mustAdd(t, a, s, ref, []credential.Record{targetRec("one", d1, "h1")}, first(admission), "child-1", epoch)
	// The reserved child's own receipt does not hide another admission's
	// receipt for it, whatever order the rows are read in.
	// The foreign receipt is the valid one the Add wrote, as a direct write
	// of the other admission: under a child no target reserved it is valid.
	foreign := func(child issuance.ID) AdmissionState {
		receipt := a.Admissions[ref.ID].Adds["child-1"]
		receipt.Issuance, receipt.GrantID, receipt.GrantVersion = child, "", 0
		damaged := cloneAdmissions(a)
		row := damaged.Admissions[second.Admission.Ref.ID]
		row.Adds[child] = receipt
		damaged.Admissions[second.Admission.Ref.ID] = row
		return damaged
	}
	if err := ValidateAdmissionState(foreign("direct-9"), s); err != nil {
		t.Fatalf("the same receipt as a direct write: %v", err)
	}
	for range 64 {
		if err := ValidateAdmissionState(foreign("child-1"), s); !errors.Is(err, credential.ErrSchema) {
			t.Fatalf("own and foreign receipt: %v, want ErrSchema", err)
		}
	}
	ended := completed(s, "child-1", d1, "one")
	a, _ = mustAdvance(t, a, ended, ref, TargetAt{Child: "child-1"}, nil, epoch)
	if err := ValidateAdmissionState(a, ended); err != nil {
		t.Fatalf("a completed child's ended slot: %v", err)
	}
	// An ended slot keeps exactly the fields of the phase it ended from.
	for name, breakSlot := range map[string]func(*TargetSlot){
		"no response":     func(slot *TargetSlot) { slot.Response = [32]byte{} },
		"transaction":     func(slot *TargetSlot) { slot.Transaction = "tx" },
		"no operation":    func(slot *TargetSlot) { slot.Operation = 0 },
		"no attempt":      func(slot *TargetSlot) { slot.Attempt = 0 },
		"no dispatch":     func(slot *TargetSlot) { slot.Dispatch = "" },
		"invalid outcome": func(slot *TargetSlot) { slot.Outcome = issuance.StateStarted },
	} {
		damaged := cloneAdmissions(a)
		breakSlot(&targets(&damaged, ref).Slots[0])
		if err := ValidateAdmissionState(damaged, ended); !errors.Is(err, credential.ErrSchema) {
			t.Errorf("ended slot with %s: %v, want ErrSchema", name, err)
		}
	}
	for _, answer := range []OutcomeKind{0, OutcomeDeferred, OutcomeRetry} {
		damaged := cloneAdmissions(a)
		targets(&damaged, ref).Slots[0].Answer = answer
		if err := ValidateAdmissionState(damaged, ended); !errors.Is(err, credential.ErrSchema) {
			t.Errorf("ended slot with a receipt and answer %d: %v, want ErrSchema", answer, err)
		}
	}
	for name, store := range map[string]State{
		"End missing":       s,
		"End failed":        failed(s, "child-1"),
		"other credentials": completed(s, "child-1", d1, "other"),
		"other Dataset":     completed(s, "child-1", d2, "one"),
	} {
		if err := ValidateAdmissionState(a, store); !errors.Is(err, credential.ErrSchema) {
			t.Errorf("%s: %v, want ErrSchema", name, err)
		}
	}
	failedState, failedStore, failedAdmission := admitted(t)
	failedState, _ = mustResolve(t, failedState, failedStore, resolveQuery(failedAdmission.Ref, plan, &c1), epoch)
	failedStore = failed(failedStore, "child-1")
	failedState, _ = mustAdvance(t, failedState, failedStore, failedAdmission.Ref, TargetAt{Child: "child-1"}, nil, epoch)
	if err := ValidateAdmissionState(failedState, failedStore); err != nil {
		t.Fatalf("a failed child's ended slot: %v", err)
	}
	// A failed child may end from any phase; its slot still keeps that
	// phase's fields: an answer of deferral without its transaction is not one.
	damagedFailed := cloneAdmissions(failedState)
	targets(&damagedFailed, failedAdmission.Ref).Slots[0].Answer = OutcomeDeferred
	if err := ValidateAdmissionState(damagedFailed, failedStore); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("a failed slot with a bare deferral answer = %v", err)
	}
	if err := ValidateAdmissionState(failedState, completed(failedStore, "child-1", d1, "one")); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("a failed slot under a completed End = %v", err)
	}
}

func targets(a *AdmissionState, ref issuance.AdmissionRef) *TargetProgress {
	row := a.Admissions[ref.ID]
	row.Targets = cloneOptionalProgress(row.Targets)
	a.Admissions[ref.ID] = row
	return row.Targets
}

func slotFor(t fataler, id issuance.ID, target Target) TargetSlot {
	return TargetSlot{Child: starting(t, id, target), Phase: TargetReserved}
}

// targetModel is the expected state of one admission's targets, kept apart
// from the decisions it checks.
type targetModel struct {
	children  []issuance.ID  // by position, once reserved
	ended     int            // positions that ended
	phase     TargetPhase    // of the current reserved child
	attempt   uint64         // claims committed for the current child
	dispatch  string         // last claimed dispatch of the current child
	poll      bool           // the current claim is a poll
	notBefore time.Time      // the deferral's next attempt
	answer    *TargetOutcome // the answer recorded for the current attempt
	adds      map[issuance.ID]bool
}

// TestTargetDecisionProperty drives random calls through the decisions and
// checks them against targetModel: the same logical call returns the same
// child, refusals write nothing, positions only move forward past a durable
// End, Add receipts never change, and every committed state validates.
func TestTargetDecisionProperty(t *testing.T) {
	// reached counts the branches the generated runs took, for the evidence
	// log only: a random run may miss one. The fixed tests pin each branch.
	reached := map[string]int{}
	defer func() { t.Logf("branches reached: %v", reached) }()
	rapid.Check(t, func(rt *rapid.T) {
		a, s, admission := admitted(rt)
		ref := admission.Ref
		size := rapid.IntRange(1, 3).Draw(rt, "targets")
		plan := make([]Target, size)
		for i := range plan {
			plan[i] = identifierTarget(rt, rapid.SampledFrom([]string{"one", "two"}).Draw(rt, "selector"))
		}
		ids := []issuance.ID{"c1", "c2", "c3", "c4"}
		dispatches := []string{"s1", "s2", "s3"}
		m := targetModel{adds: map[issuance.ID]bool{}}
		now := epoch
		for step := range rapid.IntRange(1, 40).Draw(rt, "steps") {
			now = now.Add(time.Duration(rapid.IntRange(0, 3).Draw(rt, "elapsed")) * time.Second)
			position := m.ended
			reserved := position < len(m.children)
			var child issuance.ID
			if reserved {
				child = m.children[position]
			}
			here := TargetAt{Position: position, Child: child}
			beforeRow := cloneRow(a.Admissions[ref.ID])
			beforeAdds := map[issuance.ID]storage.AddReceipt{}
			for id, receipt := range beforeRow.Adds {
				beforeAdds[id] = receipt
			}
			switch op := rapid.SampledFrom([]int{0, 1, 1, 2, 2, 3, 4, 5}).Draw(rt, fmt.Sprintf("op%d", step)); op {
			case 0: // resolve, maybe reserving
				entry := rapid.SampledFrom([]TargetEntry{EntryRequest, EntryDeferred}).Draw(rt, "entry")
				var candidate *issuance.Record
				if position < size {
					record := starting(rt, rapid.SampledFrom(ids).Draw(rt, "candidate"), plan[position])
					candidate = &record
				}
				// The host observed the current occurrence, or sometimes the
				// one before it: a stale call drops its candidate.
				observed := here
				stale := position > 0 && rapid.Bool().Draw(rt, "stale observation")
				if stale {
					observed = TargetAt{Position: position - 1, Child: m.children[position-1]}
				}
				query := TargetRequest{Ref: ref, FlowID: "flow", Entry: entry, Plan: plan, Observed: observed, Candidate: candidate}
				resolution, change, err := ReserveTarget(a, s, query, at(now))
				taken := candidate != nil && slices.Contains(m.children, candidate.ID)
				switch {
				case err != nil && !(errors.Is(err, storage.ErrConflict) && !reserved && taken && !stale):
					rt.Fatalf("resolve: %v", err)
				case err != nil:
					continue
				}
				if stale && (len(change.Admissions) != 0 || !resolution.Superseded) {
					rt.Fatalf("stale resolve = %+v, %+v", resolution, change)
				}
				if stale && entry == EntryDeferred && (resolution.Action != ActionNone || resolution.Disposition != TargetFinish) {
					rt.Fatalf("stale deferred call directs %+v", resolution)
				}
				a, _ = apply(a, s, AdmittedChange{Admission: change})
				if !stale && !reserved && candidate != nil && entry == EntryRequest && position < size {
					m.children, m.phase, m.dispatch, m.poll = append(m.children, candidate.ID), TargetReserved, "", false
				}
				again, change, err := ReserveTarget(a, s, query, at(now))
				if err != nil || len(change.Admissions) != 0 || !reflect.DeepEqual(again, resolution) && reserved {
					rt.Fatalf("repeat resolve = %+v, %+v, %v; first %+v", again, change, err, resolution)
				}
				if resolution.Position != m.ended || (m.ended < len(m.children)) != (resolution.Slot != nil) {
					rt.Fatalf("resolution %+v, model %+v", resolution, m)
				}
			case 1: // claim, sometimes from an old observation
				// Mostly the operation the phase expects, sometimes the other.
				operation := OperationRequest
				if m.phase == TargetDeferred {
					operation = OperationPoll
				}
				if rapid.IntRange(0, 3).Draw(rt, "other operation") == 0 {
					operation = OperationRequest + OperationPoll - operation
				}
				dispatch := rapid.SampledFrom(dispatches).Draw(rt, "dispatch")
				observed := m.attempt
				if m.attempt > 0 && rapid.IntRange(0, 3).Draw(rt, "stale claim") == 0 {
					observed = rapid.Uint64Range(0, m.attempt-1).Draw(rt, "old attempt")
					reached["stale claim"]++
				}
				outcome, _, change, err := ClaimTargetDispatch(a, s, ref, here, observed, operation, dispatch, at(now))
				replay := m.attempt > 0 && observed == m.attempt-1 && m.dispatch == dispatch && m.poll == (operation == OperationPoll)
				fresh := observed == m.attempt && dispatch != m.dispatch && !m.adds[child] && s.Ends[child].ID == "" &&
					(operation == OperationRequest && m.phase == TargetReserved || operation == OperationPoll && m.phase == TargetDeferred)
				switch {
				case !reserved:
					if !errors.Is(err, credential.ErrMalformed) && !errors.Is(err, storage.ErrConflict) {
						rt.Fatalf("claim without a child = %d, %v", outcome, err)
					}
				case replay:
					if err != nil || outcome != ClaimReplayed || len(change.Admissions) != 0 {
						rt.Fatalf("claim replay = %d, %+v, %v", outcome, change, err)
					}
				case fresh && operation == OperationPoll && now.Before(m.notBefore):
					reached["early poll"]++
					if err != nil || outcome != ClaimEarly || len(change.Admissions) != 0 {
						rt.Fatalf("early poll = %d, %+v, %v", outcome, change, err)
					}
				case fresh:
					if err != nil || outcome != ClaimGranted {
						rt.Fatalf("claim = %d, %v (model %+v)", outcome, err, m)
					}
					m.attempt++
					m.answer = nil
					m.phase, m.dispatch, m.poll = TargetDispatched, dispatch, operation == OperationPoll
				default:
					if !errors.Is(err, storage.ErrConflict) {
						rt.Fatalf("claim %d of attempt %d by %s = %d, %v, want ErrConflict (model %+v)", operation, observed, dispatch, outcome, err, m)
					}
				}
				a, _ = apply(a, s, AdmittedChange{Admission: change})
			case 2: // an answer, sometimes to an old attempt
				// Either repeat the recorded answer exactly, or draw a new one
				// whose next attempt is after now, so later polls may be early.
				kind := rapid.SampledFrom([]OutcomeKind{OutcomeDeferred, OutcomeDeferred, OutcomeReceived, OutcomeRetry}).Draw(rt, "outcome")
				outcome := TargetOutcome{Kind: kind}
				switch kind {
				case OutcomeDeferred:
					outcome.Transaction = "tx"
					outcome.NotBefore = now.Add(time.Duration(rapid.SampledFrom([]int{2, 5, 30}).Draw(rt, "wait")) * time.Second)
				case OutcomeReceived:
					// The batch the Add below writes, or another one.
					raw := rapid.SampledFrom([]string{string(child), "other"}).Draw(rt, "response")
					outcome.Response = receivedOf(ref, here, m.attempt, m.dispatch, raw).Response
				}
				if m.answer != nil && rapid.Bool().Draw(rt, "repeat answer") {
					outcome = *m.answer
					kind = outcome.Kind
				}
				attempt := m.attempt
				if m.attempt > 0 && rapid.IntRange(0, 3).Draw(rt, "stale answer") == 0 {
					attempt = rapid.Uint64Range(0, m.attempt-1).Draw(rt, "old answer")
					reached["stale answer"]++
				}
				_, change, err := RecordTargetOutcome(a, s, ref, here, attempt, m.dispatch, outcome, a.Generation)
				// The oracle keeps the last answer: only that same answer
				// replays, and any other answer to the same attempt conflicts.
				if reserved && m.answer != nil && attempt == m.attempt && !m.adds[child] && s.Ends[child].ID == "" {
					same := m.answer.Kind == outcome.Kind && m.answer.NotBefore.Equal(outcome.NotBefore) && m.answer.Response == outcome.Response
					if same {
						reached["answer replay"]++
					} else {
						reached["answer conflict"]++
					}
					switch {
					case same && (err != nil || len(change.Admissions) != 0):
						rt.Fatalf("replay of answer %+v = %+v, %v", outcome, change, err)
					case !same && !errors.Is(err, storage.ErrConflict):
						rt.Fatalf("answer %+v after %+v = %v, want ErrConflict", outcome, *m.answer, err)
					}
					continue
				}
				if !reserved || m.phase != TargetDispatched || attempt != m.attempt || attempt == 0 {
					if err == nil && len(change.Admissions) != 0 {
						rt.Fatalf("an answer outside the current dispatch wrote %+v (model %+v)", change, m)
					}
					continue
				}
				if err != nil {
					rt.Fatalf("outcome: %v (model %+v)", err, m)
				}
				a, _ = apply(a, s, AdmittedChange{Admission: change})
				m.answer = &outcome
				switch {
				case kind == OutcomeDeferred:
					m.phase, m.notBefore = TargetDeferred, outcome.NotBefore
				case kind == OutcomeReceived:
					m.phase, m.notBefore = TargetReceived, time.Time{}
				case m.poll:
					m.phase = TargetDeferred
				default:
					m.phase, m.notBefore = TargetReserved, time.Time{}
				}
			case 3: // Add, which only a received outcome permits
				if !reserved || m.adds[child] || s.Ends[child].ID != "" {
					continue
				}
				dataset := targetDataset(a.Admissions[ref.ID].Targets.Slots[position], plan[position])
				records := []credential.Record{targetRec(string(child), dataset, "")}
				if m.phase != TargetReceived {
					result, change, err := AddAdmitted(a, s, ref, records, storage.GrantWrite{}, child, at(now))
					if !errors.Is(err, issuance.ErrTransition) || change.Store != nil || len(change.Admission.Admissions) != 0 {
						rt.Fatalf("Add in phase %d = %+v, %+v, %v", m.phase, result, change, err)
					}
					continue
				}
				if m.answer.Response != receivedOf(ref, here, m.attempt, m.dispatch, string(child)).Response {
					result, change, err := AddAdmitted(a, s, ref, records, storage.GrantWrite{}, child, at(now))
					if !errors.Is(err, storage.ErrConflict) || change.Store != nil || len(change.Admission.Admissions) != 0 {
						rt.Fatalf("Add of a batch the answer did not record = %+v, %+v, %v", result, change, err)
					}
					reached["foreign batch"]++
					continue
				}
				// The same bytes for another Dataset or target fact never write.
				if fact := rapid.IntRange(0, len(foreignFacts)).Draw(rt, "foreign fact"); fact < len(foreignFacts) {
					foreign := slices.Clone(records)
					foreignFacts[fact].change(&foreign[0])
					result, change, err := AddAdmitted(a, s, ref, foreign, storage.GrantWrite{}, child, at(now))
					if !errors.Is(err, storage.ErrConflict) || change.Store != nil || len(change.Admission.Admissions) != 0 {
						rt.Fatalf("Add with another %s = %+v, %+v, %v", foreignFacts[fact].name, result, change, err)
					}
					reached["foreign "+foreignFacts[fact].name]++
				}
				a, s, _ = mustAdd(rt, a, s, ref, records, storage.GrantWrite{}, child, now)
				m.adds[child] = true
			case 4: // End
				if !reserved || s.Ends[child].ID != "" {
					continue
				}
				if m.adds[child] {
					s = completed(s, child, targetDataset(a.Admissions[ref.ID].Targets.Slots[position], plan[position]), string(child))
				} else {
					s = failed(s, child)
				}
			case 5: // advance
				var next *issuance.Record
				if position+1 < size && rapid.Bool().Draw(rt, "with next") {
					record := starting(rt, rapid.SampledFrom(ids).Draw(rt, "next"), plan[position+1])
					next = &record
				}
				resolution, change, err := AdvanceTarget(a, s, ref, here, next, at(now))
				_, ended := s.Ends[child]
				switch {
				case !reserved:
					if !errors.Is(err, storage.ErrConflict) && !errors.Is(err, credential.ErrMalformed) {
						rt.Fatalf("advance without a child = %v", err)
					}
					continue
				case !ended:
					if err != nil || len(change.Admissions) != 0 || resolution.Reason != ReasonEndMissing {
						rt.Fatalf("advance without End = %+v, %+v, %v", resolution, change, err)
					}
					continue
				case next != nil && slices.Contains(append(slices.Clone(m.children), child), next.ID) || next != nil && m.adds[next.ID]:
					if !errors.Is(err, storage.ErrConflict) {
						rt.Fatalf("advance reserving a taken child = %v", err)
					}
					continue
				}
				if err != nil {
					rt.Fatalf("advance: %v (model %+v)", err, m)
				}
				a, _ = apply(a, s, AdmittedChange{Admission: change})
				m.ended++
				m.phase, m.attempt, m.dispatch, m.poll, m.notBefore, m.answer = TargetReserved, 0, "", false, time.Time{}, nil
				if next != nil {
					m.children = append(m.children, next.ID)
				}
			}
			if err := ValidateAdmissionState(a, s); err != nil {
				rt.Fatalf("committed state: %v", err)
			}
			row := a.Admissions[ref.ID]
			for id, receipt := range beforeAdds {
				if !reflect.DeepEqual(row.Adds[id], receipt) {
					rt.Fatalf("receipt of %q changed", id)
				}
			}
			var stored []issuance.ID
			if row.Targets != nil {
				for i, slot := range row.Targets.Slots {
					stored = append(stored, slot.Child.ID)
					if beforeRow.Targets != nil && i < len(beforeRow.Targets.Slots) && !reflect.DeepEqual(slot.Child, beforeRow.Targets.Slots[i].Child) {
						rt.Fatalf("child at %d changed", i)
					}
				}
				if row.Targets.Position() != m.ended {
					rt.Fatalf("position %d, model %d", row.Targets.Position(), m.ended)
				}
			}
			if !slices.Equal(stored, m.children) {
				rt.Fatalf("children %v, model %v", stored, m.children)
			}
		}
	})
}

// Recording an attributed answer reads no clock, so it keeps the evidence
// when no time is available; every decision that may start something new
// needs a sample and holds without one, writing nothing and expiring nothing.
func TestTargetClockDependence(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	plan := []Target{identifierTarget(t, "one"), identifierTarget(t, "two")}
	c1, c2 := starting(t, "child-1", plan[0]), starting(t, "child-2", plan[1])
	a, _ = mustResolve(t, a, s, resolveQuery(ref, plan, &c1), epoch)
	one := TargetAt{Child: "child-1"}
	a, _, _ = mustClaim(t, a, s, ref, one, 0, OperationRequest, "send-1", epoch)

	a, slot := mustRecord(t, a, s, ref, one, 1, "send-1", receivedOf(ref, one, 1, "send-1", "one"))
	if slot.Phase != TargetReceived || a.Admissions[ref.ID].Status != storage.AdmissionActive {
		t.Fatalf("recorded without a clock: %+v, status %d", slot, a.Admissions[ref.ID].Status)
	}

	a, s, _ = mustAdd(t, a, s, ref, []credential.Record{targetRec("one", d1, "h1")}, first(admission), "child-1", epoch)
	s = completed(s, "child-1", d1, "one")
	none := Txn{Generation: a.Generation}
	timed := map[string]func() (AdmissionChange, error){
		"resolve": func() (AdmissionChange, error) {
			_, change, err := ReserveTarget(a, s, resolveQuery(ref, nil, &c2), none)
			return change, err
		},
		"claim": func() (AdmissionChange, error) {
			_, _, change, err := ClaimTargetDispatch(a, s, ref, one, 1, OperationRequest, "send-2", none)
			return change, err
		},
		"advance": func() (AdmissionChange, error) {
			_, change, err := AdvanceTarget(a, s, ref, one, &c2, none)
			return change, err
		},
	}
	for name, decide := range timed {
		change, err := decide()
		if Failure(err) != DispositionHold || !change.Empty() || errors.Is(err, storage.ErrAdmissionClosed) {
			t.Errorf("%s without a clock = %+v, %v; want a hold that writes nothing", name, change, err)
		}
	}
}

// Only a committed claim permits a send. A poll is claimed no earlier than its
// stored next attempt; a repeated claim changes no dispatch fact yet still
// commits the effective time, and after the deadline it permits nothing.
func TestTargetClaimPermitsTheSend(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	plan := []Target{identifierTarget(t, "one")}
	c1 := starting(t, "child-1", plan[0])
	a, _ = mustResolve(t, a, s, resolveQuery(ref, plan, &c1), epoch)
	one := TargetAt{Child: "child-1"}
	a, granted, slot := mustClaim(t, a, s, ref, one, 0, OperationRequest, "send-1", epoch)
	if granted != ClaimGranted || slot.Phase != TargetDispatched || slot.Dispatch != "send-1" {
		t.Fatalf("claim = %d, %+v", granted, slot)
	}
	dispatched := cloneRow(a.Admissions[ref.ID])
	replayed, again, change, err := ClaimTargetDispatch(a, s, ref, one, 0, OperationRequest, "send-1", at(epoch.Add(time.Minute)))
	if err != nil || replayed != ClaimReplayed || !reflect.DeepEqual(again, slot) || len(change.Admissions) != 0 || !change.HighTime.Equal(epoch.Add(time.Minute)) {
		t.Fatalf("replay = %d, %+v, %+v, %v; want the same slot and only a time advance", replayed, again, change, err)
	}
	a, _ = apply(a, s, AdmittedChange{Admission: change})

	notBefore := epoch.Add(10 * time.Minute)
	a, _ = mustRecord(t, a, s, ref, one, 1, "send-1", TargetOutcome{Kind: OutcomeDeferred, Transaction: "tx", NotBefore: notBefore})
	early, _, change, err := ClaimTargetDispatch(a, s, ref, one, 1, OperationPoll, "poll-1", at(notBefore.Add(-time.Nanosecond)))
	if err != nil || early != ClaimEarly || len(change.Admissions) != 0 {
		t.Fatalf("early poll = %d, %+v, %v", early, change, err)
	}
	a, _ = apply(a, s, AdmittedChange{Admission: change})
	// A clock rolled back below the committed high time still reads that time.
	if early, _, _, err := ClaimTargetDispatch(a, s, ref, one, 1, OperationPoll, "poll-1", at(epoch)); err != nil || early != ClaimEarly {
		t.Fatalf("rolled-back poll = %d, %v", early, err)
	}
	a, polled, _ := mustClaim(t, a, s, ref, one, 1, OperationPoll, "poll-1", notBefore)
	if polled != ClaimGranted {
		t.Fatalf("poll at its next attempt = %d", polled)
	}

	expired, kept, change, err := ClaimTargetDispatch(a, s, ref, one, 1, OperationPoll, "poll-1", at(admission.Deadline))
	if err != nil || expired != ClaimExpired || kept.Dispatch != "poll-1" || kept.Phase != TargetDispatched ||
		change.Admissions[ref.ID] == nil || change.Admissions[ref.ID].Status != storage.AdmissionExpired ||
		!reflect.DeepEqual(change.Admissions[ref.ID].Targets, a.Admissions[ref.ID].Targets) {
		t.Fatalf("replay at the deadline = %d, %+v, %+v, %v; want expiry with the dispatch unchanged", expired, kept, change, err)
	}
	if reflect.DeepEqual(dispatched, a.Admissions[ref.ID]) {
		t.Fatal("the poll claim did not commit")
	}
}

// A completed End advances only with this admission's Add receipt for the
// child: an End whose batch the admission never attributed holds, and so
// does one written while another admission holds the receipt.
func TestTargetCompletionNeedsItsReceipt(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	plan := []Target{identifierTarget(t, "one"), identifierTarget(t, "two")}
	c1, c2 := starting(t, "child-1", plan[0]), starting(t, "child-2", plan[1])
	a, _ = mustResolve(t, a, s, resolveQuery(ref, plan, &c1), epoch)
	one := TargetAt{Child: "child-1"}
	s = completed(s, "child-1", d1, "one")
	_, held := mustResolve(t, a, s, TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest}, epoch)
	want(t, held, ActionNone, TargetHold, ReasonReceiptMissing)
	resolution, change, err := AdvanceTarget(a, s, ref, one, &c2, at(epoch))
	if err != nil || len(change.Admissions) != 0 || resolution.Position != 0 {
		t.Fatalf("advance without the receipt = %+v, %+v, %v", resolution, change, err)
	}
	want(t, resolution, ActionNone, TargetHold, ReasonReceiptMissing)
}

func TestRecoveredTargetEndRequiresOriginalRecordIncarnation(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	target := identifierTarget(t, "one")
	child := starting(t, "child-1", target)
	child.Admission = &issuance.Admitted{Ref: ref, Deadline: admission.Deadline}
	atChild := TargetAt{Child: child.ID}
	query := TargetRequest{Ref: ref, FlowID: "flow", Entry: EntryRequest, Plan: []Target{target}, Candidate: &child}
	a, _ = mustResolve(t, a, s, query, epoch)
	a, _, _ = mustClaim(t, a, s, ref, atChild, 0, OperationRequest, "send-1", epoch)
	a, _ = mustRecord(t, a, s, ref, atChild, 1, "send-1", receivedOf(ref, atChild, 1, "send-1", "one"))
	records := []credential.Record{targetRec("one", d1, "h1")}
	a, s, version := mustAdd(t, a, s, ref, records, first(admission), child.ID, epoch)
	query.Plan, query.Candidate = nil, nil
	_, resolution := mustResolve(t, a, s, query, epoch)
	want(t, resolution, ActionSettle, TargetContinue, ReasonNone)
	if resolution.Receipt == nil || resolution.Receipt.GrantVersion != version.GrantVersion || resolution.Receipt.GrantID != admission.GrantID {
		t.Fatalf("recovery receipt = %+v, original version %d", resolution.Receipt, version.GrantVersion)
	}

	request := storage.IssuanceEndRequest{Record: child, Mode: storage.EndModeRecoverTarget}
	if _, _, err := PutIssuanceEnd(s, request); err == nil {
		t.Fatal("ordinary End accepted the recovery command")
	}
	outcome, _, change, err := PutIssuanceEndAdmitted(a, s, ref, request, at(admission.Deadline))
	if err != nil || outcome != EndExpired || change.Store != nil {
		t.Fatalf("first End after expiry = %v, %+v, %v", outcome, change, err)
	}
	outcome, end, change, err := PutIssuanceEndAdmitted(a, s, ref, request, at(epoch))
	if err != nil || outcome != EndDecided || !end.NewDecision || end.State != issuance.StateCompleted ||
		len(change.Store.Records)+len(change.Store.Grants) != 0 {
		t.Fatalf("first recovered End = %+v, %+v, %v", end, change, err)
	}
	ended, endedStore := apply(a, s, change)
	_, replay, change, err := PutIssuanceEndAdmitted(ended, endedStore, ref, request, at(admission.Deadline))
	if err != nil || replay.NewDecision || replay.ID != end.ID || change.Store != nil || !change.Admission.Empty() {
		t.Fatalf("replayed recovered End = %+v, %+v, %v", replay, change, err)
	}

	for _, legacy := range []bool{false, true} {
		testState, testStore := a, s
		if legacy {
			row := cloneRow(a.Admissions[ref.ID])
			row.FirstAddedVersions = nil
			testState, _ = apply(a, s, AdmittedChange{Admission: AdmissionChange{Admissions: map[string]*AdmissionRow{ref.ID: &row}}})
		} else {
			id := resolution.Receipt.Credentials[0]
			original := s.Records[id]
			deleted, err := Delete(s, id, original.AddedVersion)
			if err != nil {
				t.Fatal(err)
			}
			_, without := apply(a, s, AdmittedChange{Store: &deleted})
			imported, err := AcceptAdd([]credential.Record{original}, storage.GrantWrite{}, "")
			if err != nil {
				t.Fatal(err)
			}
			replacement, err := Add(without, *imported)
			if err != nil {
				t.Fatal(err)
			}
			_, testStore = apply(a, without, AdmittedChange{Store: &replacement})
			if testStore.Records[id].AddedVersion == original.AddedVersion {
				t.Fatal("the replacement reused the original version")
			}
		}
		_, hold := mustResolve(t, testState, testStore, query, epoch)
		want(t, hold, ActionNone, TargetHold, ReasonReceiptMissing)
		if _, _, change, err := PutIssuanceEndAdmitted(testState, testStore, ref, request, at(epoch)); !errors.Is(err, storage.ErrConflict) ||
			change.Store != nil || !change.Admission.Empty() {
			t.Fatalf("legacy=%t: changed or unknown original record wrote %+v, %v", legacy, change, err)
		}
		replayed, change, err := AddAdmitted(testState, testStore, ref, records, first(admission), child.ID, at(epoch))
		if err != nil || replayed != (AddResult{Outcome: AddReplayed, GrantVersion: version.GrantVersion}) || change.Store != nil || !change.Admission.Empty() {
			t.Fatalf("legacy=%t: exact Add replay = %+v, %+v, %v", legacy, replayed, change, err)
		}
	}
}

func TestTargetFlowOwnerIsPinnedWithFirstChild(t *testing.T) {
	a, s, admission := admitted(t)
	target := identifierTarget(t, "one")
	candidate := starting(t, "child-1", target)
	q := TargetRequest{Ref: admission.Ref, Entry: EntryRequest, FlowID: "original", Plan: []Target{target}}
	_, change, err := ReserveTarget(a, s, q, at(epoch))
	if err != nil || !change.Empty() {
		t.Fatalf("read-only resolution set an owner: %+v, %v", change, err)
	}
	q.Candidate = &candidate
	missing := q
	missing.FlowID = ""
	if _, change, err := ReserveTarget(a, s, missing, at(epoch)); !errors.Is(err, storage.ErrConflict) || !change.Empty() {
		t.Fatalf("reservation without owner: %+v, %v", change, err)
	}
	current, _ := mustResolve(t, a, s, q, epoch)
	row := cloneRow(current.Admissions[admission.Ref.ID])
	row.Targets.FlowID = ""
	old, _ := apply(current, s, AdmittedChange{Admission: AdmissionChange{Admissions: map[string]*AdmissionRow{admission.Ref.ID: &row}}})
	q.Candidate = nil
	if _, _, err := ReserveTarget(old, s, q, at(epoch)); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("unidentified old child = %v", err)
	}
	q.Observed.Child = candidate.ID
	old, _ = mustResolve(t, old, s, q, epoch)
	if old.Admissions[admission.Ref.ID].Targets.FlowID != "" {
		t.Fatal("legacy owner was assigned from a read")
	}
	q.Observed.Child = ""
	_, resolution := mustResolve(t, current, s, q, epoch)
	if resolution.Slot == nil || resolution.Slot.Child.ID != candidate.ID {
		t.Fatalf("original pre-call observation = %+v", resolution)
	}
	for _, owner := range []string{"", "other"} {
		for _, entry := range []TargetEntry{EntryRequest, EntryDeferred} {
			q.FlowID, q.Entry, q.Observed.Child = owner, entry, candidate.ID
			if _, change, err := ReserveTarget(current, s, q, at(epoch)); !errors.Is(err, storage.ErrConflict) || !change.Empty() {
				t.Fatalf("missing or foreign owner with matching child: %+v, %v", change, err)
			}
		}
	}
}
