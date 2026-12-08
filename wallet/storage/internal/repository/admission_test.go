package repository

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

const (
	testNamespace  = "00112233445566778899aabbccddeeff"
	otherNamespace = "ffeeddccbbaa99887766554433221100"
	hour           = time.Hour
)

var epoch = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func retryID(n byte) string {
	raw := make([]byte, 32)
	raw[0] = n
	return base64.RawURLEncoding.EncodeToString(raw)
}

func emptyAdmissions() AdmissionState {
	return AdmissionState{Namespace: testNamespace, Generation: 1}
}

func emptyStore() State {
	return State{
		Records: map[credential.ID]credential.Record{}, Grants: map[string]storage.Grant{}, GrantKeys: map[string]bool{},
		Ends: map[issuance.ID]storage.IssuanceEnd{}, Allocations: map[key.AllocationID]storage.KeyAllocation{},
	}
}

func initial(retry byte, notAfter time.Time) storage.CreationRequest {
	return storage.CreationRequest{Namespace: testNamespace, RetryID: retryID(retry), NotAfter: notAfter, Kind: storage.AdmissionInitial}
}

func at(t time.Time) Txn { return Txn{Sample: t, Generation: 1} }

// apply writes a decision's change the way an adapter commits it.
func apply(a AdmissionState, s State, change AdmittedChange) (AdmissionState, State) {
	a.Admissions, a.Creations, a.Reservations = maps.Clone(a.Admissions), maps.Clone(a.Creations), maps.Clone(a.Reservations)
	if a.Admissions == nil {
		a.Admissions = map[string]AdmissionRow{}
	}
	if a.Creations == nil {
		a.Creations = map[string]CreationMemo{}
	}
	if a.Reservations == nil {
		a.Reservations = map[string]Reservation{}
	}
	for id, row := range change.Admission.Admissions {
		if row == nil {
			delete(a.Admissions, id)
		} else {
			a.Admissions[id] = *row
		}
	}
	for id, memo := range change.Admission.Creations {
		if memo == nil {
			delete(a.Creations, id)
		} else {
			a.Creations[id] = *memo
		}
	}
	for id, reservation := range change.Admission.Reservations {
		if reservation == nil {
			delete(a.Reservations, id)
		} else {
			a.Reservations[id] = *reservation
		}
	}
	if change.Admission.Allocator != 0 {
		a.Allocator = change.Admission.Allocator
	}
	if !change.Admission.HighTime.IsZero() {
		a.HighTime = change.Admission.HighTime
	}
	if change.Store == nil {
		return a, s
	}
	// Apply the store change as mem and bbolt do: its Version becomes the store version.
	store := *change.Store
	s.Records, s.Grants, s.GrantKeys, s.Ends, s.Allocations = maps.Clone(s.Records), maps.Clone(s.Grants), maps.Clone(s.GrantKeys), maps.Clone(s.Ends), maps.Clone(s.Allocations)
	if s.Records == nil {
		s.Records = map[credential.ID]credential.Record{}
	}
	if s.Grants == nil {
		s.Grants = map[string]storage.Grant{}
	}
	if s.GrantKeys == nil {
		s.GrantKeys = map[string]bool{}
	}
	for id, record := range store.Records {
		if record == nil {
			delete(s.Records, id)
		} else {
			s.Records[id] = *record
		}
	}
	for id, grant := range store.Grants {
		if grant == nil {
			delete(s.Grants, id)
		} else {
			s.Grants[id] = *grant
		}
	}
	for id, pending := range store.GrantKeys {
		if pending {
			s.GrantKeys[id] = true
		} else {
			delete(s.GrantKeys, id)
		}
	}
	if s.Ends == nil {
		s.Ends = map[issuance.ID]storage.IssuanceEnd{}
	}
	for id, end := range store.Ends {
		s.Ends[id] = end
	}
	if s.Allocations == nil {
		s.Allocations = map[key.AllocationID]storage.KeyAllocation{}
	}
	for id, allocation := range store.Allocations {
		s.Allocations[id] = allocation
	}
	s.Version = store.Version
	return a, s
}

// fataler is what both testing.T and rapid.T offer.
type fataler interface {
	Helper()
	Fatalf(format string, args ...any)
}

func mustAllocate(t fataler, a AdmissionState, s State, request storage.CreationRequest, now time.Time) (AdmissionState, State, storage.AdmissionResult) {
	t.Helper()
	decision, _, change, err := Allocate(a, s, request, storage.AdmissionPolicy{}, at(now))
	if err != nil {
		t.Fatalf("Allocate = %v", err)
	}
	a, s = apply(a, s, change)
	return a, s, decision.Result()
}

func TestAdmissionLifetime(t *testing.T) {
	for _, row := range []struct {
		configured, want time.Duration
		ok               bool
	}{
		{0, storage.DefaultAdmissionLifetime, true},
		{1, 1, true},
		{storage.MaxAdmissionLifetime, storage.MaxAdmissionLifetime, true},
		{storage.MaxAdmissionLifetime + 1, 0, false},
		{-1, 0, false},
	} {
		got, err := AdmissionLifetime(storage.AdmissionPolicy{Lifetime: row.configured})
		if got != row.want || (err == nil) != row.ok || err != nil && !errors.Is(err, errconfig.ErrConfig) {
			t.Errorf("AdmissionLifetime(%v) = %v, %v; want %v ok=%t", row.configured, got, err, row.want, row.ok)
		}
	}
	if storage.DefaultAdmissionLifetime != 30*24*hour || storage.MaxAdmissionLifetime != 365*24*hour {
		t.Fatal("lifetime bounds changed")
	}
}

func TestAllocate(t *testing.T) {
	lifetime := storage.DefaultAdmissionLifetime
	live := emptyStore()
	live.Grants["shared"] = storage.Grant{ID: "shared", KeyID: "dpop", Datasets: []credential.DatasetID{"d"}, Value: []byte("token"), Version: 7}
	live.Grants["retired"] = storage.Grant{ID: "retired", Version: 3}
	live.Version = 9
	created, createdStore, first := mustAllocate(t, emptyAdmissions(), live, initial(1, epoch.Add(hour)), epoch)
	refresh := storage.CreationRequest{Namespace: testNamespace, RetryID: retryID(9), NotAfter: epoch.Add(hour), Kind: storage.AdmissionRefresh, Dataset: "d"}
	for _, row := range []struct {
		name    string
		state   AdmissionState
		store   State
		request storage.CreationRequest
		txn     Txn
		policy  storage.AdmissionPolicy
		want    error
		outcome CreationOutcome
		status  storage.AdmissionStatus
		check   func(*testing.T, storage.AdmissionResult, AdmittedChange)
	}{
		{
			name: "new initial reserves a fresh grant", state: emptyAdmissions(), store: live, request: initial(1, epoch.Add(hour)), txn: at(epoch),
			outcome: CreationNew, status: storage.AdmissionActive, check: func(t *testing.T, r storage.AdmissionResult, c AdmittedChange) {
				a := r.Admission
				if a.Ref != (issuance.AdmissionRef{Namespace: testNamespace, ID: "a/1"}) || !a.Origin.Equal(epoch) || !a.Deadline.Equal(epoch.Add(lifetime)) ||
					a.GrantID != testNamespace+"/g/1" || a.GrantVersion != 0 || a.Generation != 1 {
					t.Fatalf("admission = %+v", a)
				}
				if len(c.Admission.Admissions) != 1 || len(c.Admission.Creations) != 1 || c.Admission.Reservations[a.GrantID] == nil ||
					c.Admission.Reservations[a.GrantID].Version != 10 || c.Store == nil || c.Store.Version != 10 || len(c.Store.Grants) != 0 || c.Admission.Allocator != 1 || !c.Admission.HighTime.Equal(epoch) {
					t.Fatalf("change = %+v", c)
				}
			},
		},
		{
			name: "refresh captures the live grant without changing it", state: emptyAdmissions(), store: live, request: refresh, txn: at(epoch),
			outcome: CreationNew, status: storage.AdmissionActive, check: func(t *testing.T, r storage.AdmissionResult, c AdmittedChange) {
				if r.Admission.GrantID != "shared" || r.Admission.GrantVersion != 7 || r.Admission.Dataset != "d" || !slices.Equal(r.Admission.GrantDatasets, []credential.DatasetID{"d"}) || c.Admission.Reservations != nil || c.Store != nil {
					t.Fatalf("result = %+v change = %+v", r, c)
				}
			},
		},
		{
			name: "exact retry returns the same admission", state: created, store: createdStore, request: initial(1, epoch.Add(hour)), txn: at(epoch.Add(2 * hour)),
			outcome: CreationIdentical, status: storage.AdmissionActive, check: func(t *testing.T, r storage.AdmissionResult, c AdmittedChange) {
				if !reflect.DeepEqual(r.Admission, first.Admission) || c.Store != nil || len(c.Admission.Admissions) != 0 || len(c.Admission.Creations) != 0 || !c.Admission.HighTime.Equal(epoch.Add(2*hour)) {
					t.Fatalf("retry = %+v change = %+v", r, c)
				}
			},
		},
		{
			name: "exact retry after the deadline commits expiry", state: created, store: createdStore, request: initial(1, epoch.Add(hour)), txn: at(epoch.Add(lifetime)),
			outcome: CreationIdentical, status: storage.AdmissionExpired, check: func(t *testing.T, r storage.AdmissionResult, c AdmittedChange) {
				if c.Admission.Admissions["a/1"].Status != storage.AdmissionExpired || len(c.Admission.Creations) != 0 || c.Admission.Reservations != nil || c.Store != nil {
					t.Fatalf("change = %+v", c)
				}
			},
		},
		{
			name: "same NotAfter in another zone is the same request", state: created, store: createdStore, request: initial(1, epoch.Add(hour).In(time.FixedZone("x", 3600))), txn: at(epoch),
			outcome: CreationIdentical, status: storage.AdmissionActive,
		},
		{name: "altered NotAfter conflicts", state: created, store: createdStore, request: initial(1, epoch.Add(hour+1)), txn: at(epoch), want: storage.ErrConflict},
		{name: "altered kind conflicts", state: created, store: createdStore, request: storage.CreationRequest{Namespace: testNamespace, RetryID: retryID(1), NotAfter: epoch.Add(hour), Kind: storage.AdmissionRefresh, Dataset: "d"}, txn: at(epoch), want: storage.ErrConflict},
		{name: "foreign namespace", state: emptyAdmissions(), store: live, request: storage.CreationRequest{Namespace: otherNamespace, RetryID: retryID(1), NotAfter: epoch.Add(hour), Kind: storage.AdmissionInitial}, txn: at(epoch), want: storage.ErrAdmissionClosed},
		{name: "unseen request at NotAfter", state: emptyAdmissions(), store: live, request: initial(1, epoch), txn: at(epoch), want: storage.ErrAdmissionClosed},
		{name: "unseen request after a backward clock with high time past NotAfter", state: AdmissionState{Namespace: testNamespace, Generation: 1, HighTime: epoch.Add(hour)}, store: live, request: initial(1, epoch.Add(hour)), txn: at(epoch), want: storage.ErrAdmissionClosed},
		{name: "NotAfter at effective plus lifetime", state: emptyAdmissions(), store: live, request: initial(1, epoch.Add(lifetime)), txn: at(epoch), outcome: CreationNew, status: storage.AdmissionActive},
		{name: "NotAfter beyond effective plus lifetime", state: emptyAdmissions(), store: live, request: initial(1, epoch.Add(lifetime+1)), txn: at(epoch), want: credential.ErrMalformed},
		{
			name: "one nanosecond lifetime", state: emptyAdmissions(), store: live, request: initial(1, epoch.Add(1)), txn: at(epoch), policy: storage.AdmissionPolicy{Lifetime: 1},
			outcome: CreationNew, status: storage.AdmissionActive, check: func(t *testing.T, r storage.AdmissionResult, _ AdmittedChange) {
				if !r.Admission.Deadline.Equal(epoch.Add(1)) {
					t.Fatalf("deadline = %v", r.Admission.Deadline)
				}
			},
		},
		{name: "maximum lifetime", state: emptyAdmissions(), store: live, request: initial(1, epoch.Add(storage.MaxAdmissionLifetime)), txn: at(epoch), policy: storage.AdmissionPolicy{Lifetime: storage.MaxAdmissionLifetime}, outcome: CreationNew, status: storage.AdmissionActive},
		{name: "out of range lifetime", state: emptyAdmissions(), store: live, request: initial(1, epoch.Add(hour)), txn: at(epoch), policy: storage.AdmissionPolicy{Lifetime: storage.MaxAdmissionLifetime + 1}, want: errconfig.ErrConfig},
		{name: "a narrower policy refuses but never rewrites an unseen request", state: emptyAdmissions(), store: live, request: initial(1, epoch.Add(2*hour)), txn: at(epoch), policy: storage.AdmissionPolicy{Lifetime: hour}, want: credential.ErrMalformed},
		{name: "a narrower policy keeps a committed request", state: created, store: createdStore, request: initial(1, epoch.Add(hour)), txn: at(epoch), policy: storage.AdmissionPolicy{Lifetime: 1}, outcome: CreationIdentical, status: storage.AdmissionActive},
		{name: "refresh without a live grant", state: emptyAdmissions(), store: live, request: storage.CreationRequest{Namespace: testNamespace, RetryID: retryID(2), NotAfter: epoch.Add(hour), Kind: storage.AdmissionRefresh, Dataset: "missing"}, txn: at(epoch), want: storage.ErrNotFound},
		{name: "refresh of a grant whose key awaits deletion", state: emptyAdmissions(), store: func() State {
			s := live
			s.GrantKeys = map[string]bool{"dpop": true}
			return s
		}(), request: refresh, txn: at(epoch), want: storage.ErrConflict},
		{name: "initial with a Dataset", state: emptyAdmissions(), store: live, request: storage.CreationRequest{Namespace: testNamespace, RetryID: retryID(1), NotAfter: epoch.Add(hour), Kind: storage.AdmissionInitial, Dataset: "d"}, txn: at(epoch), want: credential.ErrMalformed},
		{name: "padded RetryID", state: emptyAdmissions(), store: live, request: storage.CreationRequest{Namespace: testNamespace, RetryID: retryID(1) + "=", NotAfter: epoch.Add(hour), Kind: storage.AdmissionInitial}, txn: at(epoch), want: credential.ErrMalformed},
		{name: "unavailable clock", state: emptyAdmissions(), store: live, request: initial(1, epoch.Add(hour)), txn: Txn{Generation: 1}, want: porterr.ErrUnavailable},
		{name: "stale writer", state: emptyAdmissions(), store: live, request: initial(1, epoch.Add(hour)), txn: Txn{Sample: epoch, Generation: 0}, want: storage.ErrStaleWriter},
		{name: "exhausted sequence", state: AdmissionState{Namespace: testNamespace, Generation: 1, Allocator: math.MaxUint64}, store: live, request: initial(1, epoch.Add(hour)), txn: at(epoch), want: porterr.ErrUnavailable},
		{name: "exhausted versions", state: emptyAdmissions(), store: State{Version: math.MaxUint64}, request: initial(1, epoch.Add(hour)), txn: at(epoch), want: porterr.ErrUnavailable},
		{name: "unrepresentable deadline", state: emptyAdmissions(), store: live, request: initial(1, time.Date(9999, 12, 31, 23, 0, 0, 0, time.UTC)), txn: at(time.Date(9999, 12, 31, 22, 0, 0, 0, time.UTC)), want: porterr.ErrUnavailable},
		{name: "corrupt state", state: AdmissionState{Namespace: "corrupt", Generation: 1}, store: live, request: initial(1, epoch.Add(hour)), txn: at(epoch), want: credential.ErrSchema},
	} {
		t.Run(row.name, func(t *testing.T) {
			decision, outcome, change, err := Allocate(row.state, row.store, row.request, row.policy, row.txn)
			result := decision.Result()
			if row.want != nil {
				if !errors.Is(err, row.want) || !reflect.DeepEqual(change, AdmittedChange{}) || !reflect.DeepEqual(decision, Decision{}) {
					t.Fatalf("Allocate = %v with %+v; want %v and no change", err, change, row.want)
				}
				return
			}
			if err != nil || outcome != row.outcome || result.Status != row.status {
				t.Fatalf("Allocate = %+v, %v, %v; want %v %v", result, outcome, err, row.outcome, row.status)
			}
			if row.check != nil {
				row.check(t, result, change)
			}
			after, afterStore := apply(row.state, row.store, change)
			if err := ValidateAdmissionState(after, afterStore); err != nil {
				t.Fatalf("committed state = %v", err)
			}
		})
	}
}

// A lost reply after commit, even past NotAfter, returns the original
// admission; a request that never committed cannot start after NotAfter.
func TestAllocateLostAndNeverCommittedReplies(t *testing.T) {
	request := initial(1, epoch.Add(hour))
	committed, s, original := mustAllocate(t, emptyAdmissions(), emptyStore(), request, epoch)
	late := at(epoch.Add(2 * hour))
	decision, outcome, _, err := Allocate(committed, s, request, storage.AdmissionPolicy{}, late)
	result := decision.Result()
	if err != nil || outcome != CreationIdentical || !reflect.DeepEqual(result.Admission, original.Admission) {
		t.Fatalf("retry after lost reply = %+v, %v, %v", result, outcome, err)
	}
	if _, _, _, err := Allocate(emptyAdmissions(), emptyStore(), request, storage.AdmissionPolicy{}, late); !errors.Is(err, storage.ErrAdmissionClosed) {
		t.Fatalf("never committed retry = %v, want closed", err)
	}
}

func TestAllocateSkipsTakenIdentities(t *testing.T) {
	s := emptyStore()
	s.Grants[GrantID(testNamespace, 1)] = storage.Grant{ID: GrantID(testNamespace, 1), Version: 1}
	s.Ends[issuance.ID(GrantID(testNamespace, 2))] = storage.IssuanceEnd{}
	s.Allocations["x"] = storage.KeyAllocation{ID: "x", Owner: storage.IssuanceKeyOwner(issuance.ID(GrantID(testNamespace, 3)))}
	s.Allocations[key.AllocationID(GrantID(testNamespace, 4))] = storage.KeyAllocation{Owner: storage.FlowKeyOwner("flow")}
	s.Allocations["y"] = storage.KeyAllocation{ID: "y", Owner: storage.FlowKeyOwner(GrantID(testNamespace, 5))}
	s.Ends["a/6"] = storage.IssuanceEnd{}
	s.Allocations["z"] = storage.KeyAllocation{ID: "z", Owner: storage.IssuanceKeyOwner("a/7")}
	s.Allocations["a/8"] = storage.KeyAllocation{Owner: storage.FlowKeyOwner("other")}
	s.Allocations["w"] = storage.KeyAllocation{ID: "w", Owner: storage.FlowKeyOwner("a/9")}
	s.Version = 1
	_, _, result := mustAllocate(t, emptyAdmissions(), s, initial(1, epoch.Add(hour)), epoch)
	if result.Admission.Ref.ID != "a/10" || result.Admission.GrantID != GrantID(testNamespace, 10) {
		t.Fatalf("admission = %+v, want sequence 10", result.Admission)
	}
}

func TestAdmitClock(t *testing.T) {
	lifetime := storage.DefaultAdmissionLifetime
	a, s, created := mustAllocate(t, emptyAdmissions(), emptyStore(), initial(1, epoch.Add(hour)), epoch)
	ref := created.Admission.Ref
	admit := func(a AdmissionState, now time.Time) (AdmissionState, storage.AdmissionResult, AdmissionChange) {
		t.Helper()
		decision, change, err := UpdateAdmissionStatus(a, s, ref, at(now))
		if err != nil {
			t.Fatalf("UpdateAdmissionStatus(%v) = %v", now, err)
		}
		if want := map[storage.AdmissionStatus]Disposition{storage.AdmissionActive: DispositionNormal, storage.AdmissionExpired: DispositionRecovery}[decision.Result().Status]; decision.Disposition() != want {
			t.Fatalf("Disposition = %v, want %v", decision.Disposition(), want)
		}
		after, _ := apply(a, s, AdmittedChange{Admission: change})
		return after, decision.Result(), change
	}
	a, result, change := admit(a, epoch.Add(lifetime-1))
	if result.Status != storage.AdmissionActive || len(change.Admissions) != 0 || !change.HighTime.Equal(epoch.Add(lifetime-1)) {
		t.Fatalf("before deadline = %+v %+v", result, change)
	}
	// A backward clock is lifted to the high time and cannot reopen the window.
	frozen, result, change := admit(a, epoch)
	if result.Status != storage.AdmissionActive || !change.HighTime.IsZero() || !frozen.HighTime.Equal(epoch.Add(lifetime-1)) {
		t.Fatalf("backward clock = %+v %+v", result, change)
	}
	a, result, change = admit(a, epoch.Add(lifetime))
	if result.Status != storage.AdmissionExpired || change.Admissions[ref.ID].Status != storage.AdmissionExpired {
		t.Fatalf("at deadline = %+v %+v", result, change)
	}
	if result.Admission.Deadline != created.Admission.Deadline || result.Admission.Origin != created.Admission.Origin {
		t.Fatal("expiry changed the fixed dates")
	}
	_, result, change = admit(a, epoch)
	if result.Status != storage.AdmissionExpired || !change.Empty() {
		t.Fatalf("expired after backward clock = %+v %+v", result, change)
	}
	lookup, err := GetAdmission(a, s, ref)
	if err != nil || lookup.Status != storage.AdmissionExpired || !lookup.RecoveryPending || lookup.Disposition() != DispositionRecovery {
		t.Fatalf("GetAdmission = %+v, %v", lookup, err)
	}
	for _, missing := range []issuance.AdmissionRef{{Namespace: testNamespace, ID: "a/2"}, {Namespace: otherNamespace, ID: ref.ID}} {
		if _, _, err := UpdateAdmissionStatus(a, s, missing, at(epoch)); !errors.Is(err, storage.ErrAdmissionClosed) {
			t.Fatalf("UpdateAdmissionStatus(%+v) = %v, want closed", missing, err)
		}
	}
	if _, _, err := UpdateAdmissionStatus(a, s, issuance.AdmissionRef{Namespace: testNamespace, ID: "a/01"}, at(epoch)); !errors.Is(err, credential.ErrMalformed) {
		t.Fatalf("UpdateAdmissionStatus malformed = %v", err)
	}
	if _, _, err := UpdateAdmissionStatus(a, s, ref, Txn{Generation: 1}); !errors.Is(err, porterr.ErrUnavailable) {
		t.Fatalf("UpdateAdmissionStatus without clock = %v", err)
	}
}

// An untimed read never permits normal effects, even when it reads active
// before the deadline has been checked.
func TestObservationNeverPermitsNormalEffects(t *testing.T) {
	a, s, created := mustAllocate(t, emptyAdmissions(), emptyStore(), initial(1, epoch.Add(hour)), epoch)
	lookup, err := GetAdmission(a, s, created.Admission.Ref)
	if err != nil || lookup.Status != storage.AdmissionActive || lookup.Disposition() != DispositionRecovery {
		t.Fatalf("GetAdmission = %+v %v, disposition %v", lookup, err, lookup.Disposition())
	}
	if (Decision{}).Disposition() == DispositionNormal {
		t.Fatal("a zero Decision permits normal effects")
	}
}

func TestFailureHoldsUnknownOutcomes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, row := range []struct {
		name string
		err  error
		want Disposition
	}{
		{"absent", storage.ErrAdmissionClosed, DispositionRefuse},
		{"conflict", storage.ErrConflict, DispositionRefuse},
		{"not found", storage.ErrNotFound, DispositionRefuse},
		{"stale writer", storage.ErrStaleWriter, DispositionRefuse},
		{"malformed", credential.ErrMalformed, DispositionRefuse},
		{"ended", issuance.ErrTransition, DispositionRefuse},
		{"corrupt store", credential.ErrSchema, DispositionHold},
		{"unavailable", porterr.ErrUnavailable, DispositionHold},
		{"cancelled", ctx.Err(), DispositionHold},
		{"deadline exceeded", context.DeadlineExceeded, DispositionHold},
		{"unclassified", errors.New("socket reset"), DispositionHold},
		{"write conflict joined with a failed read", errors.Join(storage.ErrConflict, porterr.ErrUnavailable), DispositionHold},
		{"refusal joined with cancellation", errors.Join(storage.ErrAdmissionClosed, context.Canceled), DispositionHold},
		{"wrapped conflict over cancellation", fmt.Errorf("%w: %w", storage.ErrConflict, context.Canceled), DispositionHold},
		{"corrupt store joined with a conflict", errors.Join(credential.ErrSchema, storage.ErrConflict), DispositionHold},
	} {
		if got := Failure(row.err); got != row.want {
			t.Errorf("%s: Failure = %v, want %v", row.name, got, row.want)
		}
	}
}

// oracle is an independent model of creation and admission: one admission per
// RetryID, dates fixed at first commit, and a creation window bounded by NotAfter.
type oracle struct {
	high     time.Time
	next     uint64
	created  map[byte]oracleAdmission
	notAfter map[byte]time.Time
}

type oracleAdmission struct {
	sequence         uint64
	origin, deadline time.Time
	expired          bool
}

func (o *oracle) effective(sample time.Time) time.Time {
	if sample.Before(o.high) {
		return o.high
	}
	return sample
}

func TestAdmissionOracleProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		lifetime := rapid.SampledFrom([]time.Duration{1, hour, storage.DefaultAdmissionLifetime}).Draw(t, "lifetime")
		a, s := emptyAdmissions(), emptyStore()
		model := oracle{created: map[byte]oracleAdmission{}, notAfter: map[byte]time.Time{}}
		clock := epoch
		for range 3 {
			retry := byte(len(model.notAfter))
			model.notAfter[retry] = epoch.Add(time.Duration(rapid.Int64Range(-1, 3).Draw(t, "NotAfter steps")) * lifetime / 2)
		}
		for range rapid.IntRange(1, 40).Draw(t, "steps") {
			clock = clock.Add(time.Duration(rapid.Int64Range(-2, 3).Draw(t, "clock steps")) * lifetime / 2)
			// The configured lifetime may change between calls; it binds only unseen requests.
			current := rapid.SampledFrom([]time.Duration{lifetime, 2 * lifetime}).Draw(t, "current lifetime")
			policy := storage.AdmissionPolicy{Lifetime: current}
			committed := rapid.Bool().Draw(t, "commit")
			effective := model.effective(clock)
			if rapid.Bool().Draw(t, "allocate") {
				retry := rapid.ByteRange(0, 2).Draw(t, "retry")
				previous, seen := model.created[retry]
				// The host never alters a request it saved; an alteration models a forged or reused RetryID.
				altered := seen && rapid.IntRange(0, 4).Draw(t, "alter") == 0
				request := initial(retry, model.notAfter[retry])
				if altered {
					request.NotAfter = request.NotAfter.Add(1)
				}
				decision, outcome, change, err := Allocate(a, s, request, policy, at(clock))
				result := decision.Result()
				advances := true
				switch {
				case seen && altered:
					if !errors.Is(err, storage.ErrConflict) {
						t.Fatalf("altered retry = %v", err)
					}
				case seen:
					expired := previous.expired || !effective.Before(previous.deadline)
					if err != nil || outcome != CreationIdentical || result.Admission.Ref.ID != issuance.AdmissionID(previous.sequence) ||
						!result.Admission.Deadline.Equal(previous.deadline) || (result.Status == storage.AdmissionExpired) != expired {
						t.Fatalf("exact retry = %+v %v %v, model %+v", result, outcome, err, previous)
					}
					advances = !previous.expired
					if committed {
						previous.expired = expired
						model.created[retry] = previous
					}
				case !effective.Before(request.NotAfter):
					if !errors.Is(err, storage.ErrAdmissionClosed) {
						t.Fatalf("closed window = %v", err)
					}
				case request.NotAfter.After(effective.Add(current)):
					if !errors.Is(err, credential.ErrMalformed) {
						t.Fatalf("overlong request = %v", err)
					}
				default:
					want := oracleAdmission{sequence: model.next + 1, origin: effective, deadline: effective.Add(current)}
					if err != nil || outcome != CreationNew || result.Admission.Ref.ID != issuance.AdmissionID(want.sequence) ||
						!result.Admission.Origin.Equal(want.origin) || !result.Admission.Deadline.Equal(want.deadline) || result.Status != storage.AdmissionActive {
						t.Fatalf("new creation = %+v %v %v, want %+v", result, outcome, err, want)
					}
					if committed {
						model.created[retry], model.next = want, want.sequence
					}
				}
				if err != nil && !reflect.DeepEqual(change, AdmittedChange{}) {
					t.Fatalf("refusal wrote %+v", change)
				}
				if err == nil && committed {
					a, s = apply(a, s, change)
					if advances && effective.After(model.high) {
						model.high = effective
					}
				}
			} else {
				retry := rapid.ByteRange(0, 2).Draw(t, "admission")
				previous, seen := model.created[retry]
				ref := issuance.AdmissionRef{Namespace: testNamespace, ID: issuance.AdmissionID(uint64(retry) + 100)}
				if seen {
					ref.ID = issuance.AdmissionID(previous.sequence)
				}
				decision, change, err := UpdateAdmissionStatus(a, s, ref, at(clock))
				result := decision.Result()
				if !seen {
					if !errors.Is(err, storage.ErrAdmissionClosed) || !change.Empty() {
						t.Fatalf("UpdateAdmissionStatus unknown = %v %+v", err, change)
					}
					continue
				}
				expired := previous.expired || !effective.Before(previous.deadline)
				if err != nil || (result.Status == storage.AdmissionExpired) != expired || !result.Admission.Origin.Equal(previous.origin) {
					t.Fatalf("UpdateAdmissionStatus = %+v %v, model %+v at %v", result, err, previous, effective)
				}
				if committed {
					a, s = apply(a, s, AdmittedChange{Admission: change})
					if !previous.expired && effective.After(model.high) {
						model.high = effective
					}
					previous.expired = expired
					model.created[retry] = previous
				}
			}
			if err := ValidateAdmissionState(a, s); err != nil {
				t.Fatalf("state = %v", err)
			}
			if !a.HighTime.Equal(model.high) && !(a.HighTime.IsZero() && model.high.IsZero()) {
				t.Fatalf("high time = %v, model %v", a.HighTime, model.high)
			}
		}
	})
}

// The shared check refuses a refresh capture newer than the store and Add
// receipts whose credential IDs are malformed or repeated, but keeps a receipt
// whose credential was deleted since.
func TestValidateAdmissionStateCaptureAndReceiptCredentials(t *testing.T) {
	valid, store := richState(t)
	edit := func(id string, change func(*AdmissionRow)) AdmissionState {
		a := cloneAdmissions(valid)
		row := a.Admissions[id]
		change(&row)
		a.Admissions[id] = row
		return a
	}
	unrefreshed := func(r *AdmissionRow) { r.Refresh, r.Adds = nil, map[issuance.ID]storage.AddReceipt{} }
	deleted := store
	deleted.Records = maps.Clone(store.Records)
	delete(deleted.Records, ID([]byte("two")))
	for name, c := range map[string]struct {
		a     AdmissionState
		s     State
		valid bool
	}{
		"refresh before its grant update": {a: edit("a/3", unrefreshed), s: store, valid: true},
		"refresh capture beyond the store version": {a: edit("a/3", func(r *AdmissionRow) {
			unrefreshed(r)
			r.Admission.GrantVersion = store.Version + 1
		}), s: store},
		"receipt whose credential was deleted": {a: valid, s: deleted, valid: true},
		"receipt with a malformed credential ID": {a: edit("a/2", func(r *AdmissionRow) {
			receipt := r.Adds["child-2"]
			receipt.Credentials = []credential.ID{"c"}
			r.Adds["child-2"] = receipt
		}), s: store},
		"receipt repeating a credential ID": {a: edit("a/2", func(r *AdmissionRow) {
			receipt := r.Adds["child-2"]
			receipt.Credentials = append(slices.Clone(receipt.Credentials), receipt.Credentials[0])
			r.Adds["child-2"] = receipt
		}), s: store},
		"initial receipt on a grant still reserved": {a: edit("a/2", func(r *AdmissionRow) {
			receipt := r.Adds["child-2"]
			receipt.GrantID, receipt.GrantVersion = GrantID(testNamespace, 2), store.Version
			r.Adds["child-2"] = receipt
		}), s: store},
	} {
		t.Run(name, func(t *testing.T) {
			err := ValidateAdmissionState(c.a, c.s)
			if c.valid != (err == nil) || err != nil && !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("ValidateAdmissionState = %v, want valid %t", err, c.valid)
			}
			_, err = GetAdmission(c.a, c.s, issuance.AdmissionRef{Namespace: testNamespace, ID: "a/2"})
			if c.valid != (err == nil) {
				t.Fatalf("GetAdmission = %v, want valid %t", err, c.valid)
			}
		})
	}
}
