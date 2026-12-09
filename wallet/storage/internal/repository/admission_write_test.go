package repository

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

func rec(raw string, dataset credential.DatasetID, bound string) credential.Record {
	return credential.Record{
		Schema: credential.RecordSchema, Raw: []byte(raw), Dataset: dataset, BoundKey: bound,
		Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}},
	}
}

// admitted returns a store with one initial admission and its reserved grant.
func admitted(t fataler) (AdmissionState, State, storage.Admission) {
	a, s, result := mustAllocate(t, emptyAdmissions(), emptyStore(), initial(1, epoch.Add(hour)), epoch)
	return a, s, result.Admission
}

func first(admission storage.Admission) storage.GrantWrite {
	return storage.GrantWrite{ID: admission.GrantID, KeyID: "dpop", Value: []byte("token")}
}

func mustAdd(t fataler, a AdmissionState, s State, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID, now time.Time) (AdmissionState, State, AddResult) {
	t.Helper()
	result, change, err := AddAdmitted(a, s, ref, records, grant, id, at(now))
	if err != nil {
		t.Fatalf("AddAdmitted = %v", err)
	}
	a, s = apply(a, s, change)
	return a, s, result
}

func TestAddAdmitted(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	now := at(epoch.Add(hour))
	afterDeadline := at(admission.Deadline)
	activated, activatedStore, _ := mustAdd(t, a, s, ref, []credential.Record{rec("one", "d1", "h1")}, first(admission), "child-1", epoch.Add(hour))
	live := activatedStore.Grants[admission.GrantID]
	expired, _ := func() (AdmissionState, State) {
		_, change, err := UpdateAdmissionStatus(a, s, ref, afterDeadline)
		if err != nil {
			t.Fatal(err)
		}
		return apply(a, s, AdmittedChange{Admission: change})
	}()
	ended := func(s State) State {
		s.Ends = map[issuance.ID]storage.IssuanceEnd{"child-1": {}}
		return s
	}
	retired := func(s State) State {
		s.Grants = map[string]storage.Grant{admission.GrantID: {ID: admission.GrantID, Version: live.Version}}
		return s
	}
	unknown := issuance.AdmissionRef{Namespace: testNamespace, ID: "a/9"}
	join := storage.GrantWrite{ID: admission.GrantID, KeyID: "dpop", Value: []byte("token"), JoinVersion: live.Version}
	for _, row := range []struct {
		name    string
		a       AdmissionState
		s       State
		ref     issuance.AdmissionRef
		records []credential.Record
		grant   storage.GrantWrite
		id      issuance.ID
		txn     Txn
		want    error
		outcome AddOutcome
		check   func(*testing.T, AddResult, AdmittedChange)
	}{
		{
			name: "nil grant child commits with its receipt", a: a, s: s, ref: ref, records: []credential.Record{rec("one", "d1", "h1")}, id: "child-1", txn: now, outcome: AddCommitted,
			check: func(t *testing.T, r AddResult, c AdmittedChange) {
				receipt := c.Admission.Admissions[ref.ID].Adds["child-1"]
				if r.GrantVersion != 0 || receipt.GrantID != "" || receipt.GrantVersion != 0 || c.Store == nil || len(c.Store.Records) != 1 || c.Admission.Reservations != nil {
					t.Fatalf("result = %+v change = %+v", r, c)
				}
			},
		},
		{
			name: "first grant write activates only its reservation", a: a, s: s, ref: ref, records: []credential.Record{rec("one", "d1", "h1")}, grant: first(admission), id: "child-1", txn: now, outcome: AddCommitted,
			check: func(t *testing.T, r AddResult, c AdmittedChange) {
				grant := c.Store.Grants[admission.GrantID]
				receipt := c.Admission.Admissions[ref.ID].Adds["child-1"]
				if grant == nil || r.GrantVersion == 0 || r.GrantVersion != grant.Version || receipt.GrantVersion != r.GrantVersion || receipt.GrantID != admission.GrantID ||
					c.Admission.Reservations[admission.GrantID] != nil || len(c.Admission.Reservations) != 1 {
					t.Fatalf("result = %+v change = %+v", r, c)
				}
			},
		},
		{
			name: "a later child joins the live grant", a: activated, s: activatedStore, ref: ref, records: []credential.Record{rec("two", "d2", "h2")}, grant: join, id: "child-2", txn: now, outcome: AddCommitted,
			check: func(t *testing.T, r AddResult, c AdmittedChange) {
				adds := c.Admission.Admissions[ref.ID].Adds
				if r.GrantVersion != live.Version || len(adds) != 2 || adds["child-1"].Dataset != "d1" || adds["child-2"].Dataset != "d2" {
					t.Fatalf("result = %+v adds = %+v", r, adds)
				}
			},
		},
		{name: "a second first write on the live grant conflicts", a: activated, s: activatedStore, ref: ref, records: []credential.Record{rec("two", "d2", "h2")}, grant: first(admission), id: "child-2", txn: now, want: storage.ErrConflict},
		{name: "another grant ID conflicts", a: a, s: s, ref: ref, records: []credential.Record{rec("one", "d1", "h1")}, grant: storage.GrantWrite{ID: "child-1", KeyID: "dpop", Value: []byte("token")}, id: "child-1", txn: now, want: storage.ErrConflict},
		{name: "an initial admission never references", a: activated, s: activatedStore, ref: ref, records: []credential.Record{rec("two", "d1", "h2")}, grant: storage.GrantWrite{ID: admission.GrantID, Expect: live.Version, ReferenceOnly: true}, id: "child-2", txn: now, want: storage.ErrConflict},
		{name: "a retired grant conflicts", a: activated, s: retired(activatedStore), ref: ref, records: []credential.Record{rec("two", "d2", "h2")}, grant: join, id: "child-2", txn: now, want: storage.ErrConflict},
		{name: "a retired grant conflicts before expiry", a: activated, s: retired(activatedStore), ref: ref, records: []credential.Record{rec("two", "d2", "h2")}, grant: join, id: "child-2", txn: afterDeadline, want: storage.ErrConflict},
		{
			name: "first expiry commits without records", a: a, s: s, ref: ref, records: []credential.Record{rec("one", "d1", "h1")}, grant: first(admission), id: "child-1", txn: afterDeadline, outcome: AddExpired,
			check: func(t *testing.T, _ AddResult, c AdmittedChange) {
				if c.Store != nil || c.Admission.Admissions[ref.ID].Status != storage.AdmissionExpired || len(c.Admission.Admissions[ref.ID].Adds) != 0 || c.Admission.Reservations != nil {
					t.Fatalf("change = %+v", c)
				}
			},
		},
		{
			name: "already expired writes nothing", a: expired, s: s, ref: ref, records: []credential.Record{rec("one", "d1", "h1")}, id: "child-1", txn: now, outcome: AddExpired,
			check: func(t *testing.T, _ AddResult, c AdmittedChange) {
				if !reflect.DeepEqual(c, AdmittedChange{}) {
					t.Fatalf("change = %+v", c)
				}
			},
		},
		{name: "ended and expired keeps the terminal refusal", a: expired, s: ended(s), ref: ref, records: []credential.Record{rec("one", "d1", "h1")}, id: "child-1", txn: afterDeadline, want: issuance.ErrTransition},
		{name: "ended with a missing admission keeps the terminal refusal", a: a, s: ended(s), ref: unknown, records: []credential.Record{rec("one", "d1", "h1")}, id: "child-1", txn: now, want: issuance.ErrTransition},
		{name: "ended and empty keeps the terminal refusal", a: a, s: ended(s), ref: ref, id: "child-1", txn: now, want: issuance.ErrTransition},
		{name: "ended child with a receipt keeps the terminal refusal", a: activated, s: ended(activatedStore), ref: ref, records: []credential.Record{rec("one", "d1", "h1")}, grant: first(admission), id: "child-1", txn: now, want: issuance.ErrTransition},
		{
			name: "active empty Add never activates a grant", a: a, s: s, ref: ref, grant: first(admission), id: "child-1", txn: now, outcome: AddCommitted,
			check: func(t *testing.T, _ AddResult, c AdmittedChange) {
				if !reflect.DeepEqual(c, AdmittedChange{}) {
					t.Fatalf("change = %+v", c)
				}
			},
		},
		{name: "missing admission", a: a, s: s, ref: unknown, records: []credential.Record{rec("one", "d1", "h1")}, id: "child-1", txn: now, want: storage.ErrAdmissionClosed},
		{name: "foreign namespace", a: a, s: s, ref: issuance.AdmissionRef{Namespace: otherNamespace, ID: ref.ID}, records: []credential.Record{rec("one", "d1", "h1")}, id: "child-1", txn: now, want: storage.ErrAdmissionClosed},
		{name: "malformed admission", a: a, s: s, ref: issuance.AdmissionRef{Namespace: testNamespace, ID: "1"}, records: []credential.Record{rec("one", "d1", "h1")}, id: "child-1", txn: now, want: credential.ErrMalformed},
		{name: "nil grant issuance without admission", a: a, s: s, records: []credential.Record{rec("one", "d1", "h1")}, id: "child-1", txn: now, want: credential.ErrMalformed},
		{name: "admission without an issuance", a: a, s: s, ref: ref, records: []credential.Record{rec("one", "d1", "h1")}, txn: now, want: credential.ErrMalformed},
		{name: "import with grant metadata", a: a, s: s, records: []credential.Record{rec("one", "d1", "h1")}, grant: first(admission), txn: now, want: credential.ErrMalformed},
		{name: "stale writer", a: a, s: s, ref: ref, records: []credential.Record{rec("one", "d1", "h1")}, id: "child-1", txn: Txn{Sample: epoch, Generation: 2}, want: storage.ErrStaleWriter},
		{name: "unavailable clock", a: a, s: s, ref: ref, records: []credential.Record{rec("one", "d1", "h1")}, id: "child-1", txn: Txn{Generation: 1}, want: errUnavailable},
		{name: "duplicate record after admission checks", a: activated, s: activatedStore, ref: ref, records: []credential.Record{rec("one", "d1", "h1")}, id: "child-2", txn: now, want: storage.ErrConflict},
		{name: "bound key conflict after admission checks", a: activated, s: activatedStore, ref: ref, records: []credential.Record{rec("two", "d1", "h1")}, id: "child-2", txn: now, want: issuance.ErrBoundKey},
	} {
		t.Run(row.name, func(t *testing.T) {
			result, change, err := AddAdmitted(row.a, row.s, row.ref, row.records, row.grant, row.id, row.txn)
			if row.want != nil {
				if !errors.Is(err, row.want) || !reflect.DeepEqual(change, AdmittedChange{}) || result != (AddResult{}) {
					t.Fatalf("AddAdmitted = %+v %v with %+v; want %v and no change", result, err, change, row.want)
				}
				return
			}
			if err != nil || result.Outcome != row.outcome {
				t.Fatalf("AddAdmitted = %+v, %v; want %v", result, err, row.outcome)
			}
			if row.check != nil {
				row.check(t, result, change)
			}
			after, afterStore := apply(row.a, row.s, change)
			if err := ValidateAdmissionState(after, afterStore); err != nil {
				t.Fatal(err)
			}
		})
	}
}

var errUnavailable = func() error {
	_, _, err := UpdateAdmissionStatus(emptyAdmissions(), emptyStore(), issuance.AdmissionRef{Namespace: testNamespace, ID: "a/1"}, Txn{Generation: 1})
	return errors.Unwrap(err)
}()

// A receipt identifies the immutable request and keeps the committed result
// apart: the same request replays the original answer, even after expiry, after
// the grant moved on, or when the write associated no grant; any change to the
// request for that child conflicts; a sibling never uses it; .386 reads it as
// its own observation, also after the child ended.
func TestAddReceiptAttribution(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	records := []credential.Record{rec("one", "d1", "h1"), rec("two", "d1", "h2")}
	a, s, result := mustAdd(t, a, s, ref, records, first(admission), "child-1", epoch)
	live := s.Grants[admission.GrantID]
	stale := storage.GrantWrite{ID: admission.GrantID, KeyID: "dpop", Value: []byte("token"), JoinVersion: live.Version - 1}
	a, s, unassociated := mustAdd(t, a, s, ref, []credential.Record{rec("three", "d2", "h3")}, stale, "child-2", epoch)
	if unassociated.GrantVersion != 0 || s.Grants[admission.GrantID].Version != live.Version || slices.Contains(s.Grants[admission.GrantID].Datasets, "d2") {
		t.Fatalf("stale join = %+v grant %+v, want records only", unassociated, s.Grants[admission.GrantID])
	}
	receipt, ok, err := LookupAddReceipt(a, s, ref, "child-2")
	if err != nil || !ok || receipt.GrantID != "" || receipt.GrantVersion != 0 || receipt.Request == ([32]byte{}) {
		t.Fatalf("unassociated receipt = %+v %t %v", receipt, ok, err)
	}
	_, expiry, err := UpdateAdmissionStatus(a, s, ref, at(admission.Deadline))
	if err != nil {
		t.Fatal(err)
	}
	a, s = apply(a, s, AdmittedChange{Admission: expiry})
	moved := s
	moved.Grants = map[string]storage.Grant{admission.GrantID: {ID: admission.GrantID, Version: 99}}
	moved.Version = 99
	ended := s
	ended.Ends = map[issuance.ID]storage.IssuanceEnd{"child-1": {}}
	for name, state := range map[string]State{"current": s, "moved grant": moved} {
		for _, retry := range []struct {
			id      issuance.ID
			records []credential.Record
			grant   storage.GrantWrite
			version uint64
		}{{"child-1", records, first(admission), result.GrantVersion}, {"child-2", []credential.Record{rec("three", "d2", "h3")}, stale, 0}} {
			replay, change, err := AddAdmitted(a, state, ref, retry.records, retry.grant, retry.id, at(epoch))
			if err != nil || replay.Outcome != AddReplayed || replay.GrantVersion != retry.version || !reflect.DeepEqual(change, AdmittedChange{}) {
				t.Fatalf("%s replay of %s = %+v %+v %v; want version %d", name, retry.id, replay, change, err, retry.version)
			}
		}
	}
	if receipt, ok, err := LookupAddReceipt(a, ended, ref, "child-1"); err != nil || !ok || receipt.GrantVersion != result.GrantVersion || !slices.Equal(receipt.Credentials, []credential.ID{ID([]byte("one")), ID([]byte("two"))}) {
		t.Fatalf("receipt after End = %+v %t %v", receipt, ok, err)
	}
	if _, _, err := AddAdmitted(a, ended, ref, records, first(admission), "child-1", at(epoch)); !errors.Is(err, issuance.ErrTransition) {
		t.Fatalf("Add after End = %v, want the terminal refusal", err)
	}
	rebound := records[0]
	rebound.BoundKey = "other"
	joinLater := first(admission)
	joinLater.JoinVersion = live.Version
	for name, retry := range map[string]struct {
		id      issuance.ID
		records []credential.Record
		grant   storage.GrantWrite
	}{
		"reordered":           {"child-1", []credential.Record{records[1], records[0]}, first(admission)},
		"subset":              {"child-1", records[:1], first(admission)},
		"other bound key":     {"child-1", []credential.Record{rebound, records[1]}, first(admission)},
		"other join version":  {"child-1", records, joinLater},
		"without grant":       {"child-1", records, storage.GrantWrite{}},
		"other grant value":   {"child-1", records, storage.GrantWrite{ID: admission.GrantID, KeyID: "dpop", Value: []byte("other")}},
		"unassociated as nil": {"child-2", []credential.Record{rec("three", "d2", "h3")}, storage.GrantWrite{}},
	} {
		if _, change, err := AddAdmitted(a, s, ref, retry.records, retry.grant, retry.id, at(epoch)); !errors.Is(err, storage.ErrConflict) || !reflect.DeepEqual(change, AdmittedChange{}) {
			t.Fatalf("%s retry = %v, want conflict", name, err)
		}
	}
	if result, _, err := AddAdmitted(a, s, ref, records, first(admission), "child-3", at(epoch)); err != nil || result.Outcome != AddExpired {
		t.Fatalf("sibling with the same batch = %+v %v, want expired", result, err)
	}
	if _, ok, err := LookupAddReceipt(a, s, ref, "child-3"); err != nil || ok {
		t.Fatalf("sibling receipt = %t %v", ok, err)
	}
}

// refreshAdmission returns a refresh admission over a live grant shared by d1 and d2.
func refreshAdmission(t fataler, keyID string) (AdmissionState, State, storage.Admission) {
	s := emptyStore()
	for i, dataset := range []credential.DatasetID{"d1", "d2"} {
		r := rec("r"+strconv.Itoa(i), dataset, "")
		r.Version, r.AddedVersion = uint64(i+1), uint64(i+1)
		s.Records[ID(r.Raw)] = r
	}
	s.Grants["shared"] = storage.Grant{ID: "shared", KeyID: keyID, ClientInstanceKeyID: keyID, Datasets: []credential.DatasetID{"d1", "d2"}, Value: []byte("old"), Version: 3}
	s.Version = 3
	request := storage.CreationRequest{Namespace: testNamespace, RetryID: retryID(5), NotAfter: epoch.Add(hour), Kind: storage.AdmissionRefresh, Dataset: "d1"}
	a, s, result := mustAllocate(t, emptyAdmissions(), s, request, epoch)
	return a, s, result.Admission
}

func update(value string, datasets ...credential.DatasetID) storage.GrantUpdate {
	return storage.GrantUpdate{ID: "shared", Expect: 3, ExpectDatasets: datasets, Value: []byte(value)}
}

func TestPutRefreshGrant(t *testing.T) {
	for _, keyID := range []string{"dpop", ""} {
		a, s, admission := refreshAdmission(t, keyID)
		ref := admission.Ref
		if !slices.Equal(admission.GrantDatasets, []credential.DatasetID{"d1", "d2"}) || admission.GrantVersion != 3 {
			t.Fatalf("captured = %+v", admission)
		}
		full := update("new", "d1", "d2")
		version, change, err := PutAdmittedRefreshGrant(a, s, ref, full, at(epoch))
		if err != nil {
			t.Fatalf("key %q: %v", keyID, err)
		}
		grant := change.Store.Grants["shared"]
		if version != 4 || change.Store.Version != 4 || grant.Version != 4 || !slices.Equal(grant.Datasets, []credential.DatasetID{"d1", "d2"}) ||
			grant.KeyID != keyID || grant.ClientInstanceKeyID != keyID || string(grant.Value) != "new" || len(change.Store.Records) != 0 || len(change.Store.GrantKeys) != 0 {
			t.Fatalf("key %q: PutAdmittedRefreshGrant = %d %+v", keyID, version, change.Store)
		}
		committedA, committedS := apply(a, s, change)
		if err := ValidateAdmissionState(committedA, committedS); err != nil {
			t.Fatal(err)
		}

		// After expiry the hold still permits the first update; after the
		// hold is resolved only the exact retry remains.
		_, expiry, err := UpdateAdmissionStatus(a, s, ref, at(admission.Deadline))
		if err != nil {
			t.Fatal(err)
		}
		expiredA, _ := apply(a, s, AdmittedChange{Admission: expiry})
		if late, _, err := PutAdmittedRefreshGrant(expiredA, s, ref, full, at(epoch)); err != nil || late != 4 {
			t.Fatalf("held update after expiry = %d %v", late, err)
		}
		resolved := cloneAdmissions(expiredA)
		row := resolved.Admissions[ref.ID]
		row.RecoveryPending = false
		resolved.Admissions[ref.ID] = row
		if _, change, err := PutAdmittedRefreshGrant(resolved, s, ref, full, at(epoch)); !errors.Is(err, storage.ErrConflict) || !reflect.DeepEqual(change, AdmittedChange{}) {
			t.Fatalf("first update after resolution = %v", err)
		}
		resolvedCommitted := cloneAdmissions(committedA)
		row = resolvedCommitted.Admissions[ref.ID]
		row.Status, row.RecoveryPending = storage.AdmissionExpired, false
		resolvedCommitted.Admissions[ref.ID] = row
		resolvedCommitted.HighTime = admission.Deadline

		// Exact retry returns the original version without writing, also after
		// expiry, resolution or a newer write.
		moved := committedS
		moved.Grants = map[string]storage.Grant{"shared": {ID: "shared", KeyID: keyID, Datasets: []credential.DatasetID{"d1"}, Value: []byte("newer"), Version: 9}}
		moved.Version = 9
		for _, state := range []struct {
			a AdmissionState
			s State
		}{{committedA, committedS}, {committedA, moved}, {resolvedCommitted, committedS}} {
			retry, change, err := PutAdmittedRefreshGrant(state.a, state.s, ref, full, at(epoch))
			if err != nil || retry != version || !reflect.DeepEqual(change, AdmittedChange{}) {
				t.Fatalf("exact retry = %d %+v %v", retry, change, err)
			}
		}

		// Members joined at the same version: the captured membership no longer matches.
		joined := s
		joined.Records = maps.Clone(s.Records)
		r := rec("r2", "d3", "")
		r.Version, r.AddedVersion = 4, 4
		joined.Records[ID(r.Raw)] = r
		joined.Grants = map[string]storage.Grant{"shared": {ID: "shared", KeyID: keyID, ClientInstanceKeyID: keyID, Datasets: []credential.DatasetID{"d1", "d2", "d3"}, Value: []byte("old"), Version: 3}}
		joined.Version = 4
		staleVersion := update("new", "d1", "d2")
		staleVersion.Expect = 2
		initialA, initialS, initialAdmission := admitted(t)
		for name, attempt := range map[string]struct {
			a      AdmissionState
			s      State
			ref    issuance.AdmissionRef
			update storage.GrantUpdate
			want   error
		}{
			"altered retry":                  {committedA, committedS, ref, update("other", "d1", "d2"), storage.ErrConflict},
			"narrowed membership":            {a, s, ref, update("new", "d1"), storage.ErrConflict},
			"members joined at same version": {a, joined, ref, full, storage.ErrConflict},
			"current members not captured":   {a, joined, ref, update("new", "d1", "d2", "d3"), storage.ErrConflict},
			"version not captured":           {a, s, ref, staleVersion, storage.ErrConflict},
			"other grant":                    {a, s, ref, storage.GrantUpdate{ID: "other", Expect: 3, ExpectDatasets: []credential.DatasetID{"d1", "d2"}, Value: []byte("new")}, storage.ErrConflict},
			"missing admission":              {a, s, issuance.AdmissionRef{Namespace: testNamespace, ID: "a/7"}, full, storage.ErrAdmissionClosed},
			"initial admission":              {initialA, initialS, initialAdmission.Ref, full, storage.ErrConflict},
			"stale writer":                   {func() AdmissionState { b := cloneAdmissions(a); b.Generation = 2; return b }(), s, ref, full, storage.ErrStaleWriter},
			"corrupt admissions":             {func() AdmissionState { b := cloneAdmissions(a); b.Namespace = ""; return b }(), s, ref, full, credential.ErrSchema},
			"foreign namespace":              {a, s, issuance.AdmissionRef{Namespace: otherNamespace, ID: ref.ID}, full, storage.ErrAdmissionClosed},
		} {
			if version, change, err := PutAdmittedRefreshGrant(attempt.a, attempt.s, attempt.ref, attempt.update, at(epoch)); !errors.Is(err, attempt.want) || version != 0 || !reflect.DeepEqual(change, AdmittedChange{}) {
				t.Errorf("key %q %s = %d %v %+v, want %v", keyID, name, version, err, change, attempt.want)
			}
		}
		if _, change, err := PutAdmittedRefreshGrant(a, s, ref, storage.GrantUpdate{ID: "shared", Expect: 3, Value: []byte("new")}, at(epoch)); err == nil || !reflect.DeepEqual(change, AdmittedChange{}) {
			t.Errorf("empty membership = %v", err)
		}
	}
}

// A refresh Add writes only its selected Dataset, after its own grant receipt,
// referencing exactly the version that receipt assigned.
func TestRefreshAdd(t *testing.T) {
	a, s, admission := refreshAdmission(t, "dpop")
	ref := admission.Ref
	reference := storage.GrantWrite{ID: "shared", KeyID: "dpop", ClientInstanceKeyID: "dpop", Expect: 4, ReferenceOnly: true}
	if _, change, err := AddAdmitted(a, s, ref, []credential.Record{rec("fresh", "d1", "")}, storage.GrantWrite{}, "child", at(epoch)); !errors.Is(err, storage.ErrConflict) || !reflect.DeepEqual(change, AdmittedChange{}) {
		t.Fatalf("Add before receipt = %v", err)
	}
	_, change, err := PutAdmittedRefreshGrant(a, s, ref, update("new", "d1", "d2"), at(epoch))
	if err != nil {
		t.Fatal(err)
	}
	a, s = apply(a, s, change)
	result, change, err := AddAdmitted(a, s, ref, []credential.Record{rec("fresh", "d1", "")}, reference, "child", at(epoch))
	if err != nil || result.GrantVersion != 4 || change.Admission.Admissions[ref.ID].Adds["child"].GrantID != "shared" {
		t.Fatalf("referenced Add = %+v %v", result, err)
	}
	if result, _, err := AddAdmitted(a, s, ref, []credential.Record{rec("fresh", "d1", "")}, storage.GrantWrite{}, "child", at(epoch)); err != nil || result.GrantVersion != 0 {
		t.Fatalf("records-only refresh Add = %+v %v", result, err)
	}
	advanced := s
	advanced.Grants = maps.Clone(s.Grants)
	shared := advanced.Grants["shared"]
	shared.Version = 5
	advanced.Grants["shared"] = shared
	advanced.Version = 5
	captured := reference
	captured.Expect = 3
	current := reference
	current.Expect = 5
	rotation := storage.GrantWrite{ID: "shared", KeyID: "dpop", ClientInstanceKeyID: "dpop", Value: []byte("new"), Expect: 4, JoinVersion: 4}
	for name, attempt := range map[string]struct {
		s       State
		records []credential.Record
		grant   storage.GrantWrite
	}{
		"another member":                 {s, []credential.Record{rec("fresh", "d2", "")}, storage.GrantWrite{}},
		"captured instead of receipt":    {s, []credential.Record{rec("fresh", "d1", "")}, captured},
		"second rotation":                {s, []credential.Record{rec("fresh", "d1", "")}, rotation},
		"other grant":                    {s, []credential.Record{rec("fresh", "d1", "")}, storage.GrantWrite{ID: "other", Expect: 4, ReferenceOnly: true}},
		"grant moved past the receipt":   {advanced, []credential.Record{rec("fresh", "d1", "")}, reference},
		"another writer's version":       {advanced, []credential.Record{rec("fresh", "d1", "")}, current},
		"another member with references": {s, []credential.Record{rec("fresh", "d2", "")}, reference},
	} {
		if _, change, err := AddAdmitted(a, attempt.s, ref, attempt.records, attempt.grant, "child", at(epoch)); !errors.Is(err, storage.ErrConflict) || !reflect.DeepEqual(change, AdmittedChange{}) {
			t.Errorf("%s = %v", name, err)
		}
	}
}

// Decisions that write no record, grant or key leave the store version alone
// under the adapters' rule that a store change's Version becomes the version.
func TestNoStoreWriteKeepsVersion(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	a, s, _ = mustAdd(t, a, s, ref, []credential.Record{rec("one", "d1", "h1")}, first(admission), "child-1", epoch)
	if s.Version == 0 {
		t.Fatal("store version is zero")
	}
	kept := s.Version
	for name, decide := range map[string]func() AdmittedChange{
		"replay": func() AdmittedChange {
			_, change, err := AddAdmitted(a, s, ref, []credential.Record{rec("one", "d1", "h1")}, first(admission), "child-1", at(epoch))
			if err != nil {
				t.Fatal(err)
			}
			return change
		},
		"Add expiry": func() AdmittedChange {
			_, change, err := AddAdmitted(a, s, ref, []credential.Record{rec("two", "d2", "h2")}, storage.GrantWrite{}, "child-2", at(admission.Deadline))
			if err != nil {
				t.Fatal(err)
			}
			return change
		},
		"UpdateAdmissionStatus expiry": func() AdmittedChange {
			_, change, err := UpdateAdmissionStatus(a, s, ref, at(admission.Deadline))
			if err != nil {
				t.Fatal(err)
			}
			return AdmittedChange{Admission: change}
		},
		"creation retry": func() AdmittedChange {
			_, _, change, err := Allocate(a, s, initial(1, epoch.Add(hour)), storage.AdmissionPolicy{}, at(admission.Deadline))
			if err != nil {
				t.Fatal(err)
			}
			return change
		},
	} {
		change := decide()
		if change.Store != nil {
			t.Fatalf("%s writes the store: %+v", name, change.Store)
		}
		if _, after := apply(a, s, change); after.Version != kept {
			t.Fatalf("%s moved the store version %d to %d", name, kept, after.Version)
		}
	}
}

// Grant-free imports keep Add's rules exactly under the writer fence: for any
// batch and store, a current writer gets Add's change and error with no clock
// or admission row; another generation is refused without a change.
func TestGrantFreeImportEquivalenceProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, s := emptyAdmissions(), emptyStore()
		a.Generation = rapid.Uint64Range(0, 2).Draw(t, "store generation")
		datasets := rapid.SampledFrom([]credential.DatasetID{"d1", "d2"})
		keys := rapid.SampledFrom([]string{"", "k1", "k2"})
		for i := range rapid.IntRange(0, 4).Draw(t, "stored") {
			r := rec("s"+strconv.Itoa(i), datasets.Draw(t, "stored dataset"), keys.Draw(t, "stored key"))
			s.Version++
			r.Version, r.AddedVersion = s.Version, s.Version
			s.Records[ID(r.Raw)] = r
		}
		if rapid.Bool().Draw(t, "pending key") {
			s.GrantKeys["k1"] = true
		}
		var records []credential.Record
		dataset := datasets.Draw(t, "dataset")
		for i := range rapid.IntRange(0, 3).Draw(t, "batch") {
			raw := rapid.SampledFrom([]string{"s0", "s1", "n" + strconv.Itoa(i)}).Draw(t, "raw")
			records = append(records, rec(raw, dataset, keys.Draw(t, "key")))
		}
		empty := false
		want, wantErr := func() (*Change, error) {
			batch, err := AcceptAdd(records, storage.GrantWrite{}, "")
			if err != nil {
				return nil, err
			}
			if batch == nil {
				empty = true
				return nil, nil
			}
			change, err := Add(s, *batch)
			if err != nil {
				return nil, err
			}
			return &change, nil
		}()
		sample := rapid.SampledFrom([]time.Time{{}, epoch}).Draw(t, "sample")
		generation := rapid.Uint64Range(0, 2).Draw(t, "caller generation")
		result, got, err := AddAdmitted(a, s, issuance.AdmissionRef{}, records, storage.GrantWrite{}, "", Txn{Sample: sample, Generation: generation})
		if !got.Admission.Empty() {
			t.Fatalf("import wrote admission rows %+v", got.Admission)
		}
		if generation != a.Generation && !empty && !errors.Is(wantErr, credential.ErrMalformed) && wantErr == nil || generation != a.Generation && !empty && wantErr != nil && !errors.Is(err, wantErr) {
			if !errors.Is(err, storage.ErrStaleWriter) || got.Store != nil {
				t.Fatalf("stale import = %+v %v, Add = %v", got, err, wantErr)
			}
			return
		}
		if !reflect.DeepEqual(got.Store, want) || !errors.Is(err, wantErr) || (err == nil) != (wantErr == nil) {
			t.Fatalf("admitted import = %+v %v, Add = %+v %v", got.Store, err, want, wantErr)
		}
		if err == nil && want != nil && (result.Outcome != AddCommitted || result.GrantVersion != want.GrantVersion) {
			t.Fatalf("result = %+v", result)
		}
	})
}

// addModel is an independent model of one initial admission's children:
// a reservation becomes live once, each child has one request, and expiry
// stops new writes.
type addModel struct {
	live     bool
	grantAt  uint64
	version  uint64
	deadline time.Time
	high     time.Time
	expired  bool
	receipts map[int]addModelReceipt
}

type addModelRequest struct {
	child, order, key int
	grant             string
	join              uint64
}

type addModelReceipt struct {
	request addModelRequest
	version uint64
}

func TestAddOracleProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, s, admission := admitted(t)
		ref := admission.Ref
		model := addModel{version: s.Version, deadline: admission.Deadline, high: a.HighTime, receipts: map[int]addModelReceipt{}}
		for range rapid.IntRange(1, 25).Draw(t, "steps") {
			request := addModelRequest{
				child: rapid.IntRange(1, 3).Draw(t, "child"),
				order: rapid.IntRange(0, 1).Draw(t, "order"),
				key:   rapid.IntRange(0, 1).Draw(t, "key variant"),
				grant: rapid.SampledFrom([]string{"none", "first", "join", "stale", "other"}).Draw(t, "grant"),
			}
			child := strconv.Itoa(request.child)
			dataset := credential.DatasetID("d" + child)
			records := []credential.Record{
				rec("c"+child+"a", dataset, "h"+child+"a"+strconv.Itoa(request.key)),
				rec("c"+child+"b", dataset, "h"+child+"b"+strconv.Itoa(request.key)),
			}
			if request.order == 1 {
				records[0], records[1] = records[1], records[0]
			}
			grant := storage.GrantWrite{}
			switch request.grant {
			case "first":
				grant = first(admission)
			case "join":
				request.join = model.grantAt
				grant = storage.GrantWrite{ID: admission.GrantID, KeyID: "dpop", Value: []byte("token"), JoinVersion: request.join}
				if request.join == 0 {
					// Joining a reservation never activated is byte for byte a first write.
					request.grant = "first"
				}
			case "stale":
				request.join = model.grantAt + 1000
				grant = storage.GrantWrite{ID: admission.GrantID, KeyID: "dpop", Value: []byte("token"), JoinVersion: request.join}
			case "other":
				grant = storage.GrantWrite{ID: "not-own", KeyID: "dpop", Value: []byte("token")}
			}
			offsets := []time.Duration{time.Hour, admission.Deadline.Sub(epoch) - 1, admission.Deadline.Sub(epoch), -time.Hour}
			sample := epoch.Add(rapid.SampledFrom(offsets).Draw(t, "time"))
			effective := sample
			if effective.Before(model.high) {
				effective = model.high
			}
			expired := model.expired || !effective.Before(model.deadline)
			firstWrite := request.grant == "first"

			var wantErr error
			var wantOutcome AddOutcome
			var wantVersion uint64
			previous, seen := model.receipts[request.child]
			switch {
			case seen && previous.request == request:
				wantOutcome, wantVersion = AddReplayed, previous.version
			case seen, request.grant == "other":
				wantErr = storage.ErrConflict
			case !model.live && request.grant != "none" && !firstWrite:
				wantErr = storage.ErrConflict
			case expired:
				wantOutcome = AddExpired
			case model.live && firstWrite:
				wantErr = storage.ErrConflict
			case !model.live && firstWrite:
				wantOutcome, wantVersion = AddCommitted, model.version+3
			case request.grant == "join":
				wantOutcome, wantVersion = AddCommitted, model.grantAt
			default:
				wantOutcome = AddCommitted
			}

			result, change, err := AddAdmitted(a, s, ref, records, grant, issuance.ID("child-"+child), at(sample))
			if wantErr != nil {
				if !errors.Is(err, wantErr) || !reflect.DeepEqual(change, AdmittedChange{}) {
					t.Fatalf("%+v = %+v %v, want %v", request, result, err, wantErr)
				}
				continue
			}
			if err != nil || result.Outcome != wantOutcome || result.GrantVersion != wantVersion {
				t.Fatalf("%+v = %+v %v, want %v version %d", request, result, err, wantOutcome, wantVersion)
			}
			if (change.Store == nil) != (wantOutcome != AddCommitted) {
				t.Fatalf("%+v store change = %+v", request, change.Store)
			}
			if !rapid.Bool().Draw(t, "commit") {
				continue
			}
			a, s = apply(a, s, change)
			if err := ValidateAdmissionState(a, s); err != nil {
				t.Fatal(err)
			}
			switch wantOutcome {
			case AddExpired:
				if !model.expired && effective.After(model.high) {
					model.high = effective
				}
				model.expired = true
			case AddCommitted:
				if effective.After(model.high) {
					model.high = effective
				}
				model.version += 2
				if !model.live && wantVersion != 0 {
					model.version++
					model.live, model.grantAt = true, wantVersion
				}
				model.receipts[request.child] = addModelReceipt{request, wantVersion}
			}
			if s.Version != model.version || !a.HighTime.Equal(model.high) {
				t.Fatalf("store version %d high %v, model %d %v", s.Version, a.HighTime, model.version, model.high)
			}
		}
	})
}

func cloneAdmissions(a AdmissionState) AdmissionState {
	b := a
	b.Admissions = make(map[string]AdmissionRow, len(a.Admissions))
	for id, row := range a.Admissions {
		b.Admissions[id] = cloneRow(row)
	}
	b.Creations, b.Reservations = maps.Clone(a.Creations), maps.Clone(a.Reservations)
	return b
}

// richState holds every row kind: a live initial grant with a receipt, a
// reserved one, and a refresh with its grant receipt and an Add receipt,
// written in generation 1 and read in generation 2.
func richState(t fataler) (AdmissionState, State) {
	a, s, live := mustAllocate(t, emptyAdmissions(), emptyStore(), initial(1, epoch.Add(hour)), epoch)
	a, s, _ = mustAdd(t, a, s, live.Admission.Ref, []credential.Record{rec("one", "d1", "h1")}, first(live.Admission), "child-1", epoch.Add(time.Minute))
	a, s, reserved := mustAllocate(t, a, s, initial(2, epoch.Add(hour)), epoch.Add(2*time.Minute))
	a, s, _ = mustAdd(t, a, s, reserved.Admission.Ref, []credential.Record{rec("two", "d2", "h2")}, storage.GrantWrite{}, "child-2", epoch.Add(2*time.Minute))
	refresh := storage.CreationRequest{Namespace: testNamespace, RetryID: retryID(3), NotAfter: epoch.Add(hour), Kind: storage.AdmissionRefresh, Dataset: "d1"}
	a, s, captured := mustAllocate(t, a, s, refresh, epoch.Add(3*time.Minute))
	grant := s.Grants[captured.Admission.GrantID]
	update := storage.GrantUpdate{ID: grant.ID, Expect: grant.Version, ExpectDatasets: []credential.DatasetID{"d1"}, Value: []byte("rotated")}
	version, change, err := PutAdmittedRefreshGrant(a, s, captured.Admission.Ref, update, at(epoch))
	if err != nil {
		t.Fatalf("PutAdmittedRefreshGrant = %v", err)
	}
	a, s = apply(a, s, change)
	reference := storage.GrantWrite{ID: grant.ID, KeyID: "dpop", Expect: version, ReferenceOnly: true}
	a, s, _ = mustAdd(t, a, s, captured.Admission.Ref, []credential.Record{rec("refreshed", "d1", "")}, reference, "child-r", epoch.Add(4*time.Minute))
	decision, observed, err := UpdateAdmissionStatus(a, s, issuance.AdmissionRef{Namespace: testNamespace, ID: "a/2"}, at(epoch.Add(2*hour)))
	if err != nil || decision.Result().Status != storage.AdmissionActive {
		t.Fatalf("UpdateAdmissionStatus = %v", err)
	}
	a, s = apply(a, s, AdmittedChange{Admission: observed})
	a.Generation = 2
	return a, s
}

// One shared check refuses any admission state no decision leaves, and every
// decision and read returns schema with no result or change for it.
func TestValidateAdmissionState(t *testing.T) {
	valid, store := richState(t)
	if err := ValidateAdmissionState(valid, store); err != nil {
		t.Fatalf("rich state = %v", err)
	}
	if _, _, err := UpdateAdmissionStatus(valid, store, issuance.AdmissionRef{Namespace: testNamespace, ID: "a/1"}, Txn{Sample: epoch, Generation: 2}); err != nil {
		t.Fatalf("an older generation's row is valid: %v", err)
	}
	if receipt, ok, err := LookupAddReceipt(valid, store, issuance.AdmissionRef{Namespace: testNamespace, ID: "a/2"}, "child-2"); err != nil || !ok || receipt.GrantID != "" {
		t.Fatalf("a receipt without a grant beside a reservation = %+v %t %v", receipt, ok, err)
	}
	emptied := store
	emptied.Grants = maps.Clone(store.Grants)
	history := emptied.Grants[GrantID(testNamespace, 1)]
	history.Datasets, history.Value, history.KeyID = nil, nil, ""
	emptied.Grants[history.ID] = history
	if err := ValidateAdmissionState(valid, emptied); err != nil {
		t.Fatalf("a receipt on a grant that later lost every member = %v", err)
	}
	zone := time.FixedZone("x", 3600)
	row := func(a AdmissionState, id string, edit func(*AdmissionRow)) AdmissionState {
		r := a.Admissions[id]
		edit(&r)
		a.Admissions[id] = r
		return a
	}
	memo := func(a AdmissionState, retry byte, edit func(*CreationMemo)) AdmissionState {
		m := a.Creations[retryID(retry)]
		edit(&m)
		a.Creations[retryID(retry)] = m
		return a
	}
	receipt := func(a AdmissionState, id string, child issuance.ID, edit func(*storage.AddReceipt)) AdmissionState {
		return row(a, id, func(r *AdmissionRow) { add := r.Adds[child]; edit(&add); r.Adds[child] = add })
	}
	for name, corrupt := range map[string]func(AdmissionState, *State) AdmissionState{
		"row without memo": func(a AdmissionState, _ *State) AdmissionState { delete(a.Creations, retryID(2)); return a },
		"two memos for one row": func(a AdmissionState, _ *State) AdmissionState {
			m := a.Creations[retryID(2)]
			m.Request.RetryID = retryID(7)
			a.Creations[retryID(7)] = m
			return a
		},
		"memo NotAfter after the deadline": func(a AdmissionState, _ *State) AdmissionState {
			deadline := a.Admissions["a/2"].Admission.Deadline
			return memo(a, 2, func(m *CreationMemo) { m.Request.NotAfter = deadline.Add(1) })
		},
		"memo NotAfter at the origin": func(a AdmissionState, _ *State) AdmissionState {
			origin := a.Admissions["a/2"].Admission.Origin
			return memo(a, 2, func(m *CreationMemo) { m.Request.NotAfter = origin })
		},
		"memo kind differs": func(a AdmissionState, _ *State) AdmissionState {
			return memo(a, 2, func(m *CreationMemo) { m.Request.Kind, m.Request.Dataset = storage.AdmissionRefresh, "d1" })
		},
		"origin after the high time": func(a AdmissionState, _ *State) AdmissionState { a.HighTime = epoch.Add(time.Minute); return a },
		"expiry the high time never reached": func(a AdmissionState, _ *State) AdmissionState {
			return row(a, "a/2", func(r *AdmissionRow) { r.Status = storage.AdmissionExpired })
		},
		"active without its hold": func(a AdmissionState, _ *State) AdmissionState {
			return row(a, "a/1", func(r *AdmissionRow) { r.RecoveryPending = false })
		},
		"origin outside UTC": func(a AdmissionState, _ *State) AdmissionState {
			return row(a, "a/1", func(r *AdmissionRow) { r.Admission.Origin = r.Admission.Origin.In(zone) })
		},
		"high time outside UTC": func(a AdmissionState, _ *State) AdmissionState { a.HighTime = a.HighTime.In(zone); return a },
		"lifetime beyond the maximum": func(a AdmissionState, _ *State) AdmissionState {
			return row(a, "a/2", func(r *AdmissionRow) { r.Admission.Deadline = r.Admission.Origin.Add(storage.MaxAdmissionLifetime + 1) })
		},
		"generation from the future": func(a AdmissionState, _ *State) AdmissionState {
			return row(a, "a/1", func(r *AdmissionRow) { r.Admission.Generation = 3 })
		},
		"row beyond the allocator": func(a AdmissionState, _ *State) AdmissionState { a.Allocator = 2; return a },
		"refresh receipt without version": func(a AdmissionState, _ *State) AdmissionState {
			return row(a, "a/3", func(r *AdmissionRow) { r.Refresh = &storage.RefreshReceipt{Request: r.Refresh.Request} })
		},
		"refresh receipt at the captured version": func(a AdmissionState, _ *State) AdmissionState {
			return row(a, "a/3", func(r *AdmissionRow) {
				r.Refresh = &storage.RefreshReceipt{Request: r.Refresh.Request, Version: r.Admission.GrantVersion}
			})
		},
		"refresh capture without its Dataset": func(a AdmissionState, _ *State) AdmissionState {
			return row(a, "a/3", func(r *AdmissionRow) { r.Admission.GrantDatasets = []credential.DatasetID{"d9"} })
		},
		"Add receipt on another grant": func(a AdmissionState, _ *State) AdmissionState {
			return receipt(a, "a/1", "child-1", func(r *storage.AddReceipt) { r.GrantID = "other" })
		},
		"Add receipt beyond the store version": func(a AdmissionState, s *State) AdmissionState {
			version := s.Version
			return receipt(a, "a/1", "child-1", func(r *storage.AddReceipt) { r.GrantVersion = version + 1 })
		},
		"refresh Add receipt at another version than its grant receipt": func(a AdmissionState, s *State) AdmissionState {
			version := s.Version
			return receipt(a, "a/3", "child-r", func(r *storage.AddReceipt) { r.GrantVersion = version })
		},
		"initial Add receipt on a grant still reserved": func(a AdmissionState, s *State) AdmissionState {
			version := s.Version
			return receipt(a, "a/2", "child-2", func(r *storage.AddReceipt) {
				*r = storage.AddReceipt{Request: [32]byte{1}, Issuance: "child-2", Dataset: "d2", Credentials: []credential.ID{"c"}, GrantID: GrantID(testNamespace, 2), GrantVersion: version}
			})
		},
		"Add receipt without its request": func(a AdmissionState, _ *State) AdmissionState {
			return receipt(a, "a/1", "child-1", func(r *storage.AddReceipt) { r.Request = [32]byte{} })
		},
		"Add receipt under another child": func(a AdmissionState, _ *State) AdmissionState {
			return row(a, "a/1", func(r *AdmissionRow) { r.Adds["child-9"] = r.Adds["child-1"] })
		},
		"refresh Add receipt on another member": func(a AdmissionState, _ *State) AdmissionState {
			return receipt(a, "a/3", "child-r", func(r *storage.AddReceipt) { r.Dataset = "d2" })
		},
		"reservation beside a stored grant": func(a AdmissionState, s *State) AdmissionState {
			s.Grants = maps.Clone(s.Grants)
			s.Grants[GrantID(testNamespace, 2)] = storage.Grant{ID: GrantID(testNamespace, 2), Version: 1}
			return a
		},
		"initial without reservation or grant": func(a AdmissionState, _ *State) AdmissionState {
			delete(a.Reservations, GrantID(testNamespace, 2))
			return a
		},
		"reservation beyond the store version": func(a AdmissionState, s *State) AdmissionState {
			r := a.Reservations[GrantID(testNamespace, 2)]
			r.Version = s.Version + 1
			a.Reservations[GrantID(testNamespace, 2)] = r
			return a
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := store
			a := corrupt(cloneAdmissions(valid), &s)
			if err := ValidateAdmissionState(a, s); !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("ValidateAdmissionState = %v", err)
			}
			txn := Txn{Sample: epoch.Add(3 * hour), Generation: 2}
			ref := issuance.AdmissionRef{Namespace: testNamespace, ID: "a/2"}
			checks := map[string]func() (any, error){
				"Allocate": func() (any, error) {
					d, _, c, err := Allocate(a, s, initial(1, epoch.Add(hour)), storage.AdmissionPolicy{}, txn)
					return []any{d, c}, err
				},
				"UpdateAdmissionStatus": func() (any, error) { d, c, err := UpdateAdmissionStatus(a, s, ref, txn); return []any{d, c}, err },
				"AddAdmitted": func() (any, error) {
					r, c, err := AddAdmitted(a, s, ref, []credential.Record{rec("new", "d5", "")}, storage.GrantWrite{}, "child-5", txn)
					return []any{r, c}, err
				},
				"PutAdmittedRefreshGrant": func() (any, error) {
					v, c, err := PutAdmittedRefreshGrant(a, s, issuance.AdmissionRef{Namespace: testNamespace, ID: "a/3"}, update("x", "d1"), txn)
					return []any{v, c}, err
				},
				"GetAdmission": func() (any, error) { o, err := GetAdmission(a, s, ref); return o, err },
				"LookupAddReceipt": func() (any, error) {
					r, ok, err := LookupAddReceipt(a, s, ref, "child-1")
					return []any{r, ok}, err
				},
			}
			zero := map[string]any{
				"Allocate": []any{Decision{}, AdmittedChange{}}, "UpdateAdmissionStatus": []any{Decision{}, AdmissionChange{}}, "AddAdmitted": []any{AddResult{}, AdmittedChange{}},
				"PutAdmittedRefreshGrant": []any{uint64(0), AdmittedChange{}}, "GetAdmission": Observation{}, "LookupAddReceipt": []any{storage.AddReceipt{}, false},
			}
			for decision, check := range checks {
				got, err := check()
				if !errors.Is(err, credential.ErrSchema) || !reflect.DeepEqual(got, zero[decision]) {
					t.Errorf("%s = %+v %v, want schema and no result", decision, got, err)
				}
			}
		})
	}
}
