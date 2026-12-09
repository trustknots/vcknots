package mem

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
)

var epoch = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

const hour = time.Hour

func at(t time.Time) func() time.Time { return func() time.Time { return t } }

func retryID(n byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)) }

func rec(raw string, dataset credential.DatasetID, bound string) credential.Record {
	return credential.Record{
		Schema: credential.RecordSchema, Raw: []byte(raw), Dataset: dataset, BoundKey: bound,
		Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}},
	}
}

// frozen copies everything a write may change.
type frozen struct {
	tables    tables
	admission repository.AdmissionState
}

func freeze(r *Repository) frozen {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := frozen{tables: r.clone()}
	if r.admission != nil {
		f.admission = cloneAdmissionState(*r.admission)
	}
	return f
}

func initial(t *testing.T, r *Repository, n byte, notAfter time.Time) storage.CreationRequest {
	t.Helper()
	namespace, err := r.namespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return storage.CreationRequest{Namespace: namespace, RetryID: retryID(n), NotAfter: notAfter, Kind: storage.AdmissionInitial}
}

func allocate(t *testing.T, r *Repository, request storage.CreationRequest, now time.Time) storage.Admission {
	t.Helper()
	decision, _, err := r.allocateAdmission(t.Context(), at(now), 0, request, storage.AdmissionPolicy{})
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	return decision.Result().Admission
}

// The zero value fixes its own namespace once, and separate repositories never share one.
func TestAdmissionNamespacePerRepository(t *testing.T) {
	var zero Repository
	ctx := t.Context()
	first, err := zero.namespace(ctx)
	if err != nil || issuance.ValidateNamespace(first) != nil {
		t.Fatalf("namespace = %q, %v", first, err)
	}
	if again := mustNamespace(t, &zero); again != first {
		t.Fatalf("namespace moved from %q to %q", first, again)
	}
	if other := mustNamespace(t, New()); other == first {
		t.Fatal("two repositories share a namespace")
	}
}

// One critical section writes the reservation's data version with the
// admission rows, an Add writes records, grant and receipt together, and a
// nil Store keeps the data version.
func TestAdmissionCommitsStoreAndAdmissionTogether(t *testing.T) {
	r := New()
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
	if r.version != 1 || r.admission.Allocator != 1 || r.admission.Reservations[admission.GrantID].Version != 1 {
		t.Fatalf("after allocation: version %d, admission %+v", r.version, r.admission)
	}
	grant := storage.GrantWrite{ID: admission.GrantID, KeyID: "dpop", Value: []byte("token")}
	result, err := r.addAdmitted(ctx, at(epoch.Add(time.Minute)), 0, admission.Ref, []credential.Record{rec("one", "d1", "h1")}, grant, "child-1")
	if err != nil || result.Outcome != repository.AddCommitted || result.GrantVersion == 0 {
		t.Fatalf("add = %+v, %v", result, err)
	}
	if len(r.records) != 1 || r.grants[admission.GrantID].Version != result.GrantVersion || len(r.admission.Reservations) != 0 {
		t.Fatalf("after add: records %d, grant %+v, reservations %+v", len(r.records), r.grants[admission.GrantID], r.admission.Reservations)
	}
	version := r.version
	if _, err := r.updateAdmissionStatus(ctx, at(epoch.Add(2*time.Minute)), 0, admission.Ref); err != nil {
		t.Fatal(err)
	}
	if r.version != version || !r.admission.HighTime.Equal(epoch.Add(2*time.Minute)) {
		t.Fatalf("a nil Store changed the data version or lost the time: %d != %d, %v", r.version, version, r.admission.HighTime)
	}
	records, err := r.List(ctx)
	if err != nil || len(records) != 1 {
		t.Fatalf("existing List = %d, %v", len(records), err)
	}
}

// A first expiry commits with its high time before the caller sees it: a
// lost reply, a creation retry and a rolled-back clock read the same result.
func TestAdmissionCommitsExpiryBeforeReturning(t *testing.T) {
	r := New()
	ctx := t.Context()
	request := initial(t, r, 1, epoch.Add(hour))
	admission := allocate(t, r, request, epoch)
	version := r.version
	if _, err := r.updateAdmissionStatus(ctx, at(admission.Deadline), 0, admission.Ref); err != nil {
		t.Fatal(err) // The reply is dropped: only the committed state answers below.
	}
	if observation, err := r.getAdmission(ctx, admission.Ref); err != nil || observation.Status != storage.AdmissionExpired {
		t.Fatalf("lookup = %+v, %v", observation, err)
	}
	retried, outcome, err := r.allocateAdmission(ctx, at(epoch), 0, request, storage.AdmissionPolicy{})
	if err != nil || outcome != repository.CreationIdentical || retried.Result().Status != storage.AdmissionExpired {
		t.Fatalf("creation retry = %+v, %v, %v", retried, outcome, err)
	}
	result, err := r.addAdmitted(ctx, at(epoch), 0, admission.Ref, []credential.Record{rec("one", "d1", "h1")}, storage.GrantWrite{}, "child-1")
	if err != nil || result.Outcome != repository.AddExpired {
		t.Fatalf("add with a rolled-back clock = %+v, %v", result, err)
	}
	if r.version != version || len(r.records) != 0 || !r.admission.HighTime.Equal(admission.Deadline) {
		t.Fatalf("expiry wrote data: version %d -> %d, records %d", version, r.version, len(r.records))
	}
}

// The committed Add receipt and refresh version answer an exact retry after
// other writes, and the receipt stays readable after its record is deleted.
func TestAdmissionReplaysReceiptsAfterOtherWrites(t *testing.T) {
	r := New()
	ctx := t.Context()
	now := at(epoch.Add(time.Minute))
	first := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
	grant := storage.GrantWrite{ID: first.GrantID, KeyID: "dpop", Value: []byte("token")}
	records := []credential.Record{rec("one", "d1", "h1")}
	committed, err := r.addAdmitted(ctx, now, 0, first.Ref, records, grant, "child-1")
	if err != nil {
		t.Fatal(err)
	}
	namespace := mustNamespace(t, r)
	refresh := allocate(t, r, storage.CreationRequest{Namespace: namespace, RetryID: retryID(2), NotAfter: epoch.Add(hour), Kind: storage.AdmissionRefresh, Dataset: "d1"}, epoch.Add(time.Minute))
	update := storage.GrantUpdate{ID: refresh.GrantID, Value: []byte("rotated"), Expect: refresh.GrantVersion, ExpectDatasets: refresh.GrantDatasets}
	version, err := r.putAdmittedRefreshGrant(ctx, now, 0, refresh.Ref, update)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Add(ctx, []credential.Record{rec("two", "d2", "")}, storage.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	replayed, err := r.addAdmitted(ctx, now, 0, first.Ref, records, grant, "child-1")
	if err != nil || replayed.Outcome != repository.AddReplayed || replayed.GrantVersion != committed.GrantVersion {
		t.Fatalf("add replay = %+v, %v", replayed, err)
	}
	if again, err := r.putAdmittedRefreshGrant(ctx, now, 0, refresh.Ref, update); err != nil || again != version {
		t.Fatalf("refresh replay = %d, %v (committed %d)", again, err, version)
	}
	stored, err := r.Get(ctx, repository.ID([]byte("one")))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(ctx, repository.ID([]byte("one")), stored.AddedVersion); err != nil {
		t.Fatal(err)
	}
	receipt, ok, err := r.lookupAddReceipt(ctx, first.Ref, "child-1")
	if err != nil || !ok || receipt.GrantVersion != committed.GrantVersion {
		t.Fatalf("receipt after delete = %+v, %v, %v", receipt, ok, err)
	}
}

// Every refusal, including a change that fails only after its store part was
// staged, leaves the repository as it was.
func TestAdmissionFailureLeavesStateUnchanged(t *testing.T) {
	r := New()
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
	before := freeze(r)
	inconsistent := func(a repository.AdmissionState, s repository.State, _ repository.Txn) (repository.AdmittedChange, error) {
		record := rec("one", "d1", "")
		record.Version, record.AddedVersion = s.Version+1, s.Version+1
		row := a.Admissions[admission.Ref.ID]
		row.Status = storage.AdmissionExpired // Expired before its deadline: no decision leaves this.
		return repository.AdmittedChange{
			Store:     &repository.Change{Records: map[credential.ID]*credential.Record{repository.ID(record.Raw): &record}, Version: s.Version + 1},
			Admission: repository.AdmissionChange{Admissions: map[string]*repository.AdmissionRow{admission.Ref.ID: &row}},
		}, nil
	}
	if err := r.transactAdmission(ctx, at(epoch), 0, inconsistent); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("inconsistent change = %v", err)
	}
	backwards := func(a repository.AdmissionState, s repository.State, _ repository.Txn) (repository.AdmittedChange, error) {
		return repository.AdmittedChange{Store: &repository.Change{Version: s.Version + 1}, Admission: repository.AdmissionChange{HighTime: epoch.Add(-time.Second)}}, nil
	}
	if err := r.transactAdmission(ctx, at(epoch), 0, backwards); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("backwards high time = %v", err)
	}
	if _, err := r.addAdmitted(ctx, at(epoch), 1, admission.Ref, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, "child-1"); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("stale writer = %v", err)
	}
	if _, err := r.addAdmitted(ctx, at(time.Time{}), 0, admission.Ref, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, "child-1"); !errors.Is(err, porterr.ErrUnavailable) {
		t.Fatalf("no clock = %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := r.updateAdmissionStatus(canceled, at(admission.Deadline), 0, admission.Ref); !errors.Is(err, porterr.ErrUnavailable) {
		t.Fatalf("canceled = %v", err)
	}
	if after := freeze(r); !reflect.DeepEqual(before, after) {
		t.Fatal("a refused decision changed the repository")
	}
}

// A damaged snapshot refuses every admission decision before it changes anything.
func TestAdmissionRefusesDamagedSnapshotUnchanged(t *testing.T) {
	for name, damage := range map[string]func(*Repository, storage.Admission){
		"one payload copy differs": func(r *Repository, _ storage.Admission) {
			for digest := range r.payloadB {
				r.payloadB[digest] = []byte("damaged")
			}
		},
		"row without memo": func(r *Repository, _ storage.Admission) { r.admission.Creations = nil },
		"high time behind an origin": func(r *Repository, _ storage.Admission) {
			r.admission.HighTime = epoch.Add(-time.Second)
		},
		"reservation beyond the data version": func(r *Repository, _ storage.Admission) { r.version = 0 },
		"allocator behind a row":              func(r *Repository, _ storage.Admission) { r.admission.Allocator = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			r := New()
			ctx := t.Context()
			admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
			if _, err := r.addAdmitted(ctx, at(epoch), 0, admission.Ref, []credential.Record{rec("one", "d2", "")}, storage.GrantWrite{}, "child-1"); err != nil {
				t.Fatal(err)
			}
			next := initial(t, r, 2, epoch.Add(hour))
			r.mu.Lock()
			damage(r, admission)
			r.mu.Unlock()
			before := freeze(r)
			if _, err := r.updateAdmissionStatus(ctx, at(admission.Deadline), 0, admission.Ref); !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("admit on a damaged snapshot = %v", err)
			}
			if _, _, err := r.allocateAdmission(ctx, at(epoch), 0, next, storage.AdmissionPolicy{}); !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("allocate on a damaged snapshot = %v", err)
			}
			if after := freeze(r); !reflect.DeepEqual(before, after) {
				t.Fatal("a damaged snapshot changed")
			}
		})
	}
}

// A writer paused inside the mutex holds every other writer out until it
// commits, so expiry, normal progress and existing writes are ordered by the
// commit, not by the clock.
func TestAdmissionSerializesPausedWriters(t *testing.T) {
	paused := func(sample time.Time) (func() time.Time, chan struct{}, chan struct{}) {
		inside, release := make(chan struct{}), make(chan struct{})
		return func() time.Time { close(inside); <-release; return sample }, inside, release
	}
	blocked := func(t *testing.T, done <-chan struct{}) {
		t.Helper()
		select {
		case <-done:
			t.Fatal("the second writer ran while the first was paused")
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Run("expiry first", func(t *testing.T) {
		r := New()
		ctx := t.Context()
		admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
		clock, inside, release := paused(admission.Deadline)
		expired := make(chan error, 1)
		go func() { _, err := r.updateAdmissionStatus(ctx, clock, 0, admission.Ref); expired <- err }()
		<-inside
		sampled := make(chan struct{})
		added := make(chan repository.AddResult, 1)
		go func() {
			result, err := r.addAdmitted(ctx, func() time.Time { close(sampled); return epoch }, 0, admission.Ref, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, "child-1")
			if err != nil {
				t.Error(err)
			}
			added <- result
		}()
		blocked(t, sampled)
		close(release)
		if err := <-expired; err != nil {
			t.Fatal(err)
		}
		if result := <-added; result.Outcome != repository.AddExpired || len(r.records) != 0 {
			t.Fatalf("add after a committed expiry = %+v, records %d", result, len(r.records))
		}
	})
	t.Run("progress first, then an existing delete and expiry", func(t *testing.T) {
		r := New()
		ctx := t.Context()
		admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
		grant := storage.GrantWrite{ID: admission.GrantID, KeyID: "dpop", Value: []byte("token")}
		clock, inside, release := paused(epoch.Add(time.Minute))
		added := make(chan error, 1)
		go func() {
			_, err := r.addAdmitted(ctx, clock, 0, admission.Ref, []credential.Record{rec("one", "d1", "h1")}, grant, "child-1")
			added <- err
		}()
		<-inside
		deleted := make(chan error, 1)
		go func() { deleted <- r.RetireCredential(ctx, repository.ID([]byte("one")), 2) }() // The Add assigns version 2.
		done := make(chan struct{})
		go func() {
			for len(deleted) == 0 {
				time.Sleep(time.Millisecond)
			}
			close(done)
		}()
		blocked(t, done)
		close(release)
		if err := <-added; err != nil {
			t.Fatal(err)
		}
		<-done
		if err := <-deleted; err != nil {
			t.Fatalf("existing retire after the admitted Add = %v", err)
		}
		decision, err := r.updateAdmissionStatus(ctx, at(admission.Deadline), 0, admission.Ref)
		if err != nil || decision.Result().Status != storage.AdmissionExpired {
			t.Fatalf("admit = %+v, %v", decision, err)
		}
		receipt, ok, err := r.lookupAddReceipt(ctx, admission.Ref, "child-1")
		if err != nil || !ok || receipt.GrantID != admission.GrantID {
			t.Fatalf("receipt after retire and expiry = %+v, %v, %v", receipt, ok, err)
		}
		if keys, err := r.ListPendingKeyDeletions(ctx); err != nil || len(keys) != 2 {
			t.Fatalf("retired keys = %v", keys)
		}
	})
}

// The writer generation is the stored one, so a captured generation that a
// later cutover replaced is refused, also for a grant-free import.
func TestAdmissionFencesWriterGeneration(t *testing.T) {
	r := New()
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
	r.admission.Generation = 2
	before := freeze(r)
	if _, err := r.updateAdmissionStatus(ctx, at(admission.Deadline), 0, admission.Ref); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("stale admit = %v", err)
	}
	if _, err := r.addAdmitted(ctx, at(epoch), 0, issuance.AdmissionRef{}, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, ""); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("stale import = %v", err)
	}
	if after := freeze(r); !reflect.DeepEqual(before, after) {
		t.Fatal("a stale writer changed the repository")
	}
	bind, err := r.ActivateWriter(ctx, admission.Ref.Namespace, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.addAdmitted(bind(ctx), at(epoch), 2, issuance.AdmissionRef{}, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, ""); err != nil {
		t.Fatalf("current import = %v", err)
	}
}

// A call canceled while another writer holds the mutex samples no clock and
// writes nothing once it gets the mutex; only a decision that began commits.
func TestAdmissionCanceledWhileWaitingWritesNothing(t *testing.T) {
	r := New()
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
	inside, release := make(chan struct{}), make(chan struct{})
	first := make(chan error, 1)
	go func() {
		_, err := r.updateAdmissionStatus(ctx, func() time.Time { close(inside); <-release; return epoch.Add(time.Minute) }, 0, admission.Ref)
		first <- err
	}()
	<-inside
	waiting, cancel := context.WithCancel(ctx)
	sampled := make(chan struct{}, 1)
	second := make(chan error, 1)
	go func() {
		_, err := r.updateAdmissionStatus(waiting, func() time.Time { sampled <- struct{}{}; return admission.Deadline }, 0, admission.Ref)
		second <- err
	}()
	time.Sleep(50 * time.Millisecond) // Let the second call block on the mutex.
	cancel()
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	before := freeze(r)
	if err := <-second; !errors.Is(err, porterr.ErrUnavailable) {
		t.Fatalf("canceled while waiting = %v", err)
	}
	if len(sampled) != 0 {
		t.Fatal("a canceled call sampled the clock")
	}
	if after := freeze(r); !reflect.DeepEqual(before, after) || r.admission.Admissions[admission.Ref.ID].Status != storage.AdmissionActive {
		t.Fatal("a canceled call changed the repository")
	}
	if !r.admission.HighTime.Equal(epoch.Add(time.Minute)) {
		t.Fatalf("the begun decision did not commit: %v", r.admission.HighTime)
	}
}

// lossy returns changes whose rows disagree with the keys or namespace they
// are stored under. No decision makes them; both adapters must refuse them the
// same way instead of letting the stored form repair them.
func lossy(admission storage.Admission) map[string]func(repository.AdmissionState, repository.State, repository.Txn) (repository.AdmittedChange, error) {
	foreign := string(bytes.Repeat([]byte("0"), 32))
	row := func(edit func(*repository.AdmissionRow)) func(repository.AdmissionState, repository.State, repository.Txn) (repository.AdmittedChange, error) {
		return func(a repository.AdmissionState, _ repository.State, _ repository.Txn) (repository.AdmittedChange, error) {
			changed := cloneTestRow(a.Admissions[admission.Ref.ID])
			edit(&changed)
			return repository.AdmittedChange{Admission: repository.AdmissionChange{Admissions: map[string]*repository.AdmissionRow{admission.Ref.ID: &changed}}}, nil
		}
	}
	memo := func(key string, edit func(*repository.CreationMemo)) func(repository.AdmissionState, repository.State, repository.Txn) (repository.AdmittedChange, error) {
		return func(a repository.AdmissionState, _ repository.State, _ repository.Txn) (repository.AdmittedChange, error) {
			var changed repository.CreationMemo
			for _, m := range a.Creations {
				changed = m
			}
			edit(&changed)
			return repository.AdmittedChange{Admission: repository.AdmissionChange{Creations: map[string]*repository.CreationMemo{key: &changed}}}, nil
		}
	}
	return map[string]func(repository.AdmissionState, repository.State, repository.Txn) (repository.AdmittedChange, error){
		"row in a foreign namespace": row(func(r *repository.AdmissionRow) { r.Admission.Ref.Namespace = foreign }),
		"row under another ID":       row(func(r *repository.AdmissionRow) { r.Admission.Ref.ID = "a/7" }),
		"receipt for another child": row(func(r *repository.AdmissionRow) {
			receipt := r.Adds["child-1"]
			receipt.Issuance = "child-2"
			r.Adds["child-1"] = receipt
		}),
		"memo in a foreign namespace": memo(retryID(1), func(m *repository.CreationMemo) { m.Request.Namespace = foreign }),
		"memo under another RetryID":  memo(retryID(9), func(*repository.CreationMemo) {}),
	}
}

func cloneTestRow(row repository.AdmissionRow) repository.AdmissionRow {
	clone := row
	clone.Adds = make(map[issuance.ID]storage.AddReceipt, len(row.Adds))
	for id, receipt := range row.Adds {
		clone.Adds[id] = receipt
	}
	return clone
}

func TestAdmissionRefusesRowsItCannotStoreExactly(t *testing.T) {
	for name, decide := range lossy(storage.Admission{Ref: issuance.AdmissionRef{ID: "a/1"}}) {
		t.Run(name, func(t *testing.T) {
			r := New()
			ctx := t.Context()
			admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
			if _, err := r.addAdmitted(ctx, at(epoch), 0, admission.Ref, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, "child-1"); err != nil {
				t.Fatal(err)
			}
			before := freeze(r)
			if err := r.transactAdmission(ctx, at(epoch), 0, decide); !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("lossy change = %v", err)
			}
			if after := freeze(r); !reflect.DeepEqual(before, after) {
				t.Fatal("a refused change altered the repository")
			}
		})
	}
}

func mustNamespace(t *testing.T, r *Repository) string {
	t.Helper()
	namespace, err := r.namespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return namespace
}

// lateCancel reports cancellation from its nth Err call on, so a test can
// cancel at an exact check inside the adapter.
type lateCancel struct {
	context.Context
	calls, from int
}

func (c *lateCancel) Err() error {
	c.calls++
	if c.calls >= c.from {
		return context.Canceled
	}
	return nil
}

// A call canceled after its snapshot was read, but before its clock sample,
// decides and writes nothing.
func TestAdmissionCanceledBeforeClockWritesNothing(t *testing.T) {
	r := New()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
	before := freeze(r)
	ctx := &lateCancel{Context: t.Context(), from: 3} // Before the mutex, inside it, before the clock.
	sampled := false
	if _, err := r.updateAdmissionStatus(ctx, func() time.Time { sampled = true; return admission.Deadline }, 0, admission.Ref); !errors.Is(err, porterr.ErrUnavailable) {
		t.Fatalf("canceled before the clock = %v", err)
	}
	if sampled || ctx.calls != 3 || !reflect.DeepEqual(before, freeze(r)) {
		t.Fatalf("sampled %t after %d checks, or the repository changed", sampled, ctx.calls)
	}
}

// targetScript is one admission's two targets carried through every target
// route, with the facts each step needs.
type targetScript struct {
	ref    issuance.AdmissionRef
	plan   []repository.Target
	c1, c2 issuance.Record
	grant  storage.GrantWrite
	issued credential.Record
}

func newTargetScript(t *testing.T, admission storage.Admission) targetScript {
	t.Helper()
	policy := credential.Policy{}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	target := repository.Target{Issuer: "https://issuer.example", Configuration: "pid", Kind: repository.SelectorIdentifier, Selector: "one", Format: "dc+sd-jwt", PolicyDigest: digest}
	second := target
	second.Selector = "two"
	begin := func(id issuance.ID) issuance.Record {
		child, err := issuance.Begin(id, target.Issuer, nil, policy)
		if err != nil {
			t.Fatal(err)
		}
		return child.Record()
	}
	c1 := begin("child-1")
	child, err := issuance.Restore(c1)
	if err != nil {
		t.Fatal(err)
	}
	issued := rec("issued-1", child.Dataset(target.Selector), "")
	issued.PolicyDigest, issued.Format = digest, target.Format
	issued.Issuance = credential.IssuanceSnapshot{CredentialIssuer: target.Issuer, ConfigurationID: target.Configuration}
	return targetScript{
		ref: admission.Ref, plan: []repository.Target{target, second}, c1: c1, c2: begin("child-2"),
		grant: storage.GrantWrite{ID: admission.GrantID, KeyID: "dpop", Value: []byte("token")}, issued: issued,
	}
}

// end is the End request that settles child-1 after its batch was added.
func (sc targetScript) end() storage.IssuanceEndRequest {
	record := sc.c1
	record.Issued = []issuance.IssuedCredential{{ID: repository.ID(sc.issued.Raw), PolicyDigest: sc.issued.PolicyDigest}}
	record.CredentialIdentifier = sc.plan[0].Selector
	return storage.IssuanceEndRequest{Record: record, Mode: issuance.EndModeReconcile}
}

// snapshotState reads both states under the mutex.
func snapshotState(t *testing.T, r *Repository) (repository.State, repository.AdmissionState) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	s, err := r.state()
	if err != nil {
		t.Fatal(err)
	}
	a, err := r.admissionState()
	if err != nil {
		t.Fatal(err)
	}
	return s, a
}

// Each target route commits exactly the change the pure decision makes from
// the state it read, and returns the decision's own answer.
func TestTargetRoutesCommitTheDecision(t *testing.T) {
	r := New()
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
	sc := newTargetScript(t, admission)
	one := repository.TargetAt{Child: "child-1"}
	received := repository.TargetOutcome{Kind: repository.OutcomeReceived, Response: storage.ReceivedResponse{
		Admission: sc.ref, Child: "child-1", Attempt: 1, Dispatch: "send-1", Credentials: []credential.ID{repository.ID(sc.issued.Raw)},
	}.Digest()}
	steps := []struct {
		name   string
		now    time.Time
		route  func() (any, error)
		decide func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error)
	}{
		{"resolve", epoch, func() (any, error) {
			return r.reserveTarget(ctx, at(epoch), 0, repository.TargetRequest{Ref: sc.ref, FlowID: "flow", Entry: repository.EntryRequest, Plan: sc.plan, Candidate: &sc.c1})
		}, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error) {
			resolution, change, err := repository.ReserveTarget(a, s, repository.TargetRequest{Ref: sc.ref, FlowID: "flow", Entry: repository.EntryRequest, Plan: sc.plan, Candidate: &sc.c1}, txn)
			return resolution, repository.AdmittedChange{Admission: change}, err
		}},
		{"claim", epoch.Add(time.Second), func() (any, error) {
			outcome, slot, err := r.claimTargetDispatch(ctx, at(epoch.Add(time.Second)), 0, sc.ref, one, 0, repository.OperationRequest, "send-1")
			return [2]any{outcome, slot}, err
		}, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error) {
			outcome, slot, change, err := repository.ClaimTargetDispatch(a, s, sc.ref, one, 0, repository.OperationRequest, "send-1", txn)
			return [2]any{outcome, slot}, repository.AdmittedChange{Admission: change}, err
		}},
		{"record", time.Time{}, func() (any, error) {
			return r.recordTargetOutcome(ctx, 0, sc.ref, one, 1, "send-1", received)
		}, func(a repository.AdmissionState, s repository.State, _ repository.Txn) (any, repository.AdmittedChange, error) {
			slot, change, err := repository.RecordTargetOutcome(a, s, sc.ref, one, 1, "send-1", received, 0)
			return slot, repository.AdmittedChange{Admission: change}, err
		}},
		{"add", epoch.Add(2 * time.Second), func() (any, error) {
			return r.addAdmitted(ctx, at(epoch.Add(2*time.Second)), 0, sc.ref, []credential.Record{sc.issued}, sc.grant, "child-1")
		}, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error) {
			result, change, err := repository.AddAdmitted(a, s, sc.ref, []credential.Record{sc.issued}, sc.grant, "child-1", txn)
			return result, change, err
		}},
		{"advance without End", epoch.Add(3 * time.Second), func() (any, error) {
			return r.advanceTarget(ctx, at(epoch.Add(3*time.Second)), 0, sc.ref, one, &sc.c2)
		}, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error) {
			resolution, change, err := repository.AdvanceTarget(a, s, sc.ref, one, &sc.c2, txn)
			return resolution, repository.AdmittedChange{Admission: change}, err
		}},
		{"end", epoch.Add(4 * time.Second), func() (any, error) {
			return nil, r.transactAdmission(ctx, at(epoch.Add(4*time.Second)), 0, endDecision(sc.end()))
		}, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error) {
			change, err := endDecision(sc.end())(a, s, txn)
			return nil, change, err
		}},
		{"advance", epoch.Add(5 * time.Second), func() (any, error) {
			return r.advanceTarget(ctx, at(epoch.Add(5*time.Second)), 0, sc.ref, one, &sc.c2)
		}, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error) {
			resolution, change, err := repository.AdvanceTarget(a, s, sc.ref, one, &sc.c2, txn)
			return resolution, repository.AdmittedChange{Admission: change}, err
		}},
		{"stale resolve", epoch.Add(6 * time.Second), func() (any, error) {
			return r.reserveTarget(ctx, at(epoch.Add(6*time.Second)), 0, repository.TargetRequest{Ref: sc.ref, FlowID: "flow", Entry: repository.EntryDeferred, Observed: one})
		}, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error) {
			resolution, change, err := repository.ReserveTarget(a, s, repository.TargetRequest{Ref: sc.ref, FlowID: "flow", Entry: repository.EntryDeferred, Observed: one}, txn)
			return resolution, repository.AdmittedChange{Admission: change}, err
		}},
	}
	for _, step := range steps {
		s, a := snapshotState(t, r)
		want, change, err := step.decide(a, s, repository.Txn{Sample: step.now})
		if err != nil {
			t.Fatalf("%s: decision: %v", step.name, err)
		}
		admitted, err := applyAdmission(a, change.Admission)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		got, err := step.route()
		if err != nil || !reflect.DeepEqual(got, want) && got != nil {
			t.Fatalf("%s: route = %+v, %v; decision %+v", step.name, got, err, want)
		}
		_, after := snapshotState(t, r)
		if !reflect.DeepEqual(after, admitted) {
			t.Fatalf("%s: committed %+v\nwant %+v", step.name, after, admitted)
		}
	}
	_, a := snapshotState(t, r)
	progress := a.Admissions[sc.ref.ID].Targets
	if progress.Position() != 1 || progress.Slots[1].Child.ID != "child-2" || progress.Slots[0].Outcome != issuance.StateCompleted {
		t.Fatalf("final progress = %+v", progress)
	}
}

// endDecision writes an End through the admission transaction, as the
// existing End path decides it, so the target routes can read it.
func endDecision(request storage.IssuanceEndRequest) func(repository.AdmissionState, repository.State, repository.Txn) (repository.AdmittedChange, error) {
	return func(_ repository.AdmissionState, s repository.State, _ repository.Txn) (repository.AdmittedChange, error) {
		change, _, err := repository.PutIssuanceEnd(s, request)
		return repository.AdmittedChange{Store: &change}, err
	}
}

// Recording an attributed answer reads no clock. A decision that may start
// something holds without a sample and writes nothing, expiry included.
func TestTargetRoutesWithoutAClock(t *testing.T) {
	r := New()
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
	sc := newTargetScript(t, admission)
	one := repository.TargetAt{Child: "child-1"}
	if _, err := r.reserveTarget(ctx, at(epoch), 0, repository.TargetRequest{Ref: sc.ref, FlowID: "flow", Entry: repository.EntryRequest, Plan: sc.plan, Candidate: &sc.c1}); err != nil {
		t.Fatal(err)
	}
	if outcome, _, err := r.claimTargetDispatch(ctx, at(epoch), 0, sc.ref, one, 0, repository.OperationRequest, "send-1"); err != nil || outcome != repository.ClaimGranted {
		t.Fatalf("claim = %d, %v", outcome, err)
	}
	slot, err := r.recordTargetOutcome(ctx, 0, sc.ref, one, 1, "send-1", repository.TargetOutcome{Kind: repository.OutcomeReceived, Response: [32]byte{1}})
	if err != nil || slot.Phase != repository.TargetReceived {
		t.Fatalf("record without a clock = %+v, %v", slot, err)
	}
	if _, err := r.recordTargetOutcome(ctx, 1, sc.ref, one, 1, "send-1", repository.TargetOutcome{Kind: repository.OutcomeReceived, Response: [32]byte{1}}); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("record from a stale writer = %v", err)
	}
	before := freeze(r)
	none := func() time.Time { return time.Time{} }
	if _, err := r.reserveTarget(ctx, none, 0, repository.TargetRequest{Ref: sc.ref, FlowID: "flow", Entry: repository.EntryRequest}); repository.Failure(err) != repository.DispositionHold {
		t.Fatalf("resolve without a clock = %v", err)
	}
	if _, err := r.advanceTarget(ctx, none, 0, sc.ref, one, &sc.c2); repository.Failure(err) != repository.DispositionHold {
		t.Fatalf("advance without a clock = %v", err)
	}
	if !reflect.DeepEqual(freeze(r), before) {
		t.Fatal("a decision without a clock wrote")
	}
}

// The repository keeps its own copies: changing a candidate after it was
// reserved, or a returned slot or resolution, changes nothing stored.
func TestTargetRoutesOwnTheirValues(t *testing.T) {
	r := New()
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch)
	sc := newTargetScript(t, admission)
	sc.c1.Types = []string{"urn:pid"}
	sc.plan[0].Types = []string{"urn:pid"}
	resolution, err := r.reserveTarget(ctx, at(epoch), 0, repository.TargetRequest{Ref: sc.ref, FlowID: "flow", Entry: repository.EntryRequest, Plan: sc.plan, Candidate: &sc.c1})
	if err != nil {
		t.Fatal(err)
	}
	before := freeze(r)
	sc.c1.Types[0], sc.plan[0].Types[0] = "changed", "changed"
	resolution.Slot.Child.Types[0], resolution.Plan[0].Types[0] = "changed", "changed"
	_, slot, err := r.claimTargetDispatch(ctx, at(epoch), 0, sc.ref, repository.TargetAt{Child: "child-1"}, 0, repository.OperationRequest, "send-1")
	if err != nil {
		t.Fatal(err)
	}
	if slot.Child.Types[0] != "urn:pid" {
		t.Fatalf("a caller's change reached the store: %v", slot.Child.Types)
	}
	after := freeze(r)
	slot.Child.Types[0] = "changed"
	if !reflect.DeepEqual(after, freeze(r)) {
		t.Fatal("a returned slot aliases the store")
	}
	if reflect.DeepEqual(before, after) {
		t.Fatal("the claim did not commit")
	}
}
