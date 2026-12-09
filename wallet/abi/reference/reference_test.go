//go:build vcknots_admission_candidate && !wasip1

package reference

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// open opens a reference from config, returning its handle and the open
// refusal.
func open(t *testing.T, table *Table, config map[string]any) (uint64, error) {
	t.Helper()
	input, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	request, err := abi.Marshal(abi.Request{Input: input})
	if err != nil {
		t.Fatal(err)
	}
	data, err := table.Call(t.Context(), 0, "reference.open", request)
	if err != nil {
		t.Fatal(err)
	}
	var response abi.Response
	if err := abi.Unmarshal(data, &response); err != nil {
		t.Fatal(err)
	}
	if response.Error != nil {
		return 0, response.Error
	}
	var handle referenceHandle
	if err := abi.Unmarshal(response.Output, &handle); err != nil {
		t.Fatal(err)
	}
	return handle.Reference, nil
}

func mustOpen(t *testing.T, table *Table, config map[string]any) uint64 {
	t.Helper()
	ref, err := open(t, table, config)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func release(t *testing.T, table *Table, ref uint64) error {
	t.Helper()
	return call(t, table, ref, "reference.release", struct{}{})
}

// releaseAtCleanup releases ref when the test ends unless the test did.
func releaseAtCleanup(t *testing.T, table *Table, ref uint64) {
	t.Cleanup(func() {
		if err := callIn(context.WithoutCancel(t.Context()), t, table, ref, "reference.release", struct{}{}); err != nil && !errors.Is(err, abi.ErrReference) {
			t.Error(err)
		}
	})
}

// port is the Repository port a host registers for a Wallet: it forwards
// every call to the reference.
func port(table *Table, ref uint64) abi.HostFunc {
	return func(ctx context.Context, method string, data []byte) ([]byte, error) {
		return table.Call(ctx, ref, method, data)
	}
}

func store(kind, path string, create bool) map[string]any {
	s := map[string]any{"kind": kind}
	if path != "" {
		s["path"] = path
	}
	if create {
		s["create"] = true
	}
	return s
}

func config(version int, s map[string]any) map[string]any {
	return map[string]any{"repository_version": version, "store": s, "writer_generation": 0, "clock": map[string]any{"kind": "host"}}
}

func call(t *testing.T, table *Table, ref uint64, method string, input any) error {
	t.Helper()
	return callIn(t.Context(), t, table, ref, method, input)
}

func callIn(ctx context.Context, t *testing.T, table *Table, ref uint64, method string, input any) error {
	t.Helper()
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	request, err := abi.Marshal(abi.Request{Input: data})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := table.Call(ctx, ref, method, request)
	if err != nil {
		t.Fatal(err)
	}
	var response abi.Response
	if err := abi.Unmarshal(answer, &response); err != nil {
		t.Fatal(err)
	}
	if response.Error != nil {
		return response.Error
	}
	return nil
}

func TestReferenceKeepsTheRepositoryContract(t *testing.T) {
	for name, s := range map[string]func(t *testing.T) map[string]any{
		"memory": func(*testing.T) map[string]any { return store("memory", "", false) },
		"bolt":   func(t *testing.T) map[string]any { return store("bolt", filepath.Join(t.TempDir(), "wallet.db"), true) },
	} {
		t.Run(name, func(t *testing.T) {
			table := NewTable(nil)
			ref := mustOpen(t, table, config(abi.RepositoryWireVersion, s(t)))
			releaseAtCleanup(t, table, ref)
			repotest.TestRepository(t, abi.NewRepository(port(table, ref)))
		})
	}
}

func TestReferenceKeepsTheAdmissionContract(t *testing.T) {
	for name, s := range map[string]func(t *testing.T) map[string]any{
		"memory": func(*testing.T) map[string]any { return store("memory", "", false) },
		"bolt":   func(t *testing.T) map[string]any { return store("bolt", filepath.Join(t.TempDir(), "wallet.db"), true) },
	} {
		t.Run(name, func(t *testing.T) {
			repotest.TestAdmission(t, func(t *testing.T, clock func() time.Time) storage.AdmissionRepository {
				table := NewTable(clock)
				ref := mustOpen(t, table, config(abi.CandidateRevision, s(t)))
				releaseAtCleanup(t, table, ref)
				proxy, err := abi.NewCandidateRepository(port(table, ref))
				if err != nil {
					t.Fatal(err)
				}
				return proxy
			})
		})
	}
}

// A bolt reference keeps an admitted write across release and reopen, so a
// host process restart finds the record, its receipt and the admission.
func TestReferenceReopensAdmittedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.db")
	now := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	table := NewTable(clock)
	ref := mustOpen(t, table, config(abi.CandidateRevision, store("bolt", path, true)))
	proxy, err := abi.NewCandidateRepository(port(table, ref))
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := proxy.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	request := storage.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), Kind: storage.AdmissionInitial, NotAfter: now.Add(time.Hour)}
	allocated, err := proxy.AllocateAdmission(t.Context(), request, storage.AdmissionPolicy{Lifetime: 2 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	record := repotest.Record(t, "reopened")
	if _, err := proxy.AddAdmitted(t.Context(), allocated.Admission.Ref, []credential.Record{record}, storage.GrantWrite{}, "child-1"); err != nil {
		t.Fatal(err)
	}
	if err := release(t, table, ref); err != nil {
		t.Fatal(err)
	}
	ref = mustOpen(t, table, config(abi.CandidateRevision, store("bolt", path, false)))
	releaseAtCleanup(t, table, ref)
	again, err := abi.NewCandidateRepository(port(table, ref))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := again.AdmissionNamespace(t.Context()); err != nil || got != namespace {
		t.Fatalf("namespace = %q, %v; want %q", got, err, namespace)
	}
	if observed, err := again.GetAdmission(t.Context(), allocated.Admission.Ref); err != nil || observed.Admission.Ref != allocated.Admission.Ref {
		t.Fatalf("admission = %+v, %v", observed, err)
	}
	if _, err := again.Get(t.Context(), repotest.ID(record)); err != nil {
		t.Fatal(err)
	}
}

// A host chooses every part of a reference; a choice the reference does not
// offer is refused before any store is opened.
func TestReferenceRefusesWhatItDoesNotOffer(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.db")
	table := NewTable(nil)
	ref := mustOpen(t, table, config(abi.RepositoryWireVersion, store("bolt", existing, true)))
	if err := release(t, table, ref); err != nil {
		t.Fatal(err)
	}
	fenced := config(abi.RepositoryWireVersion, store("memory", "", false))
	fenced["writer_generation"] = 3
	unknown := config(abi.RepositoryWireVersion, store("memory", "", false))
	unknown["extra"] = true
	clock := func(c map[string]any) map[string]any {
		out := config(abi.RepositoryWireVersion, store("memory", "", false))
		out["clock"] = c
		return out
	}
	for name, c := range map[string]map[string]any{
		"a fenced writer":                 fenced,
		"an unknown revision":             config(abi.RepositoryWireVersion+1, store("memory", "", false)),
		"an unknown store":                config(abi.RepositoryWireVersion, store("sql", "", false)),
		"a memory store with a path":      config(abi.RepositoryWireVersion, store("memory", existing, false)),
		"a bolt store without a path":     config(abi.RepositoryWireVersion, store("bolt", "", false)),
		"creating an existing file":       config(abi.RepositoryWireVersion, store("bolt", existing, true)),
		"opening a missing file":          config(abi.RepositoryWireVersion, store("bolt", filepath.Join(dir, "missing.db"), false)),
		"a candidate on an ordinary file": config(abi.CandidateRevision, store("bolt", existing, false)),
		"an unknown member":               unknown,
		"an unknown clock":                clock(map[string]any{"kind": "remote"}),
		"a host clock with an instant":    clock(map[string]any{"kind": "host", "now": "2026-12-08T09:00:00Z"}),
		"a fixture clock without one":     clock(map[string]any{"kind": "fixture"}),
		"a fixture clock off UTC":         clock(map[string]any{"kind": "fixture", "now": "2026-12-08T09:00:00+09:00"}),
	} {
		t.Run(name, func(t *testing.T) {
			if ref, err := open(t, table, c); err == nil {
				t.Fatalf("opened %d", ref)
			}
		})
	}
	if _, err := open(t, table, config(abi.RepositoryWireVersion, store("bolt", filepath.Join(dir, "missing.db"), false))); err == nil {
		t.Fatal("opened a missing file")
	}
}

// Release waits for the calls in flight, then refuses every later call and
// a second release.
func TestReferenceReleaseEndsItsCalls(t *testing.T) {
	entered, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	blocking := false
	clock := func() time.Time {
		if blocking {
			once.Do(func() { close(entered); <-proceed })
		}
		return time.Now()
	}
	table := NewTable(clock)
	ref := mustOpen(t, table, config(abi.CandidateRevision, store("memory", "", false)))
	proxy, err := abi.NewCandidateRepository(port(table, ref))
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := proxy.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := call(t, table, ref, "reference.release", map[string]any{"now": 1}); err == nil {
		t.Fatal("release took an input")
	}
	if _, err := proxy.AdmissionNamespace(t.Context()); err != nil {
		t.Fatalf("a refused release freed the reference: %v", err)
	}
	request := storage.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), Kind: storage.AdmissionInitial, NotAfter: time.Now().Add(time.Hour)}
	blocking = true
	var wg sync.WaitGroup
	var callErr error
	wg.Go(func() {
		_, callErr = proxy.AllocateAdmission(context.Background(), request, storage.AdmissionPolicy{Lifetime: 2 * time.Hour})
	})
	<-entered
	released := make(chan error, 1)
	go func() { released <- release(t, table, ref) }()
	select {
	case err := <-released:
		t.Fatalf("release returned during a call: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(proceed)
	wg.Wait()
	if callErr != nil {
		t.Fatalf("the call in flight = %v", callErr)
	}
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	if _, err := proxy.AdmissionNamespace(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("a call after release = %v", err)
	}
	if err := release(t, table, ref); !errors.Is(err, abi.ErrReference) {
		t.Fatalf("a second release = %v", err)
	}
}

// A fixture clock moves only by reference.set_clock, forward or back, and a
// reference on the host clock refuses to be moved.
func TestReferenceFixtureClock(t *testing.T) {
	start := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	table := NewTable(func() time.Time { t.Fatal("a fixture reference read the host clock"); return time.Time{} })
	c := config(abi.CandidateRevision, store("memory", "", false))
	c["clock"] = map[string]any{"kind": "fixture", "now": start.Format(time.RFC3339Nano)}
	ref := mustOpen(t, table, c)
	releaseAtCleanup(t, table, ref)
	proxy, err := abi.NewCandidateRepository(port(table, ref))
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := proxy.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	request := storage.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), Kind: storage.AdmissionInitial, NotAfter: start.Add(time.Hour)}
	allocated, err := proxy.AllocateAdmission(t.Context(), request, storage.AdmissionPolicy{Lifetime: 2 * time.Hour})
	if err != nil || !allocated.Admission.Origin.Equal(start) {
		t.Fatalf("allocate = %+v, %v", allocated, err)
	}
	if err := call(t, table, ref, "reference.set_clock", map[string]any{"now": allocated.Admission.Deadline.Format(time.RFC3339Nano)}); err != nil {
		t.Fatal(err)
	}
	if result, err := proxy.UpdateAdmissionStatus(t.Context(), allocated.Admission.Ref); err != nil || result.Status != storage.AdmissionExpired {
		t.Fatalf("admit at the deadline = %+v, %v", result, err)
	}
	if err := call(t, table, ref, "reference.set_clock", map[string]any{"now": start.Format(time.RFC3339Nano)}); err != nil {
		t.Fatal(err)
	}
	if result, err := proxy.UpdateAdmissionStatus(t.Context(), allocated.Admission.Ref); err != nil || result.Status != storage.AdmissionExpired {
		t.Fatalf("admit after the clock went back = %+v, %v", result, err)
	}
	if err := call(t, table, ref, "reference.set_clock", map[string]any{"now": "2026-12-08T09:00:00+09:00"}); err == nil {
		t.Fatal("set_clock took an instant off UTC")
	}
	host := NewTable(nil)
	other := mustOpen(t, host, config(abi.CandidateRevision, store("memory", "", false)))
	releaseAtCleanup(t, host, other)
	if err := call(t, host, other, "reference.set_clock", map[string]any{"now": start.Format(time.RFC3339Nano)}); err == nil {
		t.Fatal("set_clock moved the host clock")
	}
}

// A canceled caller stops a call before its effect, and the refusal names
// the cancellation; the handle stays open.
func TestReferenceStopsForACanceledCaller(t *testing.T) {
	table := NewTable(nil)
	ref := mustOpen(t, table, config(abi.RepositoryWireVersion, store("memory", "", false)))
	releaseAtCleanup(t, table, ref)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	err := callIn(canceled, t, table, ref, "reference.release", struct{}{})
	var refusal *abi.Error
	if !errors.As(err, &refusal) || !slices.Equal(refusal.Codes, []string{"unavailable", "call_cancelled"}) {
		t.Fatalf("a canceled release = %v", err)
	}
	if _, err := abi.NewRepository(port(table, ref)).List(t.Context()); err != nil {
		t.Fatalf("the reference after a canceled release = %v", err)
	}
}

// A call that stops while it waits (an open on a held file lock, a release
// on the calls in flight, a call or set_clock behind a release) or inside
// the store's decision is refused with its stop and has no effect.
func TestReferenceStopsAfterItsWait(t *testing.T) {
	start := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	table := NewTable(nil)

	// An open canceled while it waits for a held file lock is refused with
	// the cancellation and keeps nothing open.
	t.Run("open", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "wallet.db")
		holder := mustOpen(t, table, config(abi.RepositoryWireVersion, store("bolt", path, true)))
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(10*time.Millisecond, cancel)
		refusedWith(t, callIn(ctx, t, table, 0, "reference.open", config(abi.RepositoryWireVersion, store("bolt", path, false))), "unavailable", "call_cancelled")
		if err := release(t, table, holder); err != nil {
			t.Fatal(err)
		}
		ref := mustOpen(t, table, config(abi.RepositoryWireVersion, store("bolt", path, false)))
		releaseAtCleanup(t, table, ref)
	})

	// A store that gives up on a held file lock while its caller's deadline
	// passes names the deadline as the cause.
	t.Run("open whose store gives up", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "wallet.db")
		holder := mustOpen(t, table, config(abi.RepositoryWireVersion, store("bolt", path, true)))
		releaseAtCleanup(t, table, holder)
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
		defer cancel()
		refusedWith(t, callIn(ctx, t, table, 0, "reference.open", config(abi.RepositoryWireVersion, store("bolt", path, false))), "unavailable", "deadline_exceeded")
	})

	c := config(abi.CandidateRevision, store("memory", "", false))
	c["clock"] = map[string]any{"kind": "fixture", "now": start.Format(time.RFC3339Nano)}
	ref := mustOpen(t, table, c)
	releaseAtCleanup(t, table, ref)
	o := observe(t, table, ref)
	proxy, err := abi.NewCandidateRepository(port(table, ref))
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := proxy.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// behindRelease runs method on ref behind a release waiting for a held
	// call, cancels it once it waits, then lets the release stop and the
	// held call end. It returns the refusal of method.
	behindRelease := func(t *testing.T, method string, input any) error {
		t.Helper()
		held, heldDone := hold(t, t.Context(), table, ref, abi.CandidateRevision)
		releaseCtx, stopRelease := context.WithCancel(t.Context())
		defer stopRelease()
		released := releaseQueued(t, releaseCtx, table, o, ref)
		ctx, cancel := context.WithCancel(t.Context())
		w := waitingOn(ctx)
		done := startAt(w, table, ref, abi.CandidateRevision, method, input)
		<-w.reached
		cancel()
		err := within(t, done, method)
		stopRelease()
		refusedWith(t, within(t, released, "the release"), "unavailable", "call_cancelled")
		held.let()
		if err := within(t, heldDone, "the held call"); err != nil {
			t.Fatal(err)
		}
		return err
	}

	t.Run("release", func(t *testing.T) {
		held, heldDone := hold(t, t.Context(), table, ref, abi.CandidateRevision)
		ctx, cancel := context.WithCancel(t.Context())
		released := releaseQueued(t, ctx, table, o, ref)
		cancel()
		refusedWith(t, within(t, released, "the release"), "unavailable", "call_cancelled")
		held.let()
		if err := within(t, heldDone, "the held call"); err != nil {
			t.Fatal(err)
		}
		if got, err := proxy.AdmissionNamespace(t.Context()); err != nil || got != namespace {
			t.Fatalf("the reference after a stopped release = %q, %v", got, err)
		}
	})
	t.Run("set_clock", func(t *testing.T) {
		refusedWith(t, behindRelease(t, "reference.set_clock", map[string]any{"now": start.Add(time.Hour).Format(time.RFC3339Nano)}), "unavailable", "call_cancelled")
		request := storage.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), Kind: storage.AdmissionInitial, NotAfter: start.Add(time.Hour)}
		allocated, err := proxy.AllocateAdmission(t.Context(), request, storage.AdmissionPolicy{Lifetime: 2 * time.Hour})
		if err != nil || !allocated.Admission.Origin.Equal(start) {
			t.Fatalf("allocation after a stopped set_clock = %+v, %v", allocated, err)
		}
	})
	t.Run("a Repository call", func(t *testing.T) {
		input := map[string]any{"issuance_id": "", "records": []credential.Record{repotest.Record(t, "late")}, "grant": storage.GrantWrite{}}
		refusedWith(t, behindRelease(t, "repository.add", input), "unavailable", "call_cancelled")
		if stored, err := proxy.List(t.Context()); err != nil || len(stored) != 0 {
			t.Fatalf("the stopped call stored %d records, %v", len(stored), err)
		}
	})
	// A stop the store finds inside its decision still answers one
	// Repository response, not a transport error.
	t.Run("a stop inside the decision", func(t *testing.T) {
		input, err := abi.Marshal(map[string]any{"request": map[string]any{"namespace": namespace, "retry_id": repotest.RetryID(2), "not_after": start.Add(time.Hour).Format(time.RFC3339Nano), "kind": "initial", "dataset": ""}, "policy": map[string]any{"lifetime": int64(2 * time.Hour)}, "generation": 0})
		if err != nil {
			t.Fatal(err)
		}
		data, err := abi.Marshal(abi.RepositoryRequest{Request: abi.Request{Input: input}, RepositoryVersion: abi.CandidateRevision})
		if err != nil {
			t.Fatal(err)
		}
		inside := newStall()
		ctx, cancel := context.WithCancel(context.WithValue(t.Context(), stallKey{}, inside))
		type result struct {
			answer []byte
			err    error
		}
		done := make(chan result, 1)
		go func() {
			answer, err := table.Call(ctx, ref, "repository.allocate_admission", data)
			done <- result{answer, err}
		}()
		<-inside.entered
		cancel()
		inside.let()
		got := <-done
		if got.err != nil {
			t.Fatalf("a stop inside the decision broke the transport: %v", got.err)
		}
		refusedWith(t, answerRefusal(t, got.answer), "unavailable", "call_cancelled")
	})
}

// answerRefusal decodes a response that must carry exactly one of output and
// error, and returns its refusal.
func answerRefusal(t *testing.T, answer []byte) error {
	t.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal(answer, &members); err != nil || len(members) != 1 {
		t.Fatalf("answer %s is not one of output and error", answer)
	}
	var response abi.Response
	if err := abi.Unmarshal(answer, &response); err != nil {
		t.Fatal(err)
	}
	if response.Error == nil {
		return nil
	}
	return response.Error
}

// deadlineOnly has a deadline in the past but never reports an error, as a
// context whose timer has not fired yet.
type deadlineOnly struct{ context.Context }

func (deadlineOnly) Deadline() (time.Time, bool) { return time.UnixMilli(1), true }
func (deadlineOnly) Err() error                  { return nil }

// A passed deadline stops a call even before the context's timer fires.
func TestReferenceReadsThePassedDeadline(t *testing.T) {
	table := NewTable(nil)
	ref := mustOpen(t, table, config(abi.RepositoryWireVersion, store("memory", "", false)))
	releaseAtCleanup(t, table, ref)
	err := callIn(deadlineOnly{context.WithoutCancel(t.Context())}, t, table, ref, "reference.release", struct{}{})
	var refusal *abi.Error
	if !errors.As(err, &refusal) || !slices.Equal(refusal.Codes, []string{"unavailable", "deadline_exceeded"}) {
		t.Fatalf("a release past an unfired deadline = %v", err)
	}
	if _, err := abi.NewRepository(port(table, ref)).List(t.Context()); err != nil {
		t.Fatalf("the reference after the refused release = %v", err)
	}
}
