//go:build vcknots_admission_candidate && !wasip1

package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// stall holds a Repository call inside its use of the store until the test
// lets it go. A call carries it in its context.
type stall struct {
	entered, proceed chan struct{}
	once             sync.Once
}

// let lets the held call go on.
func (s *stall) let() { s.once.Do(func() { close(s.proceed) }) }

type stallKey struct{}

func newStall() *stall { return &stall{entered: make(chan struct{}), proceed: make(chan struct{})} }

// observed is a reference whose store reports its uses and its close.
type observed struct {
	*reference
	// active counts the Repository calls inside the store.
	active atomic.Int32
	closes atomic.Int32
	closed atomic.Bool
	// fault records a use of a closed store or a close during a use.
	fault atomic.Value
}

// observe wraps the store of ref, which no call uses yet, so the test sees
// each use and the close, and so a call carrying a stall waits inside its
// use.
func observe(t *testing.T, table *Table, ref uint64) *observed {
	t.Helper()
	r, err := table.resolve(ref)
	if err != nil {
		t.Fatal(err)
	}
	o := &observed{reference: r}
	serve, closeStore := r.serve, r.close
	r.serve = func(ctx context.Context, method string, data []byte) ([]byte, error) {
		o.active.Add(1)
		defer o.active.Add(-1)
		if o.closed.Load() {
			o.fault.CompareAndSwap(nil, "a call used a closed store")
		}
		if s, ok := ctx.Value(stallKey{}).(*stall); ok {
			close(s.entered)
			<-s.proceed
		}
		return serve(ctx, method, data)
	}
	r.close = func() error {
		if o.active.Load() != 0 {
			o.fault.CompareAndSwap(nil, "the store closed during a call")
		}
		o.closed.Store(true)
		o.closes.Add(1)
		if closeStore == nil {
			return nil
		}
		return closeStore()
	}
	t.Cleanup(func() {
		if fault := o.fault.Load(); fault != nil {
			t.Error(fault)
		}
	})
	return o
}

// send calls method on ref, at the ordinary revision for a Repository call,
// and returns the refusal; it may run off the test goroutine.
func send(ctx context.Context, table *Table, ref uint64, method string, input any) error {
	return sendAt(ctx, table, ref, abi.RepositoryWireVersion, method, input)
}

func sendAt(ctx context.Context, table *Table, ref uint64, version string, method string, input any) error {
	data, err := json.Marshal(input)
	if err != nil {
		return err
	}
	request, err := abi.Marshal(abi.Request{Input: data})
	if err != nil {
		return err
	}
	if !isControl(method) {
		request, err = abi.Marshal(abi.RepositoryRequest{Request: abi.Request{Input: data}, RepositoryVersion: version})
		if err != nil {
			return err
		}
	}
	answer, err := table.Call(ctx, ref, method, request)
	if err != nil {
		return err
	}
	var response abi.Response
	if err := abi.Unmarshal(answer, &response); err != nil {
		return err
	}
	if response.Error != nil {
		return response.Error
	}
	return nil
}

// start runs method on ref in its own goroutine.
func start(ctx context.Context, table *Table, ref uint64, method string, input any) <-chan error {
	return startAt(ctx, table, ref, abi.RepositoryWireVersion, method, input)
}

func startAt(ctx context.Context, table *Table, ref uint64, version string, method string, input any) <-chan error {
	done := make(chan error, 1)
	go func() { done <- sendAt(ctx, table, ref, version, method, input) }()
	return done
}

// hold starts a Repository call on ref, a reference of revision version,
// that stays inside the store until the returned stall proceeds.
func hold(t *testing.T, ctx context.Context, table *Table, ref uint64, version string) (*stall, <-chan error) {
	t.Helper()
	s := newStall()
	t.Cleanup(s.let)
	done := startAt(context.WithValue(ctx, stallKey{}, s), table, ref, version, "repository.list", struct{}{})
	select {
	case <-s.entered:
	case err := <-done:
		t.Fatalf("the held call ended before it used the store: %v", err)
	}
	return s, done
}

// releaseQueued starts a release of ref and returns once it waits for the
// uses in flight: a waiting release is the only thing that refuses a
// single unit while the store is shared.
func releaseQueued(t *testing.T, ctx context.Context, table *Table, o *observed, ref uint64) <-chan error {
	t.Helper()
	done := start(ctx, table, ref, "reference.release", struct{}{})
	give := time.Now().Add(time.Second)
	for o.uses.TryAcquire(1) {
		o.uses.Release(1)
		select {
		case err := <-done:
			t.Fatalf("the release ended without waiting: %v", err)
		default:
		}
		if time.Now().After(give) {
			t.Fatal("the release never waited for the call in flight")
		}
	}
	return done
}

// waiting reports when a call first asks for its context's Done channel:
// it does so only once it waits for the reference, after resolving it.
type waiting struct {
	context.Context
	once    sync.Once
	reached chan struct{}
}

func waitingOn(ctx context.Context) *waiting {
	return &waiting{Context: ctx, reached: make(chan struct{})}
}

func (w *waiting) Done() <-chan struct{} {
	w.once.Do(func() { close(w.reached) })
	return w.Context.Done()
}

func within(t *testing.T, done <-chan error, what string) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(time.Second):
		t.Fatalf("%s kept waiting", what)
		return nil
	}
}

func pending(t *testing.T, done <-chan error, what string) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("%s ended while a call held the store: %v", what, err)
	default:
	}
}

func refusedWith(t *testing.T, err error, codes ...string) {
	t.Helper()
	var refusal *abi.Error
	if !errors.As(err, &refusal) || !slices.Equal(refusal.Codes, codes) {
		t.Fatalf("refusal = %v, want codes %v", err, codes)
	}
}

func memoryReference(t *testing.T, table *Table) (uint64, *observed) {
	t.Helper()
	ref := mustOpen(t, table, config(abi.RepositoryWireVersion, store("memory", "", false)))
	releaseAtCleanup(t, table, ref)
	return ref, observe(t, table, ref)
}

// A release whose caller's deadline passes while a call holds the store
// returns at that deadline, keeps the store open and the handle valid, and
// the calls go on sharing the store.
func TestReferenceReleaseEndsAtItsDeadlineWhileACallHoldsTheStore(t *testing.T) {
	table := NewTable(nil)
	ref, o := memoryReference(t, table)
	held, heldDone := hold(t, t.Context(), table, ref, abi.RepositoryWireVersion)

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	begun := time.Now()
	err := within(t, start(ctx, table, ref, "reference.release", struct{}{}), "a release past its deadline")
	refusedWith(t, err, "unavailable", "deadline_exceeded")
	if waited := time.Since(begun); waited >= 500*time.Millisecond {
		t.Fatalf("the release returned after %v, past its 20ms deadline", waited)
	}
	if o.closes.Load() != 0 {
		t.Fatal("a release that stopped closed the store")
	}
	if err := send(t.Context(), table, ref, "repository.list", struct{}{}); err != nil {
		t.Fatalf("a call beside the held one after the stopped release = %v", err)
	}
	pending(t, heldDone, "the held call")

	held.let()
	if err := within(t, heldDone, "the held call"); err != nil {
		t.Fatal(err)
	}
	if err := send(t.Context(), table, ref, "repository.list", struct{}{}); err != nil {
		t.Fatalf("a call after the stopped release = %v", err)
	}
	if err := send(t.Context(), table, ref, "reference.release", struct{}{}); err != nil {
		t.Fatal(err)
	}
	if o.closes.Load() != 1 {
		t.Fatalf("closes = %d after the release", o.closes.Load())
	}
	if err := send(t.Context(), table, ref, "repository.list", struct{}{}); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("a call after the release = %v", err)
	}
}

// Of two releases waiting for one call, the one whose caller cancels
// returns its stop alone; the other waits on and closes the store once.
func TestReferenceCanceledReleaseLeavesTheOtherRelease(t *testing.T) {
	table := NewTable(nil)
	ref, o := memoryReference(t, table)
	held, heldDone := hold(t, t.Context(), table, ref, abi.RepositoryWireVersion)

	firstCtx, cancelFirst := context.WithCancel(t.Context())
	defer cancelFirst()
	first := releaseQueued(t, firstCtx, table, o, ref)
	second := start(t.Context(), table, ref, "reference.release", struct{}{})
	cancelFirst()
	refusedWith(t, within(t, first, "the canceled release"), "unavailable", "call_cancelled")
	pending(t, second, "the other release")
	if o.closes.Load() != 0 {
		t.Fatal("the canceled release closed the store")
	}

	held.let()
	if err := within(t, heldDone, "the held call"); err != nil {
		t.Fatal(err)
	}
	if err := within(t, second, "the other release"); err != nil {
		t.Fatalf("the other release = %v", err)
	}
	if err := send(t.Context(), table, ref, "reference.release", struct{}{}); !errors.Is(err, abi.ErrReference) {
		t.Fatalf("a release of the freed handle = %v", err)
	}
	if o.closes.Load() != 1 {
		t.Fatalf("closes = %d", o.closes.Load())
	}
}

// A release closes the store once, after the last call that held it ends,
// and a release racing it is refused without a second close.
func TestReferenceClosesOnceAfterTheLastCall(t *testing.T) {
	table := NewTable(nil)
	ref, o := memoryReference(t, table)
	one, oneDone := hold(t, t.Context(), table, ref, abi.RepositoryWireVersion)
	two, twoDone := hold(t, t.Context(), table, ref, abi.RepositoryWireVersion)
	released := releaseQueued(t, t.Context(), table, o, ref)
	racing := start(t.Context(), table, ref, "reference.release", struct{}{})

	one.let()
	if err := within(t, oneDone, "the first call"); err != nil {
		t.Fatal(err)
	}
	pending(t, released, "the release")
	if o.closes.Load() != 0 {
		t.Fatal("the store closed while a call held it")
	}
	two.let()
	if err := within(t, twoDone, "the last call"); err != nil {
		t.Fatal(err)
	}
	if err := within(t, released, "the release"); err != nil {
		t.Fatal(err)
	}
	if err := within(t, racing, "the racing release"); !errors.Is(err, abi.ErrReference) {
		t.Fatalf("the racing release = %v", err)
	}
	if o.closes.Load() != 1 {
		t.Fatalf("closes = %d", o.closes.Load())
	}
}

// A set_clock sent on a handle that a release then freed is refused, and
// the reference opened next, in the same slot, keeps its own clock.
func TestReferenceSetClockNeverReachesTheNextReference(t *testing.T) {
	start0 := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	fixture := func(at time.Time) map[string]any {
		c := config(abi.CandidateRevision, store("memory", "", false))
		c["clock"] = map[string]any{"kind": "fixture", "now": at.Format(time.RFC3339Nano)}
		return c
	}
	moved := map[string]any{"now": start0.Add(time.Hour).Format(time.RFC3339Nano)}
	origin := func(t *testing.T, table *Table, ref uint64) time.Time {
		t.Helper()
		proxy, err := abi.NewCandidateRepository(port(table, ref))
		if err != nil {
			t.Fatal(err)
		}
		namespace, err := proxy.AdmissionNamespace(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		request := storage.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), Kind: storage.AdmissionInitial, NotAfter: start0.Add(2 * time.Hour)}
		allocated, err := proxy.AllocateAdmission(t.Context(), request, storage.AdmissionPolicy{Lifetime: 3 * time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return allocated.Admission.Origin
	}
	next := func(t *testing.T, table *Table, old uint64) uint64 {
		t.Helper()
		ref := mustOpen(t, table, fixture(start0))
		releaseAtCleanup(t, table, ref)
		if uint32(ref) != uint32(old) || ref == old {
			t.Fatalf("the next reference %#x does not reuse the slot of %#x", ref, old)
		}
		return ref
	}

	t.Run("sent after the release", func(t *testing.T) {
		table := NewTable(nil)
		old := mustOpen(t, table, fixture(start0))
		if err := release(t, table, old); err != nil {
			t.Fatal(err)
		}
		ref := next(t, table, old)
		if err := call(t, table, old, "reference.set_clock", moved); !errors.Is(err, abi.ErrReference) {
			t.Fatalf("set_clock on the freed handle = %v", err)
		}
		if got := origin(t, table, ref); !got.Equal(start0) {
			t.Fatalf("the next reference reads %v, not its own %v", got, start0)
		}
	})

	// The set_clock resolves the old handle, then waits behind the release
	// that frees it.
	t.Run("waiting on the release", func(t *testing.T) {
		table := NewTable(nil)
		old := mustOpen(t, table, fixture(start0))
		o := observe(t, table, old)
		held, heldDone := hold(t, t.Context(), table, old, abi.CandidateRevision)
		released := releaseQueued(t, t.Context(), table, o, old)
		w := waitingOn(t.Context())
		moving := start(w, table, old, "reference.set_clock", moved)
		<-w.reached
		held.let()
		if err := within(t, heldDone, "the held call"); err != nil {
			t.Fatal(err)
		}
		if err := within(t, released, "the release"); err != nil {
			t.Fatal(err)
		}
		if err := within(t, moving, "the set_clock"); !errors.Is(err, abi.ErrReference) {
			t.Fatalf("a set_clock that waited on the release = %v", err)
		}
		ref := next(t, table, old)
		if got := origin(t, table, ref); !got.Equal(start0) {
			t.Fatalf("the next reference reads %v, not its own %v", got, start0)
		}
	})
}

// Any schedule of calls, set_clock moves and releases, each stopped or not
// by its caller, keeps the lifecycle: no call uses a closed store, the
// store never closes during a call, it closes at most once, and only when
// exactly one release succeeded.
func TestReferenceLifecycleSchedules(t *testing.T) {
	for _, revision := range []struct {
		name    string
		version string
	}{
		{"ordinary", abi.RepositoryWireVersion},
		{"candidate", abi.CandidateRevision},
	} {
		t.Run(revision.name, func(t *testing.T) {
			checkLifecycleSchedules(t, revision.version)
		})
	}
}

func checkLifecycleSchedules(t *testing.T, version string) {
	t.Helper()
	methods := []string{"repository.list", "reference.set_clock", "reference.release"}
	rapid.Check(t, func(rt *rapid.T) {
		type step struct {
			method string
			cancel bool
		}
		workers := rapid.SliceOfN(rapid.SliceOfN(rapid.Custom(func(rt *rapid.T) step {
			return step{rapid.SampledFrom(methods).Draw(rt, "method"), rapid.Bool().Draw(rt, "cancel")}
		}), 1, 6), 1, 4).Draw(rt, "workers")

		table := NewTable(nil)
		c := config(version, store("memory", "", false))
		c["clock"] = map[string]any{"kind": "fixture", "now": time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)}
		ref := mustOpen(t, table, c)
		o := observe(t, table, ref)
		var released atomic.Int32
		var wg sync.WaitGroup
		for _, steps := range workers {
			wg.Go(func() {
				for _, s := range steps {
					ctx, cancel := context.WithCancel(context.Background())
					var input any = struct{}{}
					if s.method == "reference.set_clock" {
						input = map[string]any{"now": time.Now().UTC().Format(time.RFC3339Nano)}
					}
					done := startAt(ctx, table, ref, version, s.method, input)
					if s.cancel {
						cancel()
					}
					err := <-done
					cancel()
					if err == nil {
						if s.method == "reference.release" {
							released.Add(1)
						}
						continue
					}
					// A freed handle is unavailable to Repository calls and
					// invalid to reference controls.
					gone := "invalid_handle"
					if s.method == "repository.list" {
						gone = "unavailable"
					}
					var refusal *abi.Error
					if errors.As(err, &refusal) {
						if s.cancel && slices.Equal(refusal.Codes, []string{"unavailable", "call_cancelled"}) {
							continue
						}
						if slices.Equal(refusal.Codes, []string{gone}) {
							if _, resolveErr := table.resolve(ref); errors.Is(resolveErr, abi.ErrReference) {
								continue
							}
						}
					}
					o.fault.CompareAndSwap(nil, fmt.Sprintf("%s (cancel=%t): unexpected refusal: %v", s.method, s.cancel, err))
				}
			})
		}
		wg.Wait()
		if fault := o.fault.Load(); fault != nil {
			rt.Fatal(fault)
		}
		if got, want := o.closes.Load(), released.Load(); got != want || got > 1 {
			rt.Fatalf("closes = %d after %d successful releases", got, want)
		}
		if released.Load() == 0 {
			if err := sendAt(context.Background(), table, ref, version, "repository.list", struct{}{}); err != nil {
				rt.Fatalf("the unreleased reference = %v", err)
			}
			if err := send(context.Background(), table, ref, "reference.release", struct{}{}); err != nil || o.closes.Load() != 1 {
				rt.Fatalf("the final release = %v; closes = %d", err, o.closes.Load())
			}
		}
	})
}

// A Repository call that resolved the handle and then waited behind the
// release that freed it is refused as an unavailable Repository and never
// reaches the closed store.
func TestReferenceCallWaitingOnTheReleaseFindsItGone(t *testing.T) {
	table := NewTable(nil)
	ref, o := memoryReference(t, table)
	held, heldDone := hold(t, t.Context(), table, ref, abi.RepositoryWireVersion)
	released := releaseQueued(t, t.Context(), table, o, ref)
	w := waitingOn(t.Context())
	listing := start(w, table, ref, "repository.list", struct{}{})
	<-w.reached
	held.let()
	if err := within(t, heldDone, "the held call"); err != nil {
		t.Fatal(err)
	}
	if err := within(t, released, "the release"); err != nil {
		t.Fatal(err)
	}
	err := within(t, listing, "the waiting call")
	var refusal *abi.Error
	if !errors.As(err, &refusal) || !slices.Equal(refusal.Codes, []string{"unavailable"}) {
		t.Fatalf("a call that waited on the release = %v", err)
	}
}

// stopAtTheTable cancels its caller the first time the handle table asks
// for its Done channel, so a release stops once it holds the whole
// reference and reaches the table's decision.
type stopAtTheTable struct {
	context.Context
	cancel  context.CancelFunc
	reached atomic.Bool
}

func (s *stopAtTheTable) Done() <-chan struct{} {
	pc := make([]uintptr, 16)
	frames := runtime.CallersFrames(pc[:runtime.Callers(2, pc)])
	for {
		frame, more := frames.Next()
		if strings.HasSuffix(frame.Function, "/handles.(*Table).ReleaseContext") {
			s.reached.Store(true)
			s.cancel()
			break
		}
		if !more {
			break
		}
	}
	return s.Context.Done()
}

// A release whose caller stops at the handle table's decision is refused
// with that stop and leaves the reference open: calls go on, the store is
// not closed, and a later release closes it once.
func TestReferenceReleaseStoppedAtTheTableKeepsTheReference(t *testing.T) {
	table := NewTable(nil)
	ref, o := memoryReference(t, table)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &stopAtTheTable{Context: ctx, cancel: cancel}

	refusedWith(t, send(s, table, ref, "reference.release", struct{}{}), "unavailable", "call_cancelled")
	if !s.reached.Load() {
		t.Fatal("the release never reached the handle table")
	}
	if o.closes.Load() != 0 {
		t.Fatal("a release stopped at the table closed the store")
	}
	if err := send(t.Context(), table, ref, "repository.list", struct{}{}); err != nil {
		t.Fatalf("a call after the stopped release = %v", err)
	}
	if err := send(t.Context(), table, ref, "reference.release", struct{}{}); err != nil {
		t.Fatal(err)
	}
	if o.closes.Load() != 1 {
		t.Fatalf("closes = %d after the release", o.closes.Load())
	}
}

// A release that freed the handle closes the store once and answers the
// close's own result, even when its caller stops during the close; the
// handle stays freed either way.
func TestReferenceReleaseKeepsItsCloseWhenItsCallerStopsDuringIt(t *testing.T) {
	for _, c := range []struct {
		name  string
		fault error
	}{
		{"close succeeds", nil},
		{"close fails", errors.New("distinctive close fault")},
	} {
		t.Run(c.name, func(t *testing.T) {
			table := NewTable(nil)
			ref, o := memoryReference(t, table)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			closeStore := o.close
			o.close = func() error {
				cancel()
				if err := closeStore(); err != nil {
					return err
				}
				return c.fault
			}

			err := send(ctx, table, ref, "reference.release", struct{}{})
			if c.fault == nil {
				if err != nil {
					t.Fatalf("a release whose caller stopped during a good close = %v", err)
				}
			} else {
				var refusal *abi.Error
				if !errors.As(err, &refusal) || !strings.Contains(refusal.Message, c.fault.Error()) || slices.Contains(refusal.Codes, "call_cancelled") {
					t.Fatalf("a release whose close failed = %v, want the close fault", err)
				}
			}
			if ctx.Err() == nil {
				t.Fatal("the caller did not stop during the close")
			}
			if o.closes.Load() != 1 {
				t.Fatalf("closes = %d", o.closes.Load())
			}
			if err := send(t.Context(), table, ref, "repository.list", struct{}{}); !errors.Is(err, wallet.ErrUnavailable) {
				t.Fatalf("a call after the release = %v", err)
			}
			if err := send(t.Context(), table, ref, "reference.release", struct{}{}); !errors.Is(err, abi.ErrReference) {
				t.Fatalf("a second release = %v", err)
			}
			if o.closes.Load() != 1 {
				t.Fatalf("closes = %d after the second release", o.closes.Load())
			}
		})
	}
}
