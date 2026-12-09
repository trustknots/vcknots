package handles

import (
	"context"
	"errors"
	"math"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestOpenRefusesGenerationExhaustion(t *testing.T) {
	previous := generation.Swap(math.MaxUint32)
	t.Cleanup(func() { generation.Store(previous) })
	var table Table
	if ref, err := table.Open("value"); ref != 0 || err == nil || !strings.Contains(err.Error(), "generations exhausted") {
		t.Fatalf("Open = %v, %v", ref, err)
	}
}

// unfiredDeadline has a fixed deadline and a Done channel that never
// closes, as a context whose timer has not run when a guest reaches its
// deadline.
type unfiredDeadline struct {
	context.Context
	at time.Time
}

func (c unfiredDeadline) Deadline() (time.Time, bool) { return c.at, true }

// waitsForTheTable returns once a ReleaseContext waits for the table's
// lock, which the test holds: every check it makes before the lock is then
// behind it.
func waitsForTheTable(t *testing.T) {
	t.Helper()
	give := time.Now().Add(10 * time.Second)
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		for g := range strings.SplitSeq(string(buf[:n]), "\n\n") {
			if strings.Contains(g, "[sync.Mutex.Lock") && strings.Contains(g, "(*Table).ReleaseContext") {
				return
			}
		}
		if time.Now().After(give) {
			t.Fatal("the release never waited for the table's lock")
		}
		runtime.Gosched()
	}
}

// A release whose caller stops while it waits for the table's lock returns
// that stop and leaves the handle valid: the handle resolves to its object,
// a stopped release of it is still a stop, and a release that runs on frees
// it. The freed handle is then refused as stale, stopped or not.
func TestObjectTableReleaseStoppedWhileItWaitsForTheTable(t *testing.T) {
	for _, c := range []struct {
		name string
		want error
		// begin returns the release's context and the stop that the test
		// applies while the release waits.
		begin func(t *testing.T) (context.Context, func())
	}{
		{"canceled", context.Canceled, func(t *testing.T) (context.Context, func()) {
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			return ctx, cancel
		}},
		{"deadline whose timer fired", context.DeadlineExceeded, func(t *testing.T) (context.Context, func()) {
			ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(time.Millisecond))
			t.Cleanup(cancel)
			return ctx, func() { <-ctx.Done() }
		}},
		{"deadline before its timer", context.DeadlineExceeded, func(t *testing.T) (context.Context, func()) {
			at := time.Now().Add(time.Millisecond)
			return unfiredDeadline{context.WithoutCancel(t.Context()), at}, func() { <-time.After(time.Until(at)) }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var table Table
			ref, err := table.Open("object")
			if err != nil {
				t.Fatal(err)
			}
			ctx, stop := c.begin(t)

			table.mu.Lock()
			done := make(chan error, 1)
			go func() { done <- table.ReleaseContext(ctx, ref) }()
			waitsForTheTable(t)
			stop()
			table.mu.Unlock()

			if err := <-done; !errors.Is(err, c.want) || errors.Is(err, ErrReference) {
				t.Fatalf("the stopped release = %v, want %v", err, c.want)
			}
			if value, err := table.Resolve(ref); err != nil || value != "object" {
				t.Fatalf("the handle after the stopped release = %v, %v", value, err)
			}
			if err := table.ReleaseContext(ctx, ref); !errors.Is(err, c.want) {
				t.Fatalf("a stopped release of the valid handle = %v, want %v", err, c.want)
			}
			if err := table.ReleaseContext(t.Context(), ref); err != nil {
				t.Fatalf("the release that runs on = %v", err)
			}
			if _, err := table.Resolve(ref); !errors.Is(err, ErrReference) {
				t.Fatalf("the released handle = %v", err)
			}
			if err := table.ReleaseContext(ctx, ref); !errors.Is(err, ErrReference) {
				t.Fatalf("a stopped release of the stale handle = %v, want %v", err, ErrReference)
			}
		})
	}
}

// A release and the ordinary Release free only the generation they name:
// a handle from the same slot's next Open stays valid.
func TestObjectTableReleaseKeepsTheNextGeneration(t *testing.T) {
	var table Table
	old, err := table.Open("old")
	if err != nil {
		t.Fatal(err)
	}
	if err := table.ReleaseContext(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	next, err := table.Open("next")
	if err != nil {
		t.Fatal(err)
	}
	if uint32(next) != uint32(old) || next == old {
		t.Fatalf("the next handle %#x does not reuse the slot of %#x", next, old)
	}
	if err := table.ReleaseContext(t.Context(), old); !errors.Is(err, ErrReference) {
		t.Fatalf("a release of the old generation = %v", err)
	}
	if err := table.Release(old); !errors.Is(err, ErrReference) {
		t.Fatalf("an ordinary Release of the old generation = %v", err)
	}
	if value, err := table.Resolve(next); err != nil || value != "next" {
		t.Fatalf("the next handle = %v, %v", value, err)
	}
	if err := table.ReleaseContext(t.Context(), 0); !errors.Is(err, ErrReference) {
		t.Fatalf("a release of handle 0 = %v", err)
	}
}

func TestHandleStaleRefused(t *testing.T) {
	var table Table
	first, err := table.Open("first")
	if err != nil {
		t.Fatal(err)
	}
	if value, err := table.Resolve(first); err != nil || value != "first" {
		t.Fatalf("Resolve %v,%v", value, err)
	}
	if err := table.Release(first); err != nil {
		t.Fatal(err)
	}
	next, err := table.Open("second")
	if err != nil {
		t.Fatal(err)
	}
	if uint32(first) != uint32(next) {
		t.Fatal("test must reuse the released slot")
	}
	for _, ref := range []uint64{0, first, ^uint64(0)} {
		if _, err := table.Resolve(ref); !errors.Is(err, ErrReference) {
			t.Errorf("Resolve(%d)=%v", ref, err)
		}
		if err := table.Release(ref); !errors.Is(err, ErrReference) {
			t.Errorf("Release(%d)=%v", ref, err)
		}
	}
	if value, err := table.Resolve(next); err != nil || value != "second" {
		t.Fatalf("current handle lost: %v,%v", value, err)
	}
}

func TestHandleForeignRefused(t *testing.T) {
	var left, right Table
	a, err := left.Open("left")
	if err != nil {
		t.Fatal(err)
	}
	b, err := right.Open("right")
	if err != nil {
		t.Fatal(err)
	}
	if uint32(a) != uint32(b) {
		t.Fatal("test needs equal slot indexes")
	}
	for _, row := range []struct {
		table *Table
		ref   uint64
	}{{&left, b}, {&right, a}} {
		if _, err := row.table.Resolve(row.ref); !errors.Is(err, ErrReference) {
			t.Errorf("foreign Resolve=%v", err)
		}
		if err := row.table.Release(row.ref); !errors.Is(err, ErrReference) {
			t.Errorf("foreign Release=%v", err)
		}
	}
}
