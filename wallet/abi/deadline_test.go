package abi

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// switchedContext is a context whose deadline passes, or which is cancelled,
// at a point the test chooses, without its timer having run, as a guest
// without preemption sees it.
type switchedContext struct {
	context.Context
	passed, cancelled *atomic.Bool
}

func (c switchedContext) Deadline() (time.Time, bool) {
	if c.passed.Load() {
		return time.Unix(0, 0), true
	}
	return time.Now().Add(time.Hour), true
}

func (c switchedContext) Err() error {
	if c.cancelled.Load() {
		return context.Canceled
	}
	return nil
}

// stopDuringEncoding stops ctx while the call encodes its input.
type stopDuringEncoding struct{ stop func() }

func (s stopDuringEncoding) MarshalJSON() ([]byte, error) {
	s.stop()
	return []byte(`{}`), nil
}

// A host call is not dispatched once ctx no longer permits it: cancelled or
// past its deadline before the call or while it encodes, whether or not the
// context's timer has run.
func TestHostCallStopsBeforeDispatch(t *testing.T) {
	for _, c := range []struct {
		name     string
		before   bool
		deadline bool
	}{
		{"deadline before the call", true, true},
		{"cancelled before the call", true, false},
		{"deadline while encoding", false, true},
		{"cancelled while encoding", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := switchedContext{context.Background(), new(atomic.Bool), new(atomic.Bool)}
			stop := func() {
				if c.deadline {
					ctx.passed.Store(true)
				} else {
					ctx.cancelled.Store(true)
				}
			}
			if c.before {
				stop()
			}
			called := false
			h := HostFunc(func(context.Context, string, []byte) ([]byte, error) {
				called = true
				return []byte(`{"output":{}}`), nil
			})
			err := h.call(ctx, "repository.list", RepositoryWireVersion, stopDuringEncoding{stop: func() {
				if !c.before {
					stop()
				}
			}}, func([]byte) error { return nil }, func(*Error) error { return nil })
			want := context.Canceled
			if c.deadline {
				want = context.DeadlineExceeded
			}
			var cancellation *cancellationError
			if called || !errors.As(err, &cancellation) || !errors.Is(err, want) {
				t.Fatalf("dispatched %t, err %v; want no dispatch and %v", called, err, want)
			}
		})
	}
	ctx := switchedContext{context.Background(), new(atomic.Bool), new(atomic.Bool)}
	called := false
	h := HostFunc(func(context.Context, string, []byte) ([]byte, error) {
		called = true
		return []byte(`{"output":{}}`), nil
	})
	if err := h.call(ctx, "repository.list", RepositoryWireVersion, struct{}{}, func([]byte) error { return nil }, func(*Error) error { return nil }); err != nil || !called {
		t.Fatalf("call that ctx permits = dispatched %t, %v", called, err)
	}
}
