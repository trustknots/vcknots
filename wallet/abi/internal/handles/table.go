// Package handles manages object lifetimes for ABI transports.
package handles

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// ErrReference reports an unknown, stale or foreign object handle.
var ErrReference = errors.New("abi: invalid object handle")

var generation atomic.Uint64

type slot struct {
	generation uint32
	value      any
}

// Table owns object handles until Release; its zero value is usable.
type Table struct {
	mu    sync.Mutex
	slots []slot
}

// Open acquires an object handle whose generation is unique across tables in this process.
func (t *Table) Open(value any) (uint64, error) {
	if value == nil {
		return 0, fmt.Errorf("abi: nil handle value")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var next uint64
	for {
		current := generation.Load()
		if current >= math.MaxUint32 {
			return 0, fmt.Errorf("abi: handle generations exhausted")
		}
		next = current + 1
		if generation.CompareAndSwap(current, next) {
			break
		}
	}
	index := 0
	for index < len(t.slots) && t.slots[index].value != nil {
		index++
	}
	if uint64(index) >= math.MaxUint32 {
		return 0, fmt.Errorf("abi: handle indexes exhausted")
	}
	entry := slot{generation: uint32(next), value: value}
	if index == len(t.slots) {
		t.slots = append(t.slots, entry)
	} else {
		t.slots[index] = entry
	}
	return next<<32 | uint64(index+1), nil
}

// Resolve returns the object named by a current handle, refusing stale and foreign handles.
func (t *Table) Resolve(reference uint64) (any, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	index, err := t.index(reference)
	if err != nil {
		return nil, err
	}
	return t.slots[index].value, nil
}

// Release releases a current handle, refusing stale and foreign handles.
func (t *Table) Release(reference uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	index, err := t.index(reference)
	if err != nil {
		return err
	}
	t.slots[index].value = nil
	return nil
}

// ReleaseContext releases a current handle unless ctx stopped first. It
// decides under the table's lock: a stop seen there, even one that arrived
// while the release waited for the lock, leaves the handle valid and returns
// ctx's cause, and a freed handle stays freed whatever ctx does next. A
// deadline counts as passed by the wall clock even before ctx's timer fires.
// A stale or foreign handle is refused with ErrReference, stopped or not.
func (t *Table) ReleaseContext(ctx context.Context, reference uint64) error {
	// Done and Deadline may run the caller's code, so they are read before
	// the lock; the decision under it only polls them.
	done := ctx.Done()
	deadline, bounded := ctx.Deadline()
	t.mu.Lock()
	index, err := t.index(reference)
	var canceled, expired bool
	if err == nil {
		select {
		case <-done:
			canceled = true
		default:
			expired = bounded && !time.Now().Before(deadline)
		}
		if !canceled && !expired {
			t.slots[index].value = nil
		}
	}
	t.mu.Unlock()
	switch {
	case err != nil:
		return err
	case canceled:
		// A closed Done channel names its cause in Err.
		if cause := ctx.Err(); cause != nil {
			return cause
		}
		return context.Canceled
	case expired:
		return context.DeadlineExceeded
	}
	return nil
}

func (t *Table) index(reference uint64) (int, error) {
	index := int(uint32(reference)) - 1
	if index < 0 || index >= len(t.slots) || t.slots[index].value == nil || t.slots[index].generation != uint32(reference>>32) {
		return 0, ErrReference
	}
	return index, nil
}

// ReleaseAll invalidates every handle owned by the table.
func (t *Table) ReleaseAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for n := range t.slots {
		t.slots[n].value = nil
	}
}
