package abi

import (
	"fmt"
	"math"
	"sync"
	"sync/atomic"
)

var generation atomic.Uint64

type slot struct {
	generation uint32
	value      any
}

// ObjectTable owns object handles until Release; its zero value is usable.
type ObjectTable struct {
	mu    sync.Mutex
	slots []slot
}

// Open acquires an object handle whose generation is unique across tables in this process.
func (t *ObjectTable) Open(value any) (uint64, error) {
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
func (t *ObjectTable) Resolve(reference uint64) (any, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	index, err := t.index(reference)
	if err != nil {
		return nil, err
	}
	return t.slots[index].value, nil
}

// Release releases a current handle, refusing stale and foreign handles.
func (t *ObjectTable) Release(reference uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	index, err := t.index(reference)
	if err != nil {
		return err
	}
	t.slots[index].value = nil
	return nil
}

func (t *ObjectTable) index(reference uint64) (int, error) {
	index := int(uint32(reference)) - 1
	if index < 0 || index >= len(t.slots) || t.slots[index].value == nil || t.slots[index].generation != uint32(reference>>32) {
		return 0, ErrReference
	}
	return index, nil
}

// ReleaseAll invalidates every handle owned by the table.
func (t *ObjectTable) ReleaseAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for n := range t.slots {
		t.slots[n].value = nil
	}
}
