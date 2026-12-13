// Package keyreservation coordinates key cleanup within a repository owner.
package keyreservation

import (
	"context"
	"sync"

	"github.com/trustknots/vcknots/wallet/storage"
)

// Set coordinates shared use and exclusive cleanup. Its zero value is ready for use.
type Set struct {
	mu   sync.Mutex
	keys map[string]reservation
}

type reservation struct {
	users   int
	cleanup bool
}

// Reserve acquires exclusive cleanup without waiting for external operations.
func (s *Set) Reserve(ctx context.Context, id string) (func(), error) {
	return s.reserve(ctx, id, true)
}

// ReserveUse keeps key cleanup out while allowing other users of the key.
func (s *Set) ReserveUse(ctx context.Context, id string) (func(), error) {
	return s.reserve(ctx, id, false)
}

func (s *Set) reserve(ctx context.Context, id string, cleanup bool) (func(), error) {
	if err := storage.ValidateID(id); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.keys[id]
	if state.cleanup || cleanup && state.users != 0 {
		return nil, storage.ErrConflict
	}
	if s.keys == nil {
		s.keys = make(map[string]reservation)
	}
	if cleanup {
		state.cleanup = true
	} else {
		state.users++
	}
	s.keys[id] = state
	return sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		state := s.keys[id]
		if cleanup || state.users == 1 {
			delete(s.keys, id)
		} else {
			state.users--
			s.keys[id] = state
		}
	}), nil
}
