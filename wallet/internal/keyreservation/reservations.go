// Package keyreservation coordinates key cleanup within a repository owner.
package keyreservation

import (
	"context"
	"sync"

	"github.com/trustknots/vcknots/wallet/storage"
)

// Set holds at most one reservation per key. Its zero value is ready for use.
type Set struct {
	keys sync.Map
}

// Reserve acquires a key without waiting for a potentially reentrant operation.
func (s *Set) Reserve(ctx context.Context, id string) (func(), error) {
	if err := storage.ValidateGrantKey(id); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, busy := s.keys.LoadOrStore(id, struct{}{}); busy {
		return nil, storage.ErrConflict
	}
	return sync.OnceFunc(func() { s.keys.Delete(id) }), nil
}
