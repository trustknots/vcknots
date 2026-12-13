package mem

import (
	"context"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
)

type queuedWriteContext struct {
	context.Context
	checks         int
	preLockChecked chan struct{}
}

func (c *queuedWriteContext) Err() error {
	err := c.Context.Err()
	c.checks++
	// Add checks once on entry and again in write before taking the mutex.
	if c.checks == 2 {
		close(c.preLockChecked)
	}
	return err
}

func TestQueuedOrdinaryAddCancellation(t *testing.T) {
	r := New()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	waiter := &queuedWriteContext{Context: ctx, preLockChecked: make(chan struct{})}
	record := rec("queued", "queued-dataset", "")
	done := make(chan error, 1)

	r.mu.Lock()
	go func() {
		_, err := r.Add(waiter, []credential.Record{record}, storage.GrantWrite{}, "")
		done <- err
	}()
	select {
	case <-waiter.preLockChecked:
		cancel()
		r.mu.Unlock()
	case err := <-done:
		r.mu.Unlock()
		t.Fatalf("Add returned before reaching the write path: %v", err)
	}

	if err := <-done; !errors.Is(err, porterr.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Errorf("Add error = %v, want unavailable wrapping cancellation", err)
	}
	if r.version != 0 {
		t.Errorf("repository version = %d, want 0", r.version)
	}
	if _, err := r.Get(t.Context(), repository.ID(record.Raw)); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("Get error = %v, want record not found", err)
	}
}
