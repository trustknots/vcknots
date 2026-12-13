package integration_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
)

type callbackRepository struct {
	wallet.Repository
	callback func(context.Context) error
}

func (r *callbackRepository) List(ctx context.Context) ([]credential.Record, error) {
	if err := r.callback(ctx); err != nil {
		return nil, err
	}
	return r.Repository.List(ctx)
}

func TestPortCallbackDoesNotDeadlock(t *testing.T) {
	o, f, r := scenario.Options(t)
	stored := scenario.SeedCredential(t, o, f, r, scenario.Payload{Name: "Ada"})
	repo := &callbackRepository{Repository: o.Repository}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	repo.callback = func(ctx context.Context) error {
		_, err := w.Credentials().Get(ctx, stored.ID())
		return err
	}
	go func() {
		listed, err := w.Credentials().List(t.Context())
		if err == nil && (len(listed) != 1 || listed[0].ID() != stored.ID()) {
			err = errors.New("wrong credentials")
		}
		done <- err
	}()
	// A real deadline detects a callback blocked by a mutex held over a port call.
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-timer.C:
		t.Fatal("port callback deadlocked")
	}
}
