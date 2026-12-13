package integration_test

import (
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/issuance"
)

func TestIssuanceClockAndID(t *testing.T) {
	o, _, _ := scenario.Options(t)
	now := fixture.Now
	o.Now = func() time.Time { return now }
	repo := &countingRepository{Repository: o.Repository}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, err := w.Issuances().Begin("https://issuer.example", []string{"type"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := w.Issuances().Begin("https://issuer.example", nil)
	if err != nil || len(is.ID()) != 26 || is.ID() == other.ID() {
		t.Fatalf("IDs = %q, %q; %v", is.ID(), other.ID(), err)
	}
	if err := w.Issuances().Defer(is, time.Minute); err != nil {
		t.Fatal(err)
	}
	at, ok, err := w.Issuances().NextAttemptAt(is)
	if err != nil || !ok || !at.Equal(fixture.Now.Add(time.Minute)) {
		t.Fatalf("NextAttemptAt = %v, %t", at, ok)
	}
	if err := w.Issuances().Resume(is); !errors.Is(err, issuance.ErrTooEarly) {
		t.Fatalf("early Resume = %v", err)
	}
	now = at
	if err := w.Issuances().Resume(is); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := w.Issuances().NextAttemptAt(is); err != nil || ok || repo.puts.Load() != 0 {
		t.Fatalf("resumed deadline=%t, puts=%d", ok, repo.puts.Load())
	}
}
