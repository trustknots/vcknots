package credential_test

import (
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"pgregory.net/rapid"
)

func TestStatusExpiryBoundsFreshnessAndRecheckProperty(t *testing.T) {
	f := newFixture()
	c := f.mustAccept(t)
	f.p.Status.RefuseUnchecked = true
	rapid.Check(t, func(t *rapid.T) {
		expiry := time.Duration(rapid.IntRange(1, 1000).Draw(t, "expiry offset")) * time.Millisecond
		ttl := time.Duration(rapid.IntRange(1, 1000).Draw(t, "recheck offset")) * time.Millisecond
		check := credential.StatusCheck{
			Reference: ref, Meaning: credential.MeaningValid, CheckedAt: now,
			ValidUntil: now.Add(expiry), RecheckAfter: now.Add(ttl),
		}
		if got, want := check.RecheckDeadline(time.Time{}), now.Add(min(expiry, ttl)); !got.Equal(want) {
			t.Fatalf("recheck at %v; want %v", got, want)
		}
		updated, err := c.WithStatusCheck(check)
		if err != nil {
			t.Fatal(err)
		}
		if err := updated.CheckUsable(check.ValidUntil.Add(-time.Nanosecond), f.p); err != nil {
			t.Fatalf("check expires before list expiry: %v", err)
		}
		if err := updated.CheckUsable(check.ValidUntil, f.p); !errors.Is(err, credential.ErrUnchecked) {
			t.Fatalf("check still usable at list expiry: %v", err)
		}
	})
}

func TestCredentialStatusHistoryProperty(t *testing.T) {
	initial := newFixture().mustAccept(t)
	meanings := []credential.Meaning{credential.MeaningValid, credential.MeaningSuspended, credential.MeaningRevoked}
	rapid.Check(t, func(t *rapid.T) {
		c := initial
		want := initial.StatusChecks()[0]
		for range rapid.IntRange(1, 32).Draw(t, "status updates") {
			check := credential.StatusCheck{
				Reference: ref,
				Meaning:   rapid.SampledFrom(meanings).Draw(t, "status"),
				CheckedAt: now.Add(time.Duration(rapid.IntRange(-5, 10).Draw(t, "seconds")) * time.Second),
				Final:     rapid.Bool().Draw(t, "final"),
			}
			var err error
			c, err = c.WithStatusCheck(check)
			if err != nil {
				t.Fatal(err)
			}
			if !want.Final && !check.CheckedAt.Before(want.CheckedAt) {
				want = check
			}
			if got := c.StatusChecks(); len(got) != 1 || !got[0].CheckedAt.Equal(want.CheckedAt) || got[0].Meaning != want.Meaning || got[0].Final != want.Final {
				t.Fatalf("status history = %+v; want %+v", got, want)
			}
		}
	})
}

func TestStatusReferenceAcceptsAdapterDefinedMechanism(t *testing.T) {
	ref := credential.StatusReference{
		Mechanism: "example-status",
		URI:       "https://issuer.example/status",
		Index:     42,
	}
	if err := ref.Validate(); err != nil {
		t.Fatalf("valid adapter reference: %v", err)
	}
}
