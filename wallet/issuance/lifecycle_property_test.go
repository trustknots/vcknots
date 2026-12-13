package issuance_test

import (
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/issuance"
	"pgregory.net/rapid"
)

func TestDeferredIssuanceLifecycleProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		i, err := issuance.Begin("property", issuer, nil, policy())
		if err != nil {
			t.Fatal(err)
		}
		intervals := rapid.SliceOfN(rapid.IntRange(1, 3600), 1, 12).Draw(t, "retry intervals in seconds")
		at := now
		for _, seconds := range intervals {
			wait := time.Duration(seconds) * time.Second
			if err := i.Defer(at, wait); err != nil {
				t.Fatal(err)
			}
			i, err = issuance.Restore(i.Record())
			if err != nil {
				t.Fatal(err)
			}
			deadline := at.Add(wait)
			if got, ok := i.NextAttemptAt(); !ok || !got.Equal(deadline) {
				t.Fatalf("next attempt = %v, %v, want %v", got, ok, deadline)
			}
			if err := i.Resume(deadline.Add(-time.Nanosecond)); !errors.Is(err, issuance.ErrTooEarly) {
				t.Fatalf("early resume: %v", err)
			}
			if got, ok := i.NextAttemptAt(); !ok || !got.Equal(deadline) {
				t.Fatalf("early resume changed next attempt to %v, %v", got, ok)
			}
			if err := i.Resume(deadline); err != nil || i.State() != issuance.StateStarted {
				t.Fatalf("resume at deadline: state %v, error %v", i.State(), err)
			}
			at = deadline
		}
		if _, _, err := i.Fail(errReason); err != nil {
			t.Fatal(err)
		}
		if err := i.Defer(at, time.Second); !errors.Is(err, issuance.ErrTransition) || i.State() != issuance.StateFailed {
			t.Fatalf("defer after failure: state %v, error %v", i.State(), err)
		}
	})
}
