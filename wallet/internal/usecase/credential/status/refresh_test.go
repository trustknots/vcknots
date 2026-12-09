package status

import (
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
)

func TestConcurrentObservationProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		current := credential.StatusCheck{
			CheckedAt: fixture.Now,
			Meaning:   credential.MeaningSuspended,
			Value:     rapid.IntRange(0, 255).Draw(t, "list value"),
		}
		incoming, baseline := current, current
		incoming.CheckedAt = current.CheckedAt.Add(time.Duration(rapid.IntRange(-2, 2).Draw(t, "nanoseconds from stored check")))
		incoming.Final = rapid.Bool().Draw(t, "final observation")
		changed := rapid.SampledFrom([]string{"unchanged", "new status", "value", "meaning", "message", "validity", "recheck", "time"}).
			Draw(t, "concurrent update")
		switch changed {
		case "new status":
			baseline = credential.StatusCheck{}
		case "value":
			baseline.Value++
		case "meaning":
			baseline.Meaning = credential.MeaningValid
		case "message":
			baseline.Message = "unchanged since last week"
		case "validity":
			baseline.ValidUntil = fixture.Now.Add(time.Hour)
		case "recheck":
			baseline.RecheckAfter = fixture.Now.Add(time.Minute)
		case "time":
			baseline.CheckedAt = fixture.Now.Add(-time.Nanosecond)
		default:
			baseline.CheckedAt = current.CheckedAt.In(time.FixedZone("offset", 3600))
		}
		want := changed != "unchanged" && incoming.CheckedAt.Equal(current.CheckedAt) && !incoming.Final
		if got := concurrentObservation(incoming, baseline, current); got != want {
			t.Fatalf("skip = %t, want %t", got, want)
		}
	})
}
