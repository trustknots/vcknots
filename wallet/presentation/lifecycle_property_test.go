package presentation_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet/presentation"
	"pgregory.net/rapid"
)

func TestPresentationConsentProperty(t *testing.T) {
	f := newFixtures(t)
	req := redirectRequest(query(pidQuery(claims(path{"given_name"})...)))
	selected := []presentation.Selection{sel("pid", f.pid, path{"given_name"})}

	rapid.Check(t, func(t *rapid.T) {
		s, err := presentation.NewSession(sessionID, req, policy, f.candidates(), nil)
		if err != nil {
			t.Fatal(err)
		}
		selections := rapid.IntRange(2, 16).Draw(t, "selections")
		for range selections {
			if err := s.Select(selected, nil); err != nil {
				t.Fatal(err)
			}
		}
		snapshot := s.Snapshot()
		stale := rapid.Uint64Range(0, snapshot.Version-1).Draw(t, "stale approval")
		if err := s.Approve(stale); !errors.Is(err, presentation.ErrStale) {
			t.Fatalf("stale approval: %v", err)
		}
		if _, err := s.Presentations(); !errors.Is(err, presentation.ErrState) {
			t.Fatalf("presentations exposed without consent: %v", err)
		}
		if s.State() != presentation.StateSelected || !reflect.DeepEqual(s.Snapshot(), snapshot) {
			t.Fatal("refused approval changed the session")
		}
		if err := s.Approve(snapshot.Version); err != nil {
			t.Fatal(err)
		}

		outcome := rapid.SampledFrom([]presentation.Outcome{
			presentation.OutcomeDelivered, presentation.OutcomeUndelivered, presentation.OutcomeUnknown,
		}).Draw(t, "delivery outcome")
		event, err := s.Complete(outcome)
		if err != nil || (event != nil) != (outcome == presentation.OutcomeDelivered) {
			t.Fatalf("completion for %v: event=%v, err=%v", outcome, event, err)
		}
		for _, next := range rapid.SliceOfN(rapid.Bool(), 1, 12).Draw(t, "terminal attempts") {
			if next {
				_, err = s.Decline(presentation.DeclineReasonDenied)
			} else {
				_, err = s.Complete(presentation.OutcomeDelivered)
			}
			if !errors.Is(err, presentation.ErrState) || s.State() != presentation.StateClosed || s.Outcome() != outcome {
				t.Fatalf("closed session changed: state %v, outcome %v, error %v", s.State(), s.Outcome(), err)
			}
		}
	})
}
