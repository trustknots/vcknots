package presentation_test

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strconv"
	"testing"

	"github.com/trustknots/vcknots/wallet/presentation"
	"pgregory.net/rapid"
)

func TestPresentationMatchesExactIntegerProperty(t *testing.T) {
	rapid.Check(t, func(check *rapid.T) {
		n := rapid.Uint64Range(1<<53, math.MaxUint64-1).Draw(check, "integer")
		sign := ""
		if rapid.Bool().Draw(check, "negative") {
			sign = "-"
		}
		text := sign + strconv.FormatUint(n, 10)
		held := pidSpec("integer")
		held.claims["age_in_years"] = json.Number(text + "0e-1")
		c := accept(t, held)
		for _, tc := range []struct {
			value any
			found bool
		}{{json.Number(text), true}, {json.Number(sign + strconv.FormatUint(n+1, 10)), false}, {text, false}} {
			q := pidQuery(presentation.ClaimsQuery{Path: path{"age_in_years"}, Values: []any{tc.value}})
			s, err := presentation.NewSession(sessionID, redirectRequest(query(q)), policy, []presentation.Candidate{{Credential: c}}, nil)
			if err != nil {
				check.Fatal(err)
			}
			if got := len(s.Matches().Queries[0].Answers) > 0; got != tc.found {
				check.Fatalf("integer %s matches %T(%v) = %t, want %t", text, tc.value, tc.value, got, tc.found)
			}
		}
	})
}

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
		if _, err := s.ApprovedSelections(); !errors.Is(err, presentation.ErrState) {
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
