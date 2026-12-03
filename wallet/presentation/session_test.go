package presentation_test

import (
	"errors"
	"maps"
	"math"
	"reflect"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/testkit"
	"github.com/trustknots/vcknots/wallet/presentation"
)

func sel(queryID string, c credential.Credential, disclose ...path) presentation.Selection {
	return presentation.Selection{QueryID: queryID, CredentialID: c.ID(), Disclose: disclose}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestSessionTransitions(t *testing.T) {
	f := newFixtures(t)
	req := redirectRequest(query(pidQuery(claims(path{"given_name"})...)))
	given := []presentation.Selection{sel("pid", f.pid, path{"given_name"})}
	reach := map[string]func(*presentation.Session){
		"Refused":  func(*presentation.Session) {},
		"Open":     func(*presentation.Session) {},
		"Selected": func(s *presentation.Session) { must(t, s.Select(given, nil)) },
		"Approved": func(s *presentation.Session) { must(t, s.Select(given, nil)); must(t, s.Approve(1)) },
		"Closed after Complete": func(s *presentation.Session) {
			must(t, s.Select(given, nil))
			must(t, s.Approve(1))
			_, err := s.Complete(presentation.OutcomeDelivered)
			must(t, err)
		},
		"Closed after Decline": func(s *presentation.Session) {
			_, err := s.Decline(presentation.DeclineReasonDenied)
			must(t, err)
		},
	}
	ops := map[string]func(*presentation.Session) error{
		"Restore": func(s *presentation.Session) error {
			_, err := s.Restore(presentation.Snapshot{Version: 2, Selections: given})
			return err
		},
		"Declined":      func(s *presentation.Session) error { _, err := s.Declined(); return err },
		"Select":        func(s *presentation.Session) error { return s.Select(given, nil) },
		"View":          func(s *presentation.Session) error { _, err := s.View(); return err },
		"Approve":       func(s *presentation.Session) error { return s.Approve(s.Snapshot().Version) },
		"Presentations": func(s *presentation.Session) error { _, err := s.Presentations(); return err },
		"Decline":       func(s *presentation.Session) error { _, err := s.Decline(presentation.DeclineReasonDenied); return err },
		"Complete": func(s *presentation.Session) error {
			_, err := s.Complete(presentation.OutcomeDelivered)
			return err
		},
	}
	allowed := map[string]map[string]presentation.State{
		"Refused":              {"Decline": presentation.StateClosed},
		"Closed after Decline": {"Declined": presentation.StateClosed},
		"Open":                 {"Select": presentation.StateSelected, "Decline": presentation.StateClosed, "Restore": presentation.StateOpen},
		"Selected":             {"Select": presentation.StateSelected, "View": presentation.StateSelected, "Approve": presentation.StateApproved, "Decline": presentation.StateClosed},
		"Approved":             {"View": presentation.StateApproved, "Presentations": presentation.StateApproved, "Decline": presentation.StateClosed, "Complete": presentation.StateClosed},
	}
	for from, setup := range reach {
		for name, op := range ops {
			t.Run(from+"/"+name, func(t *testing.T) {
				s := mustSession(t, req, f.candidates())
				if from == "Refused" {
					var err error
					s, err = presentation.NewRefusedSession(sessionID, req, presentation.DeclineReasonInvalidRequest)
					must(t, err)
				}
				setup(s)
				state, outcome, snapshot := s.State(), s.Outcome(), s.Snapshot()
				err := op(s)
				if want, ok := allowed[from][name]; ok {
					if want == presentation.StateClosed && name != "Declined" {
						outcome = map[string]presentation.Outcome{"Decline": presentation.OutcomeDeclined, "Complete": presentation.OutcomeDelivered}[name]
					}
					if err != nil || s.State() != want || s.Outcome() != outcome {
						t.Fatalf("%s from %s = %v, state %d, outcome %d; want nil, state %d, outcome %d", name, from, err, s.State(), s.Outcome(), want, outcome)
					}
					return
				}
				if !errors.Is(err, presentation.ErrState) {
					t.Fatalf("%s from %s = %v, want ErrState", name, from, err)
				}
				if s.State() != state || s.Outcome() != outcome || !reflect.DeepEqual(s.Snapshot(), snapshot) {
					t.Fatalf("refused %s changed the Session: state %d→%d, outcome %d→%d", name, state, s.State(), outcome, s.Outcome())
				}
			})
		}
	}
}

func TestSessionOutcomes(t *testing.T) {
	f := newFixtures(t)
	req := redirectRequest(query(presentation.CredentialQuery{ID: "pid", Format: sdjwt, Claims: claims(path{"given_name"}), Multiple: true}))
	approved := func(t *testing.T) *presentation.Session {
		s := mustSession(t, req, f.candidates())
		must(t, s.Select([]presentation.Selection{sel("pid", f.pid, path{"given_name"}), sel("pid", f.pid2, path{"given_name"})}, nil))
		must(t, s.Approve(1))
		return s
	}
	for _, o := range []presentation.Outcome{presentation.OutcomeDelivered, presentation.OutcomeUndelivered, presentation.OutcomeUnknown} {
		s := approved(t)
		ev, err := s.Complete(o)
		if err != nil || s.State() != presentation.StateClosed || s.Outcome() != o {
			t.Fatalf("Complete(%d) = %v, state %d, outcome %d", o, err, s.State(), s.Outcome())
		}
		want := &presentation.Presented{SessionID: sessionID, VerifierID: req.Verifier.Authentications[0].ClientID, CredentialIDs: []credential.ID{f.pid.ID(), f.pid2.ID()}}
		if o != presentation.OutcomeDelivered {
			want = nil
		}
		if !reflect.DeepEqual(ev, want) {
			t.Fatalf("Complete(%d) event = %+v, want %+v", o, ev, want)
		}
	}
	for _, o := range []presentation.Outcome{0, presentation.OutcomeDeclined} {
		s := approved(t)
		_, err := s.Complete(o)
		assertError(t, err, errArgument)
		if s.State() != presentation.StateApproved {
			t.Fatalf("Complete(%d) = %v, state %d; want ErrInvalid, Approved", o, err, s.State())
		}
	}

	s := approved(t)
	ev, err := s.Decline(0)
	if err != nil || s.Outcome() != presentation.OutcomeDeclined || ev != (presentation.Declined{SessionID: sessionID, Reason: presentation.DeclineReasonDenied}) {
		t.Fatalf("Decline = %+v, %v, outcome %d", ev, err, s.Outcome())
	}
}

// A Verifier controls its client_id and nonce, so two Sessions it gives both must keep their own IDs.
func TestSessionIDAssigned(t *testing.T) {
	f := newFixtures(t)
	req := redirectRequest(query(pidQuery(claims(path{"given_name"})...)))
	a, err := presentation.NewSession("a", req, policy, f.candidates(), nil)
	must(t, err)
	b, err := presentation.NewSession("b", req, policy, f.candidates(), nil)
	must(t, err)
	if a.ID() != "a" || b.ID() != "b" {
		t.Fatalf("IDs %q, %q; want a, b", a.ID(), b.ID())
	}
}

func TestApproveStaleRefused(t *testing.T) {
	f := newFixtures(t)
	s := mustSession(t, redirectRequest(query(pidQuery(claims(path{"given_name"})...))), f.candidates())
	must(t, s.Select([]presentation.Selection{sel("pid", f.pid, path{"given_name"})}, nil))
	must(t, s.Select([]presentation.Selection{sel("pid", f.pid2, path{"given_name"})}, nil))
	for _, v := range []uint64{0, 1, 3} {
		if err := s.Approve(v); !errors.Is(err, presentation.ErrStale) || s.State() != presentation.StateSelected {
			t.Fatalf("Approve(%d) = %v, state %d; want ErrStale, Selected", v, err, s.State())
		}
	}
	must(t, s.Approve(2))
	got, err := s.Presentations()
	must(t, err)
	if len(got["pid"]) != 1 || got["pid"][0].CredentialID != f.pid2.ID() {
		t.Fatalf("Presentations() = %+v, want the second selection", got)
	}
}

func TestRestoreSnapshotVersion(t *testing.T) {
	f := newFixtures(t)
	s := mustSession(t, redirectRequest(query(pidQuery(claims(path{"given_name"})...))), f.candidates())
	for _, version := range []uint64{0, 2, math.MaxUint64} {
		restored, err := s.Restore(presentation.Snapshot{Version: version, Selections: []presentation.Selection{sel("pid", f.pid, path{"given_name"})}})
		if version == 0 {
			if !errors.Is(err, presentation.ErrState) {
				t.Fatalf("zero snapshot version restored: %v", err)
			}
			continue
		}
		if err != nil || restored.Snapshot().Version != version || s.State() != presentation.StateOpen {
			t.Fatalf("restore=%v err=%v", restored, err)
		}
		if version == math.MaxUint64 {
			if err := restored.Select(restored.Snapshot().Selections, nil); !errors.Is(err, presentation.ErrState) || restored.Snapshot().Version != version {
				t.Fatalf("snapshot version wrapped: %v", err)
			}
		}
		if err := restored.Approve(version); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPresentMatchesApproved(t *testing.T) {
	f := newFixtures(t)
	req := redirectRequest(query(pidQuery(claims(path{"address", "postal_code"})...), presentation.CredentialQuery{ID: "diploma", Format: jwtvc}))
	req.TransactionData = []presentation.TransactionData{{Type: "payment", CredentialIDs: []string{"pid"}, Encoded: "e30", HashAlgorithms: []string{"sha-256"}}}
	s := mustSession(t, req, f.candidates())
	sels := []presentation.Selection{sel("pid", f.pid, path{"address", "postal_code"}), sel("diploma", f.diploma)}
	sels[0].TransactionData = []int{0}
	must(t, s.Select(sels, nil))
	must(t, s.Approve(1))

	got, err := s.Presentations()
	must(t, err)
	want := map[string][]presentation.Presentation{}
	for _, sel := range s.Snapshot().Selections {
		want[sel.QueryID] = append(want[sel.QueryID], presentation.Presentation{
			QueryID: sel.QueryID, CredentialID: sel.CredentialID, Disclosed: sel.Disclosed, KeyBound: sel.KeyBinding,
		})
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Presentations() = %+v\nwant the approved snapshot %+v", got, want)
	}
	if !got["pid"][0].KeyBound || got["diploma"][0].KeyBound {
		t.Fatalf("KeyBound = %t, %t; want true only for the query that requires holder binding", got["pid"][0].KeyBound, got["diploma"][0].KeyBound)
	}
}

func TestPresentationsKeyedByQuery(t *testing.T) {
	f := newFixtures(t)
	one := pidQuery(claims(path{"given_name"})...)
	many := one
	many.Multiple = true
	both := []presentation.Selection{sel("pid", f.pid, path{"given_name"}), sel("pid", f.pid2, path{"given_name"})}

	s := mustSession(t, redirectRequest(query(one)), f.candidates())
	if err := s.Select(both, nil); !errors.Is(err, presentation.ErrUnsatisfied) {
		t.Fatalf("two credentials for a single query: Select() = %v, want ErrUnsatisfied", err)
	}
	if err := s.Select(append(both[:1:1], both[0]), nil); !errors.Is(err, presentation.ErrUnsatisfied) {
		t.Fatalf("one credential twice: Select() = %v, want ErrUnsatisfied", err)
	}

	s = mustSession(t, redirectRequest(query(many, presentation.CredentialQuery{ID: "diploma", Format: jwtvc})), f.candidates())
	must(t, s.Select(append(both, sel("diploma", f.diploma)), nil))
	must(t, s.Approve(1))
	got, err := s.Presentations()
	must(t, err)
	keys := slices.Sorted(maps.Keys(got))
	ids := func(ps []presentation.Presentation) []credential.ID {
		out := make([]credential.ID, len(ps))
		for i, p := range ps {
			out[i] = p.CredentialID
		}
		return out
	}
	if !slices.Equal(keys, []string{"diploma", "pid"}) ||
		!slices.Equal(ids(got["pid"]), []credential.ID{f.pid.ID(), f.pid2.ID()}) ||
		!slices.Equal(ids(got["diploma"]), []credential.ID{f.diploma.ID()}) {
		t.Fatalf("Presentations() = %+v", got)
	}
}

// TestSessionCopiesAtItsBoundary changes what NewSession and Select took or an accessor returned,
// then compares every accessor with a Session built from its own fixtures.
func TestSessionCopiesAtItsBoundary(t *testing.T) {
	request := func() presentation.Request {
		q := pidQuery(presentation.ClaimsQuery{ID: "given", Path: path{"given_name"}, Values: []any{"Erika"}})
		q.ClaimSets = [][]string{{"given"}}
		q.TrustedAuthorities = []presentation.TrustedAuthoritiesQuery{{Type: "etsi_tl", Values: []string{"https://lotl.example"}}}
		req := redirectRequest(query(q))
		req.Query.CredentialSets = []presentation.CredentialSetQuery{{Options: [][]string{{"pid"}}, Required: true}}
		req.Verifier.Authentications[0].Identity = []presentation.IdentityClaim{{Attribute: "organization", Value: "Verifier", Source: presentation.SourceCertificate}}
		req.TransactionData = []presentation.TransactionData{{Type: "payment", CredentialIDs: []string{"pid"}, Encoded: "e30", HashAlgorithms: []string{"sha-256"}}}
		req.Algorithms = map[string][]string{sdjwt: {"ES256"}}
		testkit.SetMissing(t, reflect.ValueOf(&req).Elem())
		req.Origin = ""
		return req
	}
	selections := func(f fixtures) []presentation.Selection {
		s := sel("pid", f.pid, path{"given_name"})
		s.TransactionData = []int{0}
		return []presentation.Selection{s}
	}
	type session struct {
		*presentation.Session
		req  presentation.Request
		sels []presentation.Selection
	}
	approved := func(t *testing.T, f fixtures) session {
		s := session{req: request(), sels: selections(f)}
		s.Session = mustSession(t, s.req, f.candidates())
		must(t, s.Select(s.sels, []int{0}))
		must(t, s.Approve(1))
		return s
	}
	returned := func(t *testing.T, s *presentation.Session) []any {
		v, err := s.View()
		must(t, err)
		p, err := s.Presentations()
		must(t, err)
		return []any{s.Request(), s.Matches(), s.Snapshot(), v, p}
	}
	tests := []struct {
		name  string
		value func(*testing.T, session) any
	}{
		{"Request", func(_ *testing.T, s session) any { return s.Request() }},
		{"Matches", func(_ *testing.T, s session) any { return s.Matches() }},
		{"Snapshot", func(_ *testing.T, s session) any { return s.Snapshot() }},
		{"View", func(t *testing.T, s session) any {
			v, err := s.View()
			must(t, err)
			return v
		}},
		{"Presentations", func(t *testing.T, s session) any {
			p, err := s.Presentations()
			must(t, err)
			return p
		}},
		{"NewSession and Select inputs", func(_ *testing.T, s session) any { return []any{s.req, s.sels} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := returned(t, approved(t, newFixtures(t)).Session)
			s := approved(t, newFixtures(t))
			v := reflect.ValueOf(tt.value(t, s))
			changed := reflect.New(v.Type()).Elem()
			changed.Set(v)
			testkit.SetChanged(t, changed)
			if got := returned(t, s.Session); !reflect.DeepEqual(got, want) {
				t.Fatalf("a write through %s reached the Session:\n got %+v\nwant %+v", tt.name, got, want)
			}
		})
	}
	t.Run("candidate Authorities, which only Select reads", func(t *testing.T) {
		f := newFixtures(t)
		q := pidQuery(claims(path{"given_name"})...)
		q.TrustedAuthorities = []presentation.TrustedAuthoritiesQuery{{Type: "aki", Values: []string{"pid2-aki"}}}
		cs := f.candidates()
		s := mustSession(t, redirectRequest(query(q)), cs)
		cs[1].Authorities["aki"][0] = "changed"
		if err := s.Select([]presentation.Selection{sel("pid", f.pid2, path{"given_name"})}, nil); err != nil {
			t.Fatalf("Select after a write to the Authorities NewSession took: %v", err)
		}
	})
}
