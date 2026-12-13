package presentation_test

import (
	"errors"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
	"pgregory.net/rapid"
)

// equalPaths reports whether a and b hold the same paths in any order.
func equalPaths(a, b []credential.ClaimPath) bool {
	return len(a) == len(b) &&
		!slices.ContainsFunc(a, func(p credential.ClaimPath) bool { return !slices.ContainsFunc(b, p.Equal) }) &&
		!slices.ContainsFunc(b, func(p credential.ClaimPath) bool { return !slices.ContainsFunc(a, p.Equal) })
}

func TestSelectionDisclosableOnly(t *testing.T) {
	f := newFixtures(t)
	tests := []struct {
		name string
		q    presentation.CredentialQuery
		sel  presentation.Selection
	}{
		{"mandatory claim", pidQuery(claims(path{"given_name"})...), sel("pid", f.pid, path{"given_name"}, path{"vct"})},
		{"absent claim", pidQuery(claims(path{"given_name"})...), sel("pid", f.pid, path{"given_name"}, path{"email"})},
		{"path pattern", pidQuery(claims(path{"nationalities", nil})...), sel("pid", f.pid, path{"nationalities", nil})},
		{"not selectable", presentation.CredentialQuery{ID: "diploma", Format: jwtvc}, sel("diploma", f.diploma, path{"issuer"})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mustSession(t, redirectRequest(query(tt.q)), f.candidates())
			if err := s.Select([]presentation.Selection{tt.sel}, nil); !errors.Is(err, presentation.ErrNotDisclosable) {
				t.Fatalf("Select() = %v, want ErrNotDisclosable", err)
			}
			if s.State() != presentation.StateOpen {
				t.Fatalf("State() = %d, want Open", s.State())
			}
		})
	}
}

func TestDisclosureClosure(t *testing.T) {
	f := newFixtures(t)
	tests := []struct {
		name string
		q    presentation.CredentialQuery
		sel  presentation.Selection
		want []credential.ClaimPath
	}{
		{"mandatory added", pidQuery(claims(path{"given_name"})...), sel("pid", f.pid, path{"given_name"}), []credential.ClaimPath{{"given_name"}, {"vct"}}},
		{
			"requires added", pidQuery(claims(path{"address", "postal_code"})...), sel("pid", f.pid, path{"address", "postal_code"}),
			[]credential.ClaimPath{{"address", "postal_code"}, {"address"}, {"vct"}},
		},
		{
			"requires chain", pidQuery(claims(path{"place_of_birth", "locality", "name"})...), sel("pid", f.pid, path{"place_of_birth", "locality", "name"}),
			[]credential.ClaimPath{{"place_of_birth", "locality", "name"}, {"place_of_birth", "locality"}, {"place_of_birth"}, {"vct"}},
		},
		{
			"not selectable",
			presentation.CredentialQuery{ID: "diploma", Format: jwtvc},
			sel("diploma", f.diploma),
			[]credential.ClaimPath{{"credentialSubject"}, {"issuer"}, {"type"}},
		},
		{
			"nothing mandatory",
			presentation.CredentialQuery{ID: "mdl", Format: mdoc, Claims: claims(path{mdlNS, "age_over_21"})},
			sel("mdl", f.mdl, path{mdlNS, "age_over_21"}),
			[]credential.ClaimPath{{mdlNS, "age_over_21"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mustSession(t, redirectRequest(query(tt.q)), f.candidates())
			must(t, s.Select([]presentation.Selection{tt.sel}, nil))
			if got := s.Snapshot().Selections[0].Disclosed; !equalPaths(got, tt.want) {
				t.Fatalf("Disclosed = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestMatchedDisclosureDependenciesCanBeSelectedProperty(t *testing.T) {
	rapid.Check(t, func(check *rapid.T) {
		count := rapid.IntRange(2, 10).Draw(check, "number of dependent disclosures")
		held := spec{
			dataset: "dependent",
			format:  "dependent",
			claims:  credential.Claims{"mandatory": true, "unrelated": true},
			disclosure: credential.Disclosure{
				Selectable: true,
				Items:      []credential.DisclosableClaim{{Path: path{"unrelated"}}},
				Mandatory:  []path{{"mandatory"}},
			},
		}
		expected := []path{{"mandatory"}}
		for i := range count {
			name := strconv.Itoa(i)
			held.claims[name] = true
			item := credential.DisclosableClaim{Path: path{name}}
			if i+1 < count {
				item.Requires = []path{{strconv.Itoa(i + 1)}}
			}
			held.disclosure.Items = append(held.disclosure.Items, item)
			expected = append(expected, item.Path)
		}
		c := accept(t, held)
		q := presentation.CredentialQuery{ID: "query", Format: held.format, Claims: claims(path{"0"})}
		s, err := presentation.NewSession(sessionID, redirectRequest(query(q)), policy, []presentation.Candidate{{Credential: c}}, nil)
		if err != nil {
			check.Fatal(err)
		}
		answers := s.Matches().Queries[0].Answers
		if len(answers) != 1 || answers[0].CredentialID != c.ID() {
			check.Fatalf("unexpected matches: %+v", answers)
		}
		choice := sel(q.ID, c, answers[0].Disclose...)
		extra := sel(q.ID, c, append(slices.Clone(choice.Disclose), path{"unrelated"})...)
		if err := s.Select([]presentation.Selection{extra}, nil); !errors.Is(err, presentation.ErrUnsatisfied) || s.State() != presentation.StateOpen {
			check.Fatalf("unrelated disclosure changed selection: %v", err)
		}
		if err := s.Select([]presentation.Selection{choice}, nil); err != nil {
			check.Fatalf("could not select a matched answer: %v", err)
		}
		if err := s.Approve(s.Snapshot().Version); err != nil {
			check.Fatal(err)
		}
		approved, err := s.ApprovedSelections()
		if err != nil || len(approved) != 1 || approved[0].QueryID != q.ID || !equalPaths(approved[0].Disclosed, expected) {
			check.Fatalf("approved disclosures: %v, want %v, error %v", approved, expected, err)
		}
	})
}

func TestViewShowsDisclosed(t *testing.T) {
	f := newFixtures(t)
	req := redirectRequest(query(pidQuery(claims(path{"address", "postal_code"})...)))
	req.TransactionData = []presentation.TransactionData{{Type: "payment", CredentialIDs: []string{"pid"}, Encoded: "e30", HashAlgorithms: []string{"sha-256"}}}
	s := mustSession(t, req, f.candidates())
	choice := sel("pid", f.pid, path{"address", "postal_code"})
	choice.TransactionData = []int{0}
	must(t, s.Select([]presentation.Selection{choice}, nil))

	for _, approve := range []bool{false, true} {
		if approve {
			must(t, s.Approve(1))
		}
		v, err := s.View()
		must(t, err)
		item := presentation.ViewItem{
			QueryID:      "pid",
			CredentialID: string(f.pid.ID()),
			Display:      f.pid.Display(),
			Disclosed:    s.Snapshot().Selections[0].Disclosed,
			ClaimDisplay: f.pid.Verification().ClaimDisplay,
		}
		if v.Version != 1 || !reflect.DeepEqual(v.Verifier, req.Verifier) || !reflect.DeepEqual(v.TransactionData, req.TransactionData) ||
			!reflect.DeepEqual(v.Items, []presentation.ViewItem{item}) {
			t.Fatalf("View() = %+v\nwant item %+v", v, item)
		}
		if !equalPaths(v.Items[0].Disclosed, []credential.ClaimPath{{"address", "postal_code"}, {"address"}, {"vct"}}) {
			t.Fatalf("View Disclosed = %v, want the closure with the mandatory claim", v.Items[0].Disclosed)
		}
	}
}
