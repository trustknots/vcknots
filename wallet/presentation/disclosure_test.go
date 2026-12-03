package presentation_test

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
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
