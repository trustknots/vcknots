package presentation_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/presentation"
)

func TestQueryRefusals(t *testing.T) {
	f := newFixtures(t)
	withClaim := func(c presentation.ClaimsQuery) presentation.Query { return query(pidQuery(c)) }
	edit := func(e func(*presentation.CredentialQuery)) presentation.Query {
		q := pidQuery(claims(path{"given_name"})...)
		e(&q)
		return query(q)
	}
	withSets := func(sets ...presentation.CredentialSetQuery) presentation.Query {
		q := query(pidQuery(claims(path{"given_name"})...))
		q.CredentialSets = sets
		return q
	}
	tests := []struct {
		name string
		q    presentation.Query
		want error
	}{
		{"integer values", withClaim(presentation.ClaimsQuery{Path: path{"age_in_years"}, Values: []any{json.Number("62"), int64(62), float64(62)}}), nil},
		{"opaque query id", edit(func(q *presentation.CredentialQuery) { q.ID = "p i d" }), nil},
		{"empty id", edit(func(q *presentation.CredentialQuery) { q.ID = "" }), presentation.ErrMalformed},
		{"repeated id", query(pidQuery(), pidQuery()), presentation.ErrMalformed},
		{"no format", edit(func(q *presentation.CredentialQuery) { q.Format = "" }), presentation.ErrMalformed},
		{"empty meta alternative", edit(func(q *presentation.CredentialQuery) { q.Meta = map[string][][]string{"vct_values": {{}}} }), presentation.ErrMalformed},
		{"empty claims", edit(func(q *presentation.CredentialQuery) { q.Claims = []presentation.ClaimsQuery{} }), presentation.ErrMalformed},
		{"empty path", withClaim(presentation.ClaimsQuery{Path: path{}}), presentation.ErrMalformed},
		{"negative index", withClaim(presentation.ClaimsQuery{Path: path{"nationalities", -1}}), presentation.ErrMalformed},
		{"float index", withClaim(presentation.ClaimsQuery{Path: path{"nationalities", 1.0}}), presentation.ErrMalformed},
		{"empty values", withClaim(presentation.ClaimsQuery{Path: path{"given_name"}, Values: []any{}}), presentation.ErrMalformed},
		{"fractional value", withClaim(presentation.ClaimsQuery{Path: path{"age_in_years"}, Values: []any{62.5}}), presentation.ErrMalformed},
		{"integer beyond float64 precision", withClaim(presentation.ClaimsQuery{Path: path{"age_in_years"}, Values: []any{float64(1 << 54)}}), presentation.ErrMalformed},
		{"object value", withClaim(presentation.ClaimsQuery{Path: path{"address"}, Values: []any{map[string]any{}}}), presentation.ErrMalformed},
		{"claim sets without claim ids", edit(func(q *presentation.CredentialQuery) { q.ClaimSets = [][]string{{"a"}} }), presentation.ErrMalformed},
		{"claim set naming an unknown claim", edit(func(q *presentation.CredentialQuery) {
			q.Claims[0].ID = "a"
			q.ClaimSets = [][]string{{"a"}, {"b"}}
		}), presentation.ErrMalformed},
		{"repeated claim id", edit(func(q *presentation.CredentialQuery) {
			q.Claims = []presentation.ClaimsQuery{{ID: "a", Path: path{"given_name"}}, {ID: "a", Path: path{"family_name"}}}
		}), presentation.ErrMalformed},
		{"trusted authority without values", edit(func(q *presentation.CredentialQuery) {
			q.TrustedAuthorities = []presentation.TrustedAuthoritiesQuery{{Type: "aki"}}
		}), presentation.ErrMalformed},
		{"empty credential sets", withSets([]presentation.CredentialSetQuery{}...), presentation.ErrMalformed},
		{"credential set without options", withSets(presentation.CredentialSetQuery{Required: true}), presentation.ErrMalformed},
		{"option naming an unknown query", withSets(presentation.CredentialSetQuery{Options: [][]string{{"pid", "other"}}, Required: true}), presentation.ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := presentation.NewSession(sessionID, redirectRequest(tt.q), policy, f.candidates(), nil); !errors.Is(err, tt.want) {
				t.Fatalf("NewSession() = %v, want %v", err, tt.want)
			}
		})
	}
}

// A claims path pointer selects as OpenID4VP §7.1.1 says; an error matches nothing.
func TestClaimPathPointer(t *testing.T) {
	f := newFixtures(t)
	tests := []struct {
		name string
		p    path
		want []path
	}{
		{"index", path{"nationalities", 1}, []path{{"nationalities", 1}}},
		{"every element", path{"nationalities", nil}, []path{{"nationalities", 0}, {"nationalities", 1}}},
		{"index out of range", path{"nationalities", 5}, nil},
		{"key in a string", path{"given_name", "first"}, nil},
		{"key in an array", path{"nationalities", "first"}, nil},
		{"index into an object", path{"address", 0}, nil},
		{"every element of an object", path{"address", nil}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := presentation.Match(query(pidQuery(claims(tt.p)...)), []presentation.Candidate{{Credential: f.pid}})
			var got []path
			if len(m.Queries[0].Answers) > 0 {
				got = m.Queries[0].Answers[0].Disclose
			}
			if !equalPaths(got, tt.want) {
				t.Fatalf("Match() disclose = %v, want %v", got, tt.want)
			}
		})
	}
}
