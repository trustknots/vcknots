package presentation_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	formatjwtvc "github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
)

const (
	vcType     = "https://www.w3.org/2018/credentials#VerifiableCredential"
	alumniType = "https://example.org/examples#AlumniCredential"
)

func answerIDs(m presentation.QueryMatch) []credential.ID {
	var out []credential.ID
	for _, o := range m.Answers {
		if !slices.Contains(out, o.CredentialID) {
			out = append(out, o.CredentialID)
		}
	}
	return out
}

func TestMetaMatch(t *testing.T) {
	f := newFixtures(t)
	tests := []struct {
		name   string
		format string
		meta   map[string][][]string
		c      credential.Credential
		want   bool
	}{
		{"vct", sdjwt, map[string][][]string{"vct_values": {{"urn:eu:pid:1"}}}, f.pid, true},
		{"vct by aka_vcts", sdjwt, map[string][][]string{"vct_values": {{"urn:eu:pid"}}}, f.pid, true},
		{"vct among alternatives", sdjwt, map[string][][]string{"vct_values": {{"urn:other"}, {"urn:eu:pid"}}}, f.pid, true},
		{"other vct", sdjwt, map[string][][]string{"vct_values": {{"urn:other"}}}, f.pid, false},
		{"type_values AND-set", jwtvc, map[string][][]string{"type_values": {{vcType, alumniType}}}, f.diploma, true},
		{"type_values subset", jwtvc, map[string][][]string{"type_values": {{alumniType}}}, f.diploma, true},
		{"type_values AND-set with a type not held", jwtvc, map[string][][]string{"type_values": {{vcType, "https://example.org/examples#UniversityDegreeCredential"}}}, f.diploma, false},
		{"doctype", mdoc, map[string][][]string{"doctype_value": {{"org.iso.18013.5.1.mDL"}}}, f.mdl, true},
		{"other doctype", mdoc, map[string][][]string{"doctype_value": {{"eu.europa.ec.eudi.pid.1"}}}, f.mdl, false},
		{"key the credential lacks", sdjwt, map[string][][]string{"doctype_value": {{"urn:eu:pid:1"}}}, f.pid, false},
		{"no meta", sdjwt, nil, f.pid, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q := query(presentation.CredentialQuery{ID: "q", Format: tt.format, Meta: tt.meta})
			m := presentation.Match(q, []presentation.Candidate{{Credential: tt.c}})
			if got := len(m.Queries[0].Answers) == 1; got != tt.want {
				t.Fatalf("Match() answers = %+v, want match %t", m.Queries[0].Answers, tt.want)
			}
		})
	}
}

func TestMatchTrustedAuthorities(t *testing.T) {
	f := newFixtures(t)
	ta := func(as ...presentation.TrustedAuthoritiesQuery) presentation.Query {
		q := pidQuery()
		q.TrustedAuthorities = as
		return query(q)
	}
	aki := presentation.TrustedAuthoritiesQuery{Type: "aki", Values: []string{"pid-aki"}}
	candidateAKI := presentation.TrustedAuthoritiesQuery{Type: "aki", Values: []string{"pid2-aki"}}
	otherAKI := presentation.TrustedAuthoritiesQuery{Type: "aki", Values: []string{"other-aki"}}
	etsi := presentation.TrustedAuthoritiesQuery{Type: "etsi_tl", Values: []string{"https://lotl.example"}}
	unknown := presentation.TrustedAuthoritiesQuery{Type: "made_up", Values: []string{"x"}}
	tests := []struct {
		name        string
		q           presentation.Query
		want        []credential.ID
		unsupported []presentation.UnsupportedAuthority
	}{
		{"aki the verification established", ta(aki), []credential.ID{f.pid.ID()}, nil},
		{"aki the candidate adds", ta(candidateAKI), []credential.ID{f.pid2.ID()}, nil},
		{"aki not held", ta(otherAKI), nil, nil},
		{"etsi_tl", ta(etsi), []credential.ID{f.pid.ID(), f.pid2.ID()}, []presentation.UnsupportedAuthority{{QueryID: "pid", Type: "etsi_tl"}}},
		{"unknown type", ta(unknown), []credential.ID{f.pid.ID(), f.pid2.ID()}, []presentation.UnsupportedAuthority{{QueryID: "pid", Type: "made_up"}}},
		{
			"aki not held beside an unsupported type", ta(otherAKI, etsi, unknown, etsi),
			[]credential.ID{f.pid.ID(), f.pid2.ID()},
			[]presentation.UnsupportedAuthority{{QueryID: "pid", Type: "etsi_tl"}, {QueryID: "pid", Type: "made_up"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := presentation.Match(tt.q, f.candidates())
			if got := answerIDs(m.Queries[0]); !slices.Equal(got, tt.want) {
				t.Fatalf("answers = %v, want %v", got, tt.want)
			}
			if !reflect.DeepEqual(m.Unsupported, tt.unsupported) {
				t.Fatalf("Unsupported = %+v, want %+v", m.Unsupported, tt.unsupported)
			}
		})
	}
}

func TestMatchAdapterAuthorityTypes(t *testing.T) {
	f := newFixtures(t)
	q := pidQuery()
	q.TrustedAuthorities = []presentation.TrustedAuthoritiesQuery{{Type: "local-trust", Values: []string{"trusted"}}}
	request := query(q)
	candidates := f.candidates()
	candidates[0].Authorities = map[string][]string{"local-trust": {"trusted"}}
	request.AuthorityTypes = []string{"local-trust"}
	got := presentation.Match(request, candidates)
	if ids := answerIDs(got.Queries[0]); !slices.Equal(ids, []credential.ID{candidates[0].Credential.ID()}) || len(got.Unsupported) != 0 {
		t.Fatalf("explicit authority types: %+v", got)
	}
	request.AuthorityTypes = nil
	got = presentation.Match(request, candidates)
	if len(answerIDs(got.Queries[0])) <= 1 || len(got.Unsupported) != 1 {
		t.Fatalf("legacy authority types: %+v", got)
	}
}

// Every Answer Match lists is a Selection Select accepts.
func TestMatchOptionsSelectable(t *testing.T) {
	f := newFixtures(t)
	sets := pidQuery(
		presentation.ClaimsQuery{ID: "a", Path: path{"given_name"}},
		presentation.ClaimsQuery{ID: "b", Path: path{"family_name"}},
		presentation.ClaimsQuery{ID: "c", Path: path{"nationalities", nil}, Values: []any{"FR"}},
	)
	sets.ClaimSets = [][]string{{"a", "b"}, {"c"}}
	absent := pidQuery(
		presentation.ClaimsQuery{ID: "e", Path: path{"email"}},
		presentation.ClaimsQuery{ID: "g", Path: path{"given_name"}},
	)
	absent.ClaimSets = [][]string{{"e"}, {"e", "g"}}
	tests := []struct {
		name string
		q    presentation.CredentialQuery
		want []credential.ID
	}{
		{"no claim set resolves", absent, nil},
		{"pid", pidQuery(claims(path{"address"})...), []credential.ID{f.pid.ID(), f.pid2.ID()}},
		{"claim sets", sets, []credential.ID{f.pid.ID(), f.pid2.ID()}},
		{"no claims", presentation.CredentialQuery{ID: "any", Format: sdjwt}, []credential.ID{f.pid.ID(), f.pid2.ID(), f.unbound.ID()}},
		{"diploma", presentation.CredentialQuery{ID: "diploma", Format: jwtvc, Claims: claims(path{"credentialSubject", "alumniOf"})}, []credential.ID{f.diploma.ID()}},
		{"mdl", presentation.CredentialQuery{ID: "mdl", Format: mdoc, Claims: claims(path{mdlNS, "age_over_21"})}, []credential.ID{f.mdl.ID()}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := redirectRequest(query(tt.q))
			s := mustSession(t, req, f.candidates())
			m := s.Matches()
			if got := answerIDs(m.Queries[0]); !slices.Equal(got, tt.want) {
				t.Fatalf("answers = %v, want %v", got, tt.want)
			}
			for _, o := range m.Queries[0].Answers {
				s := mustSession(t, req, f.candidates())
				if err := s.Select([]presentation.Selection{{QueryID: tt.q.ID, CredentialID: o.CredentialID, Disclose: o.Disclose}}, nil); err != nil {
					t.Errorf("Select(answer %+v) = %v", o, err)
				}
			}
		})
	}
}

// Without transaction_data, every choice among the options Match lists, answered with its Answers, is a selection Select accepts.
func TestMatchSetsSelectable(t *testing.T) {
	f := newFixtures(t)
	q := query(
		pidQuery(claims(path{"given_name"})...),
		presentation.CredentialQuery{ID: "diploma", Format: jwtvc},
		presentation.CredentialQuery{ID: "mdl", Format: mdoc, Claims: claims(path{mdlNS, "age_over_21"})},
		presentation.CredentialQuery{ID: "email", Format: sdjwt, Claims: claims(path{"email"})},
	)
	q.CredentialSets = []presentation.CredentialSetQuery{
		{Options: [][]string{{"pid"}, {"pid", "diploma"}, {"email"}}, Required: true},
		{Options: [][]string{{"diploma"}, {"mdl", "email"}, {"mdl"}}},
	}
	req := redirectRequest(q)
	s := mustSession(t, req, f.candidates())
	m := s.Matches()
	want := []presentation.SetMatch{{Options: []int{0, 1}}, {Options: []int{0, 2}}}
	if !reflect.DeepEqual(m.Sets, want) {
		t.Fatalf("Sets = %+v, want %+v", m.Sets, want)
	}
	for _, a := range want[0].Options {
		for _, b := range slices.Concat(want[1].Options, []int{-1}) {
			chosen := q.CredentialSets[0].Options[a]
			if b >= 0 {
				chosen = slices.Concat(chosen, q.CredentialSets[1].Options[b])
			}
			var sels []presentation.Selection
			for _, qm := range m.Queries {
				if slices.Contains(chosen, qm.QueryID) {
					sels = append(sels, presentation.Selection{QueryID: qm.QueryID, CredentialID: qm.Answers[0].CredentialID, Disclose: qm.Answers[0].Disclose})
				}
			}
			if err := mustSession(t, req, f.candidates()).Select(sels, []int{a, b}); err != nil {
				t.Errorf("Select(choices %d, %d) = %v", a, b, err)
			}
		}
	}
}

// Match is exported, so a query NewSession would refuse matches nothing instead of panicking.
func TestMatchUnvalidatedQuery(t *testing.T) {
	f := newFixtures(t)
	q := pidQuery(presentation.ClaimsQuery{ID: "a", Path: path{"given_name"}})
	q.ClaimSets = [][]string{{"b"}}
	if m := presentation.Match(query(q), f.candidates()); len(m.Queries[0].Answers) != 0 {
		t.Fatalf("answers = %+v, want none for a claim set naming an unknown claim", m.Queries[0].Answers)
	}
}

func TestSelectionSatisfiesQuery(t *testing.T) {
	f := newFixtures(t)
	given := claims(path{"given_name"})
	withValues := func(p path, vs ...any) presentation.CredentialQuery {
		return pidQuery(presentation.ClaimsQuery{Path: p, Values: vs})
	}
	unboundOK := pidQuery(given...)
	unboundOK.RequireKeyBinding = false
	otherVCT := pidQuery(given...)
	otherVCT.Meta = map[string][][]string{"vct_values": {{"urn:other"}}}
	sets := pidQuery(
		presentation.ClaimsQuery{ID: "a", Path: path{"given_name"}},
		presentation.ClaimsQuery{ID: "b", Path: path{"family_name"}},
		presentation.ClaimsQuery{ID: "c", Path: path{"birthdate"}},
	)
	sets.ClaimSets = [][]string{{"a", "b"}, {"c"}}
	diploma := presentation.CredentialQuery{ID: "diploma", Format: jwtvc, Claims: claims(path{"credentialSubject", "alumniOf"})}
	pidOrDiploma := func(required bool) presentation.Query {
		q := query(pidQuery(given...), diploma)
		q.CredentialSets = []presentation.CredentialSetQuery{{Options: [][]string{{"pid"}, {"diploma"}}, Required: required}}
		return q
	}
	pidThenDiploma := func(diplomaRequired bool) presentation.Query {
		q := query(pidQuery(given...), diploma)
		q.CredentialSets = []presentation.CredentialSetQuery{{Options: [][]string{{"pid"}}, Required: true}, {Options: [][]string{{"diploma"}}, Required: diplomaRequired}}
		return q
	}
	pidOrPidAndDiploma := query(pidQuery(given...), diploma)
	pidOrPidAndDiploma.CredentialSets = []presentation.CredentialSetQuery{{Options: [][]string{{"pid"}, {"pid", "diploma"}}, Required: true}}
	pidAndDiploma := query(pidQuery(given...), diploma)
	pidAndDiploma.CredentialSets = []presentation.CredentialSetQuery{{Options: [][]string{{"pid", "diploma"}}, Required: true}}
	sharing := query(pidQuery(given...), diploma, presentation.CredentialQuery{ID: "mdl", Format: mdoc, Claims: claims(path{mdlNS, "age_over_21"})})
	sharing.CredentialSets = []presentation.CredentialSetQuery{{Options: [][]string{{"pid"}, {"pid", "diploma"}}, Required: true}, {Options: [][]string{{"diploma"}, {"mdl"}}, Required: true}}
	pidDiplomaMDL := []presentation.Selection{sel("pid", f.pid, path{"given_name"}), sel("diploma", f.diploma), sel("mdl", f.mdl, path{mdlNS, "age_over_21"})}
	td := []presentation.TransactionData{{Type: "payment", CredentialIDs: []string{"pid"}, Encoded: "e30", HashAlgorithms: []string{"sha-256"}}}
	withTD := func(s presentation.Selection, i ...int) presentation.Selection { s.TransactionData = i; return s }

	tests := []struct {
		name    string
		q       presentation.Query
		td      []presentation.TransactionData
		sels    []presentation.Selection
		choices []int
		want    error
	}{
		{"pid", query(pidQuery(given...)), nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"})}, nil, nil},
		{"another pid", query(pidQuery(given...)), nil, []presentation.Selection{sel("pid", f.pid2, path{"given_name"})}, nil, nil},
		{"unbound pid, binding required", query(pidQuery(given...)), nil, []presentation.Selection{sel("pid", f.unbound, path{"given_name"})}, nil, presentation.ErrUnsatisfied},
		{"unbound pid, binding not required", query(unboundOK), nil, []presentation.Selection{sel("pid", f.unbound, path{"given_name"})}, nil, nil},
		{"wrong format", query(pidQuery()), nil, []presentation.Selection{sel("pid", f.diploma)}, nil, presentation.ErrUnsatisfied},
		{"wrong vct", query(otherVCT), nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"})}, nil, presentation.ErrUnsatisfied},
		{"claim absent", query(pidQuery(claims(path{"email"})...)), nil, []presentation.Selection{sel("pid", f.pid)}, nil, presentation.ErrUnsatisfied},
		{"over-disclosed", query(pidQuery(given...)), nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"}, path{"family_name"})}, nil, presentation.ErrUnsatisfied},
		{"under-disclosed", query(pidQuery(given...)), nil, []presentation.Selection{sel("pid", f.pid)}, nil, presentation.ErrUnsatisfied},
		{"value matches", query(withValues(path{"age_over_18"}, true)), nil, []presentation.Selection{sel("pid", f.pid, path{"age_over_18"})}, nil, nil},
		{"value differs", query(withValues(path{"age_over_18"}, false)), nil, []presentation.Selection{sel("pid", f.pid, path{"age_over_18"})}, nil, presentation.ErrUnsatisfied},
		{"value of another type", query(withValues(path{"age_over_18"}, "true")), nil, []presentation.Selection{sel("pid", f.pid, path{"age_over_18"})}, nil, presentation.ErrUnsatisfied},
		{"integer value against a decoded number", query(withValues(path{"age_in_years"}, 62)), nil, []presentation.Selection{sel("pid", f.pid, path{"age_in_years"})}, nil, nil},
		{"first claim set", query(sets), nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"}, path{"family_name"})}, nil, nil},
		{"second claim set", query(sets), nil, []presentation.Selection{sel("pid", f.pid, path{"birthdate"})}, nil, nil},
		{"part of a claim set", query(sets), nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"})}, nil, presentation.ErrUnsatisfied},
		{"object with its sub-claims", query(pidQuery(claims(path{"address"})...)), nil, []presentation.Selection{sel("pid", f.pid, path{"address"}, path{"address", "street_address"}, path{"address", "postal_code"})}, nil, nil},
		{"object without its sub-claims", query(pidQuery(claims(path{"address"})...)), nil, []presentation.Selection{sel("pid", f.pid, path{"address"})}, nil, presentation.ErrUnsatisfied},
		{"sub-claim", query(pidQuery(claims(path{"address", "postal_code"})...)), nil, []presentation.Selection{sel("pid", f.pid, path{"address", "postal_code"})}, nil, nil},
		{"array element by index", query(pidQuery(claims(path{"nationalities", 1})...)), nil, []presentation.Selection{sel("pid", f.pid, path{"nationalities", 1})}, nil, nil},
		{"every array element", query(pidQuery(claims(path{"nationalities", nil})...)), nil, []presentation.Selection{sel("pid", f.pid, path{"nationalities", 0}, path{"nationalities", 1})}, nil, nil},
		{"one of every array element", query(pidQuery(claims(path{"nationalities", nil})...)), nil, []presentation.Selection{sel("pid", f.pid, path{"nationalities", 0})}, nil, presentation.ErrUnsatisfied},
		{"the array element with the value", query(withValues(path{"nationalities", nil}, "FR")), nil, []presentation.Selection{sel("pid", f.pid, path{"nationalities", 1})}, nil, nil},
		{"not selectable", query(diploma), nil, []presentation.Selection{sel("diploma", f.diploma)}, nil, nil},
		{"mdoc", query(presentation.CredentialQuery{ID: "mdl", Format: mdoc, Claims: claims(path{mdlNS, "age_over_21"})}), nil, []presentation.Selection{sel("mdl", f.mdl, path{mdlNS, "age_over_21"})}, nil, nil},
		{"credential not offered", query(pidQuery(given...)), nil, []presentation.Selection{{QueryID: "pid", CredentialID: "nope", Disclose: []credential.ClaimPath{{"given_name"}}}}, nil, presentation.ErrUnsatisfied},
		{"unknown query", query(pidQuery(given...)), nil, []presentation.Selection{sel("other", f.pid, path{"given_name"})}, nil, presentation.ErrUnsatisfied},
		{"nothing selected", query(pidQuery(given...)), nil, nil, nil, presentation.ErrUnsatisfied},
		{"one query of two unanswered", query(pidQuery(given...), diploma), nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"})}, nil, presentation.ErrUnsatisfied},
		{"two options of one set", pidOrDiploma(true), nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"}), sel("diploma", f.diploma)}, []int{0}, presentation.ErrUnsatisfied},
		{"wider option holding a narrower one", pidOrPidAndDiploma, nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"}), sel("diploma", f.diploma)}, []int{1}, nil},
		{"narrower option inside a wider one", pidOrPidAndDiploma, nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"})}, []int{0}, nil},
		{"required set by one option", pidOrDiploma(true), nil, []presentation.Selection{sel("diploma", f.diploma)}, []int{1}, nil},
		{"optional set unanswered", pidThenDiploma(false), nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"})}, []int{0, -1}, nil},
		{"required set unanswered", pidThenDiploma(true), nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"})}, []int{0, -1}, presentation.ErrUnsatisfied},
		{"option answered in part", pidAndDiploma, nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"})}, []int{0}, presentation.ErrUnsatisfied},
		{"option answered whole", pidAndDiploma, nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"}), sel("diploma", f.diploma)}, []int{0}, nil},
		{"options sharing a query across sets", sharing, nil, pidDiplomaMDL, []int{1, 1}, nil},
		{"shared query, a query outside the chosen options", sharing, nil, pidDiplomaMDL, []int{1, 0}, presentation.ErrUnsatisfied},
		{"choice for a set the query lacks", query(pidQuery(given...)), nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"})}, []int{0}, presentation.ErrUnsatisfied},
		{"no choice for a query with credential_sets", pidOrDiploma(true), nil, []presentation.Selection{sel("diploma", f.diploma)}, nil, presentation.ErrUnsatisfied},
		{"choice below -1 for an optional set", pidThenDiploma(false), nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"})}, []int{0, -2}, presentation.ErrUnsatisfied},
		{"choice beyond the set's options", pidOrDiploma(true), nil, []presentation.Selection{sel("pid", f.pid, path{"given_name"})}, []int{2}, presentation.ErrUnsatisfied},
		{"transaction data authorized", query(pidQuery(given...)), td, []presentation.Selection{withTD(sel("pid", f.pid, path{"given_name"}), 0)}, nil, nil},
		{"transaction data left unauthorized", query(pidQuery(given...)), td, []presentation.Selection{sel("pid", f.pid, path{"given_name"})}, nil, presentation.ErrUnsatisfied},
		{"transaction data authorized twice", query(pidQuery(given...)), td, []presentation.Selection{withTD(sel("pid", f.pid, path{"given_name"}), 0, 0)}, nil, presentation.ErrUnsatisfied},
		{"transaction data out of range", query(pidQuery(given...)), td, []presentation.Selection{withTD(sel("pid", f.pid, path{"given_name"}), 1)}, nil, presentation.ErrUnsatisfied},
		{"transaction data for another query", pidOrDiploma(true), td, []presentation.Selection{withTD(sel("diploma", f.diploma), 0)}, []int{1}, presentation.ErrUnsatisfied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := redirectRequest(tt.q)
			req.TransactionData = tt.td
			s := mustSession(t, req, f.candidates())
			err := s.Select(tt.sels, tt.choices)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Select() = %v, want %v", err, tt.want)
			}
			if err != nil {
				if s.State() != presentation.StateOpen || len(s.Snapshot().Selections) != 0 {
					t.Fatalf("refused Select left state %d with %d selections", s.State(), len(s.Snapshot().Selections))
				}
				return
			}
			must(t, s.Approve(1))
			got, err := s.ApprovedSelections()
			must(t, err)
			if len(got) != len(tt.sels) {
				t.Fatalf("ApprovedSelections() = %+v, want %d selections", got, len(tt.sels))
			}
			for _, sel := range tt.sels {
				if !slices.ContainsFunc(got, func(approved presentation.Selection) bool {
					return approved.QueryID == sel.QueryID && approved.CredentialID == sel.CredentialID
				}) {
					t.Fatalf("ApprovedSelections() = %+v lacks %s for %q", got, sel.CredentialID, sel.QueryID)
				}
			}
		})
	}
}

func TestJWTTypeMetadataAdmissionAndMatch(t *testing.T) {
	private, ok := fixture.Key(t, jose.EdDSA).(ed25519.PrivateKey)
	if !ok {
		t.Fatal("EdDSA fixture did not supply an ed25519.PrivateKey")
	}
	jwk, err := (jose.JSONWebKey{Key: private.Public()}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	issuer := "did:jwk:" + base64.RawURLEncoding.EncodeToString(jwk)
	resolver, err := did.New(did.Options{Methods: []string{"jwk"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		types   []string
		context any
		want    bool
		extra   map[string]any
		meta    []string
	}{
		{"sample AND", []string{"VerifiableCredential", "UniversityDegreeCredential", "UniversityDegreeCredential"}, "https://www.w3.org/2018/credentials/v1", true, nil, nil},
		{"only VC", []string{"VerifiableCredential"}, "https://www.w3.org/2018/credentials/v1", false, nil, nil},
		{"only degree", []string{"UniversityDegreeCredential"}, "https://www.w3.org/2018/credentials/v1", false, nil, nil},
		{"different degree", []string{"VerifiableCredential", "OtherUniversityCredential"}, "https://www.w3.org/2018/credentials/v1", false, nil, nil},
		{"unknown context", []string{"VerifiableCredential", "UniversityDegreeCredential"}, "https://untrusted.example/context", false, nil, nil},
		{"invalid context", []string{"VerifiableCredential", "UniversityDegreeCredential"}, 42, false, nil, nil},
		{"protected context", []string{"VerifiableCredential", "UniversityDegreeCredential"}, []any{"https://www.w3.org/ns/credentials/v2", map[string]any{"VerifiableCredential": "urn:replacement"}}, false, nil, nil},
		{"shadow scope", []string{"UniversityDegreeCredential"}, map[string]any{"type": "@type", "A": map[string]any{"@id": "urn:A", "@context": map[string]any{"type": "urn:shadow"}}}, false, map[string]any{"@type": "A"}, []string{"urn:A"}},
		{"protected alias context", []string{"VerifiableCredential", "UniversityDegreeCredential"}, []any{"https://www.w3.org/2018/credentials/v1", map[string]any{"A": map[string]any{"@id": "urn:A", "@context": map[string]any{"type": "urn:shadow"}}}}, false, map[string]any{"@type": "A"}, []string{}},
		{"alias and nest", []string{"VerifiableCredential", "UniversityDegreeCredential"}, []any{"https://www.w3.org/2018/credentials/v1", map[string]any{"zKind": "@type", "bundle": "@nest"}}, true, map[string]any{"zKind": "urn:Alias", "bundle": map[string]any{"type": "urn:Nested"}}, []string{"UniversityDegreeCredential", vcType, "urn:Alias", "urn:Nested"}},
		{"late type alias", []string{"VerifiableCredential", "UniversityDegreeCredential", "A"}, []any{"https://www.w3.org/2018/credentials/v1", map[string]any{"A": map[string]any{"@id": "urn:A", "@context": map[string]any{"z": "@type"}}}}, true, map[string]any{"z": "urn:Late"}, []string{"UniversityDegreeCredential", vcType, "urn:A", "urn:Late"}},
		{"unknown alias context", []string{"VerifiableCredential", "UniversityDegreeCredential"}, []any{"https://www.w3.org/2018/credentials/v1", map[string]any{"A": map[string]any{"@id": "urn:A", "@context": "https://unpinned.example/context"}}}, false, map[string]any{"@type": "A"}, []string{}},
		{"invalid alias context", []string{"VerifiableCredential", "UniversityDegreeCredential"}, []any{"https://www.w3.org/2018/credentials/v1", map[string]any{"A": map[string]any{"@id": "urn:A", "@context": 42}}}, false, map[string]any{"@type": "A"}, []string{}},
		{"other node types excluded", []string{"VerifiableCredential", "UniversityDegreeCredential"}, "https://www.w3.org/2018/credentials/v1", true, map[string]any{"@graph": map[string]any{"@type": "urn:Child", "@context": "https://unpinned.example/context"}}, []string{"UniversityDegreeCredential", vcType}},
		{"root value", []string{"VerifiableCredential", "UniversityDegreeCredential"}, "https://www.w3.org/2018/credentials/v1", false, map[string]any{"@value": "text"}, []string{}},
		{"inherited input type", []string{"UniversityDegreeCredential"}, map[string]any{"type": "urn:field", "a": "@type", "A": map[string]any{"@id": "urn:A", "@context": map[string]any{"a": "urn:shadow"}}}, false, map[string]any{"a": "A", "@nest": map[string]any{"a": 42, "@type": "urn:Child"}}, []string{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fields := map[string]any{"@context": test.context, "type": test.types, "issuer": issuer, "credentialSubject": map[string]any{"given_name": "Alice", "degree": map[string]any{"name": "BSc"}}}
			for name, value := range test.extra {
				fields[name] = value
			}
			payload, err := json.Marshal(map[string]any{"vc": fields})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := jws.Sign(jose.EdDSA, map[string]any{"kid": issuer + "#0"}, payload, func(message []byte) ([]byte, error) { return ed25519.Sign(private, message), nil })
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := (formatjwtvc.Format{}).Parse(t.Context(), []byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			if len(test.meta) > 0 && test.name != "other node types excluded" {
				control := map[string]any{"@context": test.context, "type": test.types}
				for name, value := range test.extra {
					control[name] = value
				}
				controlRaw, err := json.Marshal(control)
				if err != nil {
					t.Fatal(err)
				}
				full, err := dataintegrity.Expand(controlRaw, dataintegrity.Contexts())
				if err != nil {
					t.Fatal(err)
				}
				var types []string
				for _, node := range full {
					if object, ok := node.(map[string]any); ok {
						if values, ok := object["@type"].([]any); ok {
							for _, value := range values {
								typ, ok := value.(string)
								if !ok {
									t.Fatalf("expanded @type entry = %T, want string", value)
								}
								types = append(types, typ)
							}
						}
					}
				}
				slices.Sort(types)
				types = slices.Compact(types)
				if !slices.Equal(types, test.meta) {
					t.Fatalf("full engine control types = %v; want %v", types, test.meta)
				}
			}
			path := filepath.Join(t.TempDir(), "credentials.db")
			repo, err := bolt.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := repo.Close(); err != nil {
					t.Error(err)
				}
			})
			options := wallet.Options{
				PresentationPolicy: policy, Repository: repo,
				Formats:      []wallet.Format{formatjwtvc.Format{}},
				KeyResolvers: []trust.KeyResolver{resolver},
				Now:          func() time.Time { return fixture.Now },
				CredentialPolicy: credential.Policy{
					Formats: []string{jwtvc}, SigningAlgorithms: []string{"EdDSA"}, DIDMethods: []string{"jwk"},
					Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionDID, Binding: credential.BindingMapping, Mapped: []string{issuer}}},
				},
			}
			w, err := wallet.New(options)
			if err != nil {
				t.Fatal(err)
			}
			event, err := w.Credentials().Import(t.Context(), []byte(raw), jwtvc)
			if err != nil {
				t.Fatal(err)
			}
			if err := repo.Close(); err != nil {
				t.Fatal(err)
			}
			repo, err = bolt.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			options.Repository = repo
			w, err = wallet.New(options)
			if err != nil {
				t.Fatal(err)
			}
			stored, err := w.Credentials().Get(t.Context(), event.ID)
			if err != nil {
				t.Fatal(err)
			}
			var claims credential.Claims
			claimsRaw, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			decoder := json.NewDecoder(bytes.NewReader(claimsRaw))
			decoder.UseNumber()
			if err := decoder.Decode(&claims); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(stored.ParsedCredential().Raw(), []byte(raw)) || !reflect.DeepEqual(stored.ParsedCredential().Claims, claims) || stored.Verification().Issuer.Value != issuer {
				t.Fatalf("stored raw/claims/verified issuer changed: %+v", stored.Record())
			}
			if test.meta != nil {
				if len(test.meta) == 0 {
					if len(stored.Meta()) != 0 || len(parsed.Meta) != 0 {
						t.Fatalf("unexpected persisted/parsed Meta: %v / %v", stored.Meta(), parsed.Meta)
					}
				} else if want := map[string][][]string{"type_values": {test.meta}}; !reflect.DeepEqual(stored.Meta(), want) || !reflect.DeepEqual(parsed.Meta, want) {
					t.Fatalf("persisted/parsed Meta = %v / %v; want %v", stored.Meta(), parsed.Meta, want)
				}
			}
			if test.name == "sample AND" {
				want := map[string][][]string{"type_values": {{"UniversityDegreeCredential", vcType}}}
				if !reflect.DeepEqual(stored.Meta(), want) {
					t.Fatalf("persisted Meta = %v, want %v", stored.Meta(), want)
				}
				for _, typ := range []string{"VerifiableCredential", "UniversityDegreeCredential", vcType} {
					if !slices.Contains(stored.ParsedCredential().Types, typ) {
						t.Fatalf("Types = %v; missing %s", stored.ParsedCredential().Types, typ)
					}
				}
			}
			if strings.Contains(test.name, "context") && len(stored.Meta()) != 0 {
				t.Fatalf("failed expansion fabricated Meta: %v", stored.Meta())
			}
			q := query(presentation.CredentialQuery{ID: "degree", Format: jwtvc, Meta: map[string][][]string{"type_values": {{vcType, "UniversityDegreeCredential"}}}})
			matched := presentation.Match(q, []presentation.Candidate{{Credential: stored}})
			if got := len(matched.Queries[0].Answers) > 0; got != test.want {
				t.Fatalf("Match = %+v; want %t; Meta=%v", matched, test.want, stored.Meta())
			}
			t.Logf("public admission, reopened store: Meta=%v; match=%t", stored.Meta(), test.want)
			parts := strings.Split(raw, ".")
			signature, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatal(err)
			}
			signature[0] ^= 1
			bad := []byte(parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(signature))
			if _, err := w.Credentials().Import(t.Context(), bad, jwtvc); !errors.Is(err, credential.ErrRefused) || !errors.Is(err, jws.ErrSignature) {
				t.Fatalf("tampered signature admission = %v", err)
			}
		})
	}
}
