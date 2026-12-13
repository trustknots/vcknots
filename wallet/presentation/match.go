package presentation

import (
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
)

// Candidate is a credential instance that can be considered for a request.
type Candidate struct {
	Credential credential.Credential
	// Authorities adds trusted_authorities values, by type, to those Verification established.
	Authorities map[string][]string
	// RequireKeyBinding records a format requirement supplied by the Wallet.
	RequireKeyBinding bool
}

// Matches is what Match found for each Credential Query and credential_sets entry.
type Matches struct {
	Queries     []QueryMatch // in query order
	Sets        []SetMatch   // in credential_sets order
	Unsupported []UnsupportedAuthority
}

// QueryMatch lists the ways one Credential Query can be answered.
type QueryMatch struct {
	QueryID string
	Answers []Answer // claim-set order first, then candidate order
}

// SetMatch lists the options of one credential_sets entry whose every Credential Query has an Answer;
// it does not consider transaction_data.
type SetMatch struct {
	Options []int // indexes into CredentialSetQuery.Options
}

// Answer is one credential answering a query with one claim set.
type Answer struct {
	CredentialID credential.ID
	Disclose     []credential.ClaimPath // Disclosure Items to name in Selection.Disclose
}

// UnsupportedAuthority is a trusted_authorities type Match cannot judge; it filtered no candidate out.
type UnsupportedAuthority struct {
	QueryID, Type string
}

// Match returns the candidates and claim sets that answer each Credential Query
// and the answerable options for each credential_sets entry. Use Session.Select
// to check a concrete selection, including transaction data.
func Match(q Query, cs []Candidate) Matches {
	var m Matches
	for _, cq := range q.Credentials {
		qm := QueryMatch{QueryID: cq.ID}
		for _, set := range cq.claimSets() {
			for _, c := range cs {
				if !isEligible(cq, c, q.AuthorityTypes) {
					continue
				}
				elements, ok := resolve(set, c.Credential.ParsedCredential().Claims)
				if !ok {
					continue
				}
				o := Answer{CredentialID: c.Credential.ID(), Disclose: related(c.Credential.ParsedCredential().Disclosure, elements)}
				if !slices.ContainsFunc(qm.Answers, func(p Answer) bool { return p.CredentialID == o.CredentialID && equalPaths(p.Disclose, o.Disclose) }) {
					qm.Answers = append(qm.Answers, o)
				}
			}
		}
		m.Queries = append(m.Queries, qm)
		for _, a := range cq.TrustedAuthorities {
			u := UnsupportedAuthority{QueryID: cq.ID, Type: a.Type}
			if !evaluatesAuthority(q.AuthorityTypes, a.Type) && !slices.Contains(m.Unsupported, u) {
				m.Unsupported = append(m.Unsupported, u)
			}
		}
	}
	hasAnswer := map[string]bool{}
	for _, qm := range m.Queries {
		if len(qm.Answers) > 0 {
			hasAnswer[qm.QueryID] = true
		}
	}
	for _, set := range q.CredentialSets {
		var sm SetMatch
		for i, option := range set.Options {
			if !slices.ContainsFunc(option, func(id string) bool { return !hasAnswer[id] }) {
				sm.Options = append(sm.Options, i)
			}
		}
		m.Sets = append(m.Sets, sm)
	}
	return m
}

// isEligible reports whether c meets q's constraints other than its claims.
func isEligible(q CredentialQuery, c Candidate, authorityTypes []string) bool {
	return c.Credential.ParsedCredential().Format == q.Format &&
		(!(q.RequireKeyBinding || c.RequireKeyBinding) || c.Credential.BoundKey() != "") &&
		q.matchMeta(c.Credential.Meta()) &&
		matchAuthorities(q.TrustedAuthorities, c, authorityTypes)
}

// matchMeta applies Q1: for every key, some alternative is a subset of some set the credential holds.
func (c CredentialQuery) matchMeta(held map[string][][]string) bool {
	for k, alternatives := range c.Meta {
		if !slices.ContainsFunc(alternatives, func(a []string) bool {
			return slices.ContainsFunc(held[k], func(s []string) bool {
				return !slices.ContainsFunc(a, func(v string) bool { return !slices.Contains(s, v) })
			})
		}) {
			return false
		}
	}
	return true
}

func evaluatesAuthority(types []string, name string) bool {
	if types == nil {
		return name == "aki" || name == "openid_federation"
	}
	return slices.Contains(types, name)
}

// matchAuthorities reports whether a judged entry matches, or an entry Match cannot judge leaves it open.
func matchAuthorities(query []TrustedAuthoritiesQuery, c Candidate, authorityTypes []string) bool {
	if len(query) == 0 {
		return true
	}
	verified := c.Credential.Verification().Authorities
	held := func(t, v string) bool { return slices.Contains(verified[t], v) || slices.Contains(c.Authorities[t], v) }
	unjudged := false
	for _, a := range query {
		if !evaluatesAuthority(authorityTypes, a.Type) {
			unjudged = true
			continue
		}
		if slices.ContainsFunc(a.Values, func(v string) bool { return held(a.Type, v) }) {
			return true
		}
	}
	return unjudged
}

// resolve resolves set over claims to the concrete path of every element it selects, or
// false when a claim is absent or no element has an allowed value (OpenID4VP §6.4.1).
func resolve(set []ClaimsQuery, claims credential.Claims) ([]credential.ClaimPath, bool) {
	var out []credential.ClaimPath
	for _, q := range set {
		elements, ok := evaluate(claims, q.Path)
		if !ok {
			return nil, false
		}
		matched := false
		for _, e := range elements {
			if q.Values == nil || slices.ContainsFunc(q.Values, func(v any) bool { return equalClaimValue(e.value, v) }) {
				matched = true
				out = append(out, e.path)
			}
		}
		if !matched {
			return nil, false
		}
	}
	return out, true
}

type element struct {
	path  credential.ClaimPath
	value any
}

// evaluate evaluates path over claims left to right (OpenID4VP §7.1.1); any error is false.
func evaluate(claims credential.Claims, path credential.ClaimPath) ([]element, bool) {
	current := []element{{path: credential.ClaimPath{}, value: map[string]any(claims)}}
	for _, step := range path {
		var next []element
		for _, e := range current {
			switch s := step.(type) {
			case string:
				obj, ok := e.value.(map[string]any)
				if !ok {
					return nil, false
				}
				if v, ok := obj[s]; ok {
					next = append(next, element{path: appendPath(e.path, s), value: v})
				}
			case nil:
				arr, ok := e.value.([]any)
				if !ok {
					return nil, false
				}
				for i, v := range arr {
					next = append(next, element{path: appendPath(e.path, i), value: v})
				}
			case int:
				arr, ok := e.value.([]any)
				if !ok {
					return nil, false
				}
				if s >= 0 && s < len(arr) {
					next = append(next, element{path: appendPath(e.path, s), value: arr[s]})
				}
			default:
				return nil, false
			}
		}
		if len(next) == 0 {
			return nil, false
		}
		current = next
	}
	return current, true
}

func appendPath(p credential.ClaimPath, step any) credential.ClaimPath {
	return append(slices.Clip(p), step)
}

// equalClaimValue reports whether a and b are the same JSON string, boolean or integer (OpenID4VP §6.3).
func equalClaimValue(a, b any) bool {
	switch a := a.(type) {
	case string:
		b, ok := b.(string)
		return ok && a == b
	case bool:
		b, ok := b.(bool)
		return ok && a == b
	}
	x, okA := integer(a)
	y, okB := integer(b)
	return okA && okB && x == y
}

// related returns the Disclosure Items a claim-set answer needs: those on the path to, at,
// or under a selected element, since a path selects a claim with its sub-claims (OpenID4VP §7.1).
func related(d credential.Disclosure, elements []credential.ClaimPath) []credential.ClaimPath {
	if !d.Selectable {
		return nil
	}
	var out []credential.ClaimPath
	for _, item := range d.Items {
		if slices.ContainsFunc(elements, func(e credential.ClaimPath) bool { return isNested(item.Path, e) }) {
			out = append(out, slices.Clone(item.Path))
		}
	}
	return out
}

// isNested reports whether one of a and b is a prefix of the other.
func isNested(a, b credential.ClaimPath) bool {
	n := min(len(a), len(b))
	return slices.Equal(a[:n], b[:n])
}

// equalPaths reports whether a and b hold the same paths in any order.
func equalPaths(a, b []credential.ClaimPath) bool {
	return len(a) == len(b) &&
		!slices.ContainsFunc(a, func(p credential.ClaimPath) bool { return !slices.ContainsFunc(b, p.Equal) }) &&
		!slices.ContainsFunc(b, func(p credential.ClaimPath) bool { return !slices.ContainsFunc(a, p.Equal) })
}

func (m Matches) clone() Matches {
	m.Queries = slices.Clone(m.Queries)
	for i := range m.Queries {
		m.Queries[i].Answers = slices.Clone(m.Queries[i].Answers)
		for j := range m.Queries[i].Answers {
			m.Queries[i].Answers[j].Disclose = clonePaths(m.Queries[i].Answers[j].Disclose)
		}
	}
	m.Sets = slices.Clone(m.Sets)
	for i := range m.Sets {
		m.Sets[i].Options = slices.Clone(m.Sets[i].Options)
	}
	m.Unsupported = slices.Clone(m.Unsupported)
	return m
}

func clonePaths(ps []credential.ClaimPath) []credential.ClaimPath {
	if ps == nil {
		return nil
	}
	out := make([]credential.ClaimPath, len(ps))
	for i, p := range ps {
		out[i] = slices.Clone(p)
	}
	return out
}
