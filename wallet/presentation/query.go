package presentation

import (
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/trustknots/vcknots/wallet/credential"
)

// Query describes the credentials a verifier requests.
type Query struct {
	AuthorityTypes []string `json:",omitzero"` // authority types to evaluate; nil uses the legacy authority types
	Credentials    []CredentialQuery
	CredentialSets []CredentialSetQuery // nil: every Credential Query is required
}

// CredentialQuery describes candidates for one verifier request.
type CredentialQuery struct {
	ID     string
	Format string
	// Meta holds, per metadata name, alternatives a credential satisfies when one is a subset of a set it holds (Q1).
	Meta               map[string][][]string
	Claims             []ClaimsQuery // nil: only mandatory claims are requested
	ClaimSets          [][]string    // claim ids, in the Verifier's order of preference
	TrustedAuthorities []TrustedAuthoritiesQuery
	RequireKeyBinding  bool // oid4vp sets true when the member is absent
	Multiple           bool
}

// ClaimsQuery describes a claim path and its acceptable values.
type ClaimsQuery struct {
	ID     string
	Path   credential.ClaimPath // string, int or nil elements
	Values []any                // string, bool, or an exact integer
}

// CredentialSetQuery says which Credential Queries answer together (OpenID4VP §6.2).
type CredentialSetQuery struct {
	Options  [][]string
	Required bool // oid4vp sets true when the member is absent
}

// TrustedAuthoritiesQuery names authorities the Verifier accepts (OpenID4VP §6.1.1).
type TrustedAuthoritiesQuery struct {
	Type   string
	Values []string
}

func (q Query) credential(id string) (CredentialQuery, bool) {
	i := slices.IndexFunc(q.Credentials, func(c CredentialQuery) bool { return c.ID == id })
	if i < 0 {
		return CredentialQuery{}, false
	}
	return q.Credentials[i], true
}

// validate validates what Match and Select rely on: unique ids and references that resolve.
func (q Query) validate() error {
	if len(q.Credentials) == 0 {
		return fmt.Errorf("%w: query asks for no credential", ErrMalformed)
	}
	ids := make(map[string]bool, len(q.Credentials))
	for _, c := range q.Credentials {
		if c.ID == "" || ids[c.ID] {
			return fmt.Errorf("%w: credential query id %q is empty or repeated", ErrMalformed, c.ID)
		}
		ids[c.ID] = true
		if err := c.validate(); err != nil {
			return err
		}
	}
	if q.CredentialSets != nil && len(q.CredentialSets) == 0 {
		return fmt.Errorf("%w: empty credential_sets", ErrMalformed)
	}
	for i, set := range q.CredentialSets {
		if len(set.Options) == 0 {
			return fmt.Errorf("%w: credential_sets[%d] has no option", ErrMalformed, i)
		}
		for _, option := range set.Options {
			if len(option) == 0 || slices.ContainsFunc(option, func(id string) bool { return !ids[id] }) {
				return fmt.Errorf("%w: credential_sets[%d] option %v is empty or names an unknown query", ErrMalformed, i, option)
			}
		}
	}
	return nil
}

func (c CredentialQuery) validate() error {
	if c.Format == "" {
		return fmt.Errorf("%w: credential query %q has no format", ErrMalformed, c.ID)
	}
	for k, alternatives := range c.Meta {
		if len(alternatives) == 0 || slices.ContainsFunc(alternatives, func(a []string) bool { return len(a) == 0 }) {
			return fmt.Errorf("%w: credential query %q meta %q has an empty alternative", ErrMalformed, c.ID, k)
		}
	}
	if c.Claims != nil && len(c.Claims) == 0 {
		return fmt.Errorf("%w: credential query %q has empty claims", ErrMalformed, c.ID)
	}
	claimIDs := map[string]bool{}
	for _, claim := range c.Claims {
		if claim.ID != "" || c.ClaimSets != nil {
			if claim.ID == "" || claimIDs[claim.ID] {
				return fmt.Errorf("%w: credential query %q claim id %q is empty or repeated", ErrMalformed, c.ID, claim.ID)
			}
			claimIDs[claim.ID] = true
		}
		if !isQueryPath(claim.Path) {
			return fmt.Errorf("%w: credential query %q claim path %v", ErrMalformed, c.ID, claim.Path)
		}
		if claim.Values != nil && (len(claim.Values) == 0 || slices.ContainsFunc(claim.Values, func(v any) bool { return !isClaimValue(v) })) {
			return fmt.Errorf("%w: credential query %q claim %v values %v", ErrMalformed, c.ID, claim.Path, claim.Values)
		}
	}
	if c.ClaimSets != nil && (c.Claims == nil || len(c.ClaimSets) == 0) {
		return fmt.Errorf("%w: credential query %q has claim_sets without claims or options", ErrMalformed, c.ID)
	}
	for _, set := range c.ClaimSets {
		if slices.ContainsFunc(set, func(id string) bool { return !claimIDs[id] }) {
			return fmt.Errorf("%w: credential query %q claim set %v names an unknown claim", ErrMalformed, c.ID, set)
		}
	}
	if c.TrustedAuthorities != nil && len(c.TrustedAuthorities) == 0 {
		return fmt.Errorf("%w: credential query %q has empty trusted_authorities", ErrMalformed, c.ID)
	}
	for _, a := range c.TrustedAuthorities {
		if a.Type == "" || len(a.Values) == 0 {
			return fmt.Errorf("%w: credential query %q has a trusted authority without type or values", ErrMalformed, c.ID)
		}
	}
	return nil
}

// claimSets returns the claims each claim set requests, in the Verifier's order (OpenID4VP §6.4.1).
func (c CredentialQuery) claimSets() [][]ClaimsQuery {
	if c.ClaimSets == nil {
		return [][]ClaimsQuery{c.Claims}
	}
	out := make([][]ClaimsQuery, 0, len(c.ClaimSets))
	for _, set := range c.ClaimSets {
		claims := make([]ClaimsQuery, 0, len(set))
		for _, id := range set {
			// Match is exported, so a set naming an unknown claim, which validate refuses, matches nothing.
			if i := slices.IndexFunc(c.Claims, func(q ClaimsQuery) bool { return q.ID == id }); i >= 0 {
				claims = append(claims, c.Claims[i])
			}
		}
		if len(claims) == len(set) {
			out = append(out, claims)
		}
	}
	return out
}

// isQueryPath reports whether p is a non-empty claims path pointer with int indexes.
func isQueryPath(p credential.ClaimPath) bool {
	if len(p) == 0 {
		return false
	}
	for _, e := range p {
		switch v := e.(type) {
		case string, nil:
		case int:
			if v < 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func isClaimValue(v any) bool {
	switch v.(type) {
	case string, bool:
		return true
	}
	_, ok := integer(v)
	return ok
}

func (q Query) clone() Query {
	q.AuthorityTypes = slices.Clone(q.AuthorityTypes)
	q.Credentials = slices.Clone(q.Credentials)
	for i, c := range q.Credentials {
		c.Meta = maps.Clone(c.Meta)
		for k, alternatives := range c.Meta {
			c.Meta[k] = cloneAlternatives(alternatives)
		}
		c.Claims = slices.Clone(c.Claims)
		for j := range c.Claims {
			c.Claims[j].Path = slices.Clone(c.Claims[j].Path)
			c.Claims[j].Values = slices.Clone(c.Claims[j].Values)
		}
		c.ClaimSets = cloneAlternatives(c.ClaimSets)
		c.TrustedAuthorities = slices.Clone(c.TrustedAuthorities)
		for j := range c.TrustedAuthorities {
			c.TrustedAuthorities[j].Values = slices.Clone(c.TrustedAuthorities[j].Values)
		}
		q.Credentials[i] = c
	}
	q.CredentialSets = slices.Clone(q.CredentialSets)
	for i := range q.CredentialSets {
		q.CredentialSets[i].Options = cloneAlternatives(q.CredentialSets[i].Options)
	}
	return q
}

func cloneAlternatives(a [][]string) [][]string {
	if a == nil {
		return nil
	}
	out := make([][]string, len(a))
	for i, s := range a {
		out[i] = slices.Clone(s)
	}
	return out
}

// integer returns v's exact value when it is a JSON integer a decoder or a Go caller may produce.
func integer(v any) (string, bool) {
	var text string
	switch n := v.(type) {
	case int:
		text = strconv.Itoa(n)
	case int64:
		text = strconv.FormatInt(n, 10)
	case uint:
		text = strconv.FormatUint(uint64(n), 10)
	case uint64:
		text = strconv.FormatUint(n, 10)
	case float64:
		// At 2^53 and above, a neighboring integer can already have rounded to n.
		if n <= -(1<<53) || n >= 1<<53 || n != float64(int64(n)) {
			return "", false
		}
		text = strconv.FormatInt(int64(n), 10)
	case json.Number:
		raw := jsontext.Value(n)
		if raw.Kind() != '0' || !raw.IsValid() {
			return "", false
		}
		text = strings.TrimSpace(string(n))
	default:
		return "", false
	}
	return integerDecimal(text)
}

// integerDecimal uses significant digits and an exponent so matching never expands large powers.
func integerDecimal(text string) (string, bool) {
	mantissa, exponentText := text, "0"
	if i := strings.IndexAny(text, "eE"); i >= 0 {
		mantissa, exponentText = text[:i], text[i+1:]
	}
	digits, negative := strings.CutPrefix(mantissa, "-")
	whole, fraction, _ := strings.Cut(digits, ".")
	significant := strings.TrimLeft(whole+fraction, "0")
	if significant == "" {
		return "0", true
	}
	exponent, err := strconv.ParseInt(exponentText, 10, 64)
	if err != nil {
		return "", false
	}
	digits = strings.TrimRight(significant, "0")
	offset := int64(len(significant) - len(digits) - len(fraction))
	if exponent < -offset || offset > 0 && exponent > math.MaxInt64-offset {
		return "", false
	}
	if negative {
		digits = "-" + digits
	}
	return digits + "e" + strconv.FormatInt(exponent+offset, 10), true
}
