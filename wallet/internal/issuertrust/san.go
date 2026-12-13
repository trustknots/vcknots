// Package issuertrust matches credential issuer identifiers against trust evidence.
package issuertrust

import (
	"net/url"
	"slices"
)

// MatchSAN matches an exact URI SAN or the DNS SAN of an eligible HTTPS issuer identifier.
func MatchSAN(issuer string, uris, dnsNames []string) (bool, error) {
	// Go applies DNS name constraints only to dNSNames.
	if slices.Contains(uris, issuer) {
		return true, nil
	}
	u, err := url.Parse(issuer)
	if err != nil {
		return false, err
	}
	// OpenID4VCI §11.2.1 permits no userinfo, query, or fragment.
	if u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Hostname() == "" {
		return false, nil
	}
	return slices.ContainsFunc(dnsNames, func(name string) bool {
		return equalFoldASCII(name, u.Hostname())
	}), nil
}

// equalFoldASCII compares DNS names case-insensitively; strings.EqualFold would also fold
// non-ASCII letters such as U+017F to s.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
