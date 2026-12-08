package wire

import (
	"fmt"
	"mime"
	"net/url"
	"strings"
)

// AuthorizationExpectation correlates a redirect with the outstanding request.
type AuthorizationExpectation struct {
	State         string
	Issuer        string
	RequireIssuer bool
}

// VerifyAuthorizationResponse checks the state and issuer of a redirect.
func VerifyAuthorizationResponse(expected AuthorizationExpectation, q url.Values) error {
	if expected.State == "" || expected.Issuer == "" || len(q["state"]) != 1 || q.Get("state") != expected.State {
		return fmt.Errorf("%w: authorization response state mismatch", ErrMalformed)
	}
	if expected.RequireIssuer || len(q["iss"]) != 0 {
		if len(q["iss"]) != 1 || q.Get("iss") != expected.Issuer {
			return fmt.Errorf("%w: authorization response iss mismatch", ErrMalformed)
		}
	}
	return nil
}

// ParseDPoPChallenge reads the DPoP parameters in WWW-Authenticate.
func ParseDPoPChallenge(headers []string) (map[string]string, error) {
	for _, header := range headers {
		var fields []string
		start, quoted, escaped := 0, false, false
		for i, r := range header {
			if escaped {
				escaped = false
				continue
			}
			if r == '\\' && quoted {
				escaped = true
				continue
			}
			if r == '"' {
				quoted = !quoted
			}
			if r == ',' && !quoted {
				fields = append(fields, strings.TrimSpace(header[start:i]))
				start = i + 1
			}
		}
		fields = append(fields, strings.TrimSpace(header[start:]))
		for i, field := range fields {
			scheme, params, ok := strings.Cut(field, " ")
			if !ok || !strings.EqualFold(scheme, "DPoP") {
				continue
			}
			for _, next := range fields[i+1:] {
				key, _, hasEquals := strings.Cut(next, "=")
				if !hasEquals || strings.ContainsAny(strings.TrimSpace(key), " \t") {
					break
				}
				params += ";" + next
			}
			_, values, err := mime.ParseMediaType("DPoP;" + params)
			if err != nil {
				return nil, fmt.Errorf("%w: DPoP challenge: %w", ErrMalformed, err)
			}
			return values, nil
		}
	}
	return nil, nil
}
