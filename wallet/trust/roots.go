package trust

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

// Purpose selects a list of roots of trust.
type Purpose int

const (
	PurposeIssuerKeys Purpose = iota + 1
	PurposeStatusLists
	PurposeVerifiers
)

var purposeNames = map[Purpose]struct{ wire, label string }{
	PurposeIssuerKeys:  {"issuer_keys", "issuer keys"},
	PurposeStatusLists: {"status_lists", "status lists"},
	PurposeVerifiers:   {"verifiers", "verifiers"},
}

// String returns the purpose's display name.
func (p Purpose) String() string {
	if name, ok := purposeNames[p]; ok {
		return name.label
	}
	return fmt.Sprintf("Purpose(%d)", p)
}

// MarshalText encodes p as its wire name.
func (p Purpose) MarshalText() ([]byte, error) {
	name, ok := purposeNames[p]
	if !ok {
		return nil, fmt.Errorf("trust: unknown purpose %d", p)
	}
	return []byte(name.wire), nil
}

// UnmarshalText decodes a defined purpose name.
func (p *Purpose) UnmarshalText(text []byte) error {
	for purpose, name := range purposeNames {
		if name.wire == string(text) {
			*p = purpose
			return nil
		}
	}
	return fmt.Errorf("trust: unknown purpose %q", text)
}

// Root carries exactly one X.509, Federation, or Verifier Attester root.
type Root struct {
	Certificate []byte // DER; nil for other root kinds
	Federation  *FederationAnchor
	Attester    *VerifierAttester
	Lists       []string // trusted-list identifiers it was taken from (DCQL etsi_tl)
}

// Validate checks the root kind, purpose, and required Attester fields.
// Federation material is validated by fedchain.NewTrustAnchor.
func (r Root) Validate(purpose Purpose) error {
	kinds := 0
	if len(r.Certificate) > 0 {
		kinds++
	}
	if r.Federation != nil {
		kinds++
	}
	if r.Attester != nil {
		kinds++
	}
	if kinds != 1 {
		return fmt.Errorf("%w: root of trust must carry exactly one root kind", errconfig.ErrConfig)
	}
	if r.Attester != nil && purpose != PurposeVerifiers {
		return fmt.Errorf("%w: verifier attester root requires verifier purpose", errconfig.ErrConfig)
	}
	if r.Attester != nil && (r.Attester.Issuer == "" || len(bytes.TrimSpace(r.Attester.JWKS)) == 0) {
		return fmt.Errorf("%w: verifier attester root requires issuer and JWKS", errconfig.ErrConfig)
	}
	return nil
}

// FederationAnchor is an OpenID Federation Trust Anchor.
type FederationAnchor struct {
	EntityID string
	JWKS     json.RawMessage
}

// VerifierAttester is a Verifier Attester's issuer and trusted JWK Set.
type VerifierAttester struct {
	Issuer string
	JWKS   json.RawMessage
}
