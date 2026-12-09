package credential

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

// Policy governs admission through Accept. CheckUsable consults ClockSkew and
// Status.RefuseUnchecked when evaluating a previously admitted credential.
type Policy struct {
	Formats           []string
	Issuers           []IssuerRule
	DIDMethods        []string
	SigningAlgorithms []string // issuer proof algorithms; Accept refuses any other
	RequireKeyBinding bool
	Status            StatusRule
	ClockSkew         time.Duration
}

// StatusRule says how status references are required and judged.
type StatusRule struct {
	RequireReference bool
	RefuseUnchecked  bool // false: a reference without a fresh check does not block
}

// Clone returns a deep copy of p with the same Digest.
func (p Policy) Clone() Policy {
	p.Formats = slices.Clone(p.Formats)
	p.Issuers = slices.Clone(p.Issuers)
	for i := range p.Issuers {
		p.Issuers[i].Mapped = slices.Clone(p.Issuers[i].Mapped)
	}
	p.DIDMethods = slices.Clone(p.DIDMethods)
	p.SigningAlgorithms = slices.Clone(p.SigningAlgorithms)
	return p
}

// RuleFor returns the rule for credentialIssuer, else the "" rule, else ErrNoRule.
func (p Policy) RuleFor(credentialIssuer string) (IssuerRule, error) {
	var fallback *IssuerRule
	for i, r := range p.Issuers {
		if r.CredentialIssuer == credentialIssuer {
			return r, nil
		}
		if r.CredentialIssuer == "" {
			fallback = &p.Issuers[i]
		}
	}
	if fallback != nil {
		return *fallback, nil
	}
	return IssuerRule{}, fmt.Errorf("%w for %q", ErrNoRule, credentialIssuer)
}

// CheckDIDMethodAllowed checks that locator names a DID method allowed by p.
func (p Policy) CheckDIDMethodAllowed(locator KeyLocator) error {
	reference := locator.DIDReference()
	rest, hasPrefix := strings.CutPrefix(reference, "did:")
	method, id, hasSeparator := strings.Cut(rest, ":")
	if !hasPrefix || !hasSeparator || method == "" || id == "" {
		return fmt.Errorf("%w: %w: %q is not a DID reference", ErrRefused, ErrKeyResolution, reference)
	}
	if !slices.Contains(p.DIDMethods, method) {
		return fmt.Errorf("%w: %w: %q", ErrRefused, ErrDIDMethod, reference)
	}
	return nil
}

// Validate refuses a Policy whose rules contradict each other or name no usable mechanism.
func (p Policy) Validate() error {
	if err := ValidateClockSkew(p.ClockSkew); err != nil {
		return err
	}
	seen := make(map[string]bool, len(p.Issuers))
	for _, r := range p.Issuers {
		switch {
		case seen[r.CredentialIssuer]:
			return fmt.Errorf("%w: two rules for Credential Issuer %q", errconfig.ErrConfig, r.CredentialIssuer)
		case !r.KeyResolution.IsKnown():
			return fmt.Errorf("%w: rule for %q names unknown key resolution %q", errconfig.ErrConfig, r.CredentialIssuer, r.KeyResolution)
		case !isKnown(bindingNames, r.Binding):
			return fmt.Errorf("%w: rule for %q names unknown binding %d", errconfig.ErrConfig, r.CredentialIssuer, r.Binding)
		case r.Binding == BindingSAN && r.KeyResolution != KeyResolutionX5C:
			return fmt.Errorf("%w: rule for %q binds by SAN without x5c", errconfig.ErrConfig, r.CredentialIssuer)
		case r.Binding == BindingMapping && len(r.Mapped) == 0:
			return fmt.Errorf("%w: rule for %q binds by Mapping with nothing mapped", errconfig.ErrConfig, r.CredentialIssuer)
		case r.KeyResolution == KeyResolutionDID && len(p.DIDMethods) == 0:
			return fmt.Errorf("%w: rule for %q resolves did with no DID method allowed", errconfig.ErrConfig, r.CredentialIssuer)
		}
		seen[r.CredentialIssuer] = true
	}
	return nil
}

// CheckFormatAllowed returns an error if the policy forbids the format.
func (p Policy) CheckFormatAllowed(format string) error {
	if !slices.Contains(p.Formats, format) {
		return fmt.Errorf("%w: %w: %q", ErrRefused, ErrFormat, format)
	}
	return nil
}

// Digest identifies p's content; issuance compares it with a Credential's PolicyDigest.
// It wraps wallet.ErrConfig when p holds an unknown Binding.
func (p Policy) Digest() (string, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errconfig.ErrConfig, err)
	}
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}
