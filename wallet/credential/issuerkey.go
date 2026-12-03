package credential

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/clockskew"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/issuertrust"
	"github.com/trustknots/vcknots/wallet/key"
)

// KeyResolution names the mechanism that established an issuer key; "host:<name>" names a host resolver.
type KeyResolution string

const (
	KeyResolutionX5C         KeyResolution = "x5c"
	KeyResolutionJWTVCIssuer KeyResolution = "jwt-vc-issuer"
	KeyResolutionDID         KeyResolution = "did"
	// KeyResolutionFederation requires an external profile; no in-scope spec defines it.
	KeyResolutionFederation KeyResolution = "federation"
)

// isKnown reports whether r is a mechanism above or "host:" followed by a name.
func (r KeyResolution) isKnown() bool {
	switch r {
	case KeyResolutionX5C, KeyResolutionJWTVCIssuer, KeyResolutionDID, KeyResolutionFederation:
		return true
	}
	name, ok := strings.CutPrefix(string(r), "host:")
	return ok && name != ""
}

// Binding is how a rule ties the mechanism-established Issuer to a Credential Issuer Identifier.
type Binding int

const (
	BindingNone Binding = iota
	BindingSAN
	BindingMapping
)

// IssuerRule is the one way keys of one Credential Issuer are resolved and bound.
type IssuerRule struct {
	CredentialIssuer string // "" = default rule: imports and Credential Issuers without a rule
	KeyResolution    KeyResolution
	Binding          Binding
	Mapped           []string // Mapping: Issuer ID values bound to CredentialIssuer
}

func (r IssuerRule) validateBinding(issuer IssuerID, credentialIssuer string) error {
	switch r.Binding {
	case BindingNone:
		return nil
	case BindingSAN:
		matches, err := issuertrust.MatchSAN(credentialIssuer, issuer.URIs, issuer.DNSNames)
		if err != nil {
			return fmt.Errorf("%w: %q to %q: %w", ErrBinding, issuer.Value, credentialIssuer, err)
		}
		if matches {
			return nil
		}
	case BindingMapping:
		if slices.Contains(r.Mapped, issuer.Value) {
			return nil
		}
	}
	return fmt.Errorf("%w: %q to %q", ErrBinding, issuer.Value, credentialIssuer)
}

// KeySubject is whose key a ResolveRequest asks for.
type KeySubject int

const (
	KeySubjectCredentialIssuer KeySubject = iota + 1
	KeySubjectStatusIssuer
	KeySubjectHolder
)

// VerificationTime carries a verification instant and its permitted clock difference.
type VerificationTime struct {
	Now       time.Time
	ClockSkew time.Duration
}

// Validate refuses a missing instant or a negative clock skew.
func (t VerificationTime) Validate() error {
	if t.Now.IsZero() {
		return fmt.Errorf("%w: verification time is required", errconfig.ErrConfig)
	}
	return ValidateClockSkew(t.ClockSkew)
}

// ValidateClockSkew validates that the permitted clock difference is nonnegative.
func ValidateClockSkew(skew time.Duration) error {
	return clockskew.Validate(skew)
}

// ResolveRequest asks an PublicKeyResolver for the keys one KeyLocator names.
type ResolveRequest struct {
	// Time must pass VerificationTime.Validate; mechanisms without time checks ignore it.
	Time          VerificationTime
	Subject       KeySubject
	Locator       KeyLocator
	ClaimedIssuer string // jwt-vc-issuer and federation input; ignored by other mechanisms
}

// IssuerKey is what a resolver established for one KeyLocator.
// DID holder CandidateIDs align with Candidates and authenticate the subject controller and explicit fragment.
// Other resolver uses may omit CandidateIDs.
type IssuerKey struct {
	KeyResolution KeyResolution
	Issuer        IssuerID
	CandidateIDs  []string        // real verification method IDs, aligned with Candidates for DID resolution
	Candidates    []key.PublicKey // in order; VerifyProof stops at the first that verifies
	Root          string
	Authorities   map[string][]string
}

// IssuerKind is the kind of identifier a mechanism establishes.
type IssuerKind int

const (
	IssuerKindURL IssuerKind = iota + 1
	IssuerKindDID
	IssuerKindX509Subject
)

// IssuerID is the Issuer a mechanism established; DNSNames and URIs are the leaf SANs for IssuerKindX509Subject.
type IssuerID struct {
	Kind     IssuerKind
	Value    string
	DNSNames []string
	URIs     []string
}

// TrustPurpose selects a list of roots of trust.
type TrustPurpose int

const (
	TrustPurposeIssuerKeys TrustPurpose = iota + 1
	TrustPurposeStatusLists
	TrustPurposeVerifiers
)

// String returns the purpose's name.
func (p TrustPurpose) String() string {
	switch p {
	case TrustPurposeIssuerKeys:
		return "issuer keys"
	case TrustPurposeStatusLists:
		return "status lists"
	case TrustPurposeVerifiers:
		return "verifiers"
	default:
		return fmt.Sprintf("TrustPurpose(%d)", p)
	}
}

// RootOfTrust carries exactly one X.509, Federation, or Verifier Attester root.
type RootOfTrust struct {
	Certificate []byte // DER; nil for other root kinds
	Federation  *FederationTrustAnchor
	Attester    *VerifierAttester
	Lists       []string // trusted-list identifiers it was taken from (DCQL etsi_tl)
}

// Validate checks the root kind, purpose, and required Attester fields.
// Federation material is validated by fedchain.NewTrustAnchor.
func (r RootOfTrust) Validate(purpose TrustPurpose) error {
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
	if r.Attester != nil && purpose != TrustPurposeVerifiers {
		return fmt.Errorf("%w: verifier attester root requires TrustPurposeVerifiers", errconfig.ErrConfig)
	}
	if r.Attester != nil && (r.Attester.Issuer == "" || len(bytes.TrimSpace(r.Attester.JWKS)) == 0) {
		return fmt.Errorf("%w: verifier attester root requires issuer and JWKS", errconfig.ErrConfig)
	}
	return nil
}

// FederationTrustAnchor is an OpenID Federation Trust Anchor.
type FederationTrustAnchor struct {
	EntityID string
	JWKS     json.RawMessage
}

// VerifierAttester is a Verifier Attester's issuer and trusted JWK Set.
type VerifierAttester struct {
	Issuer string
	JWKS   json.RawMessage
}

// ProofVerification reports a zero-based candidate index per KeyLocator and format-specific proof facts.
type ProofVerification struct {
	Candidates   []int
	Algorithm    string
	RawDigest    string
	Meta         map[string][][]string
	Display      []Display
	ClaimDisplay []ClaimDisplay
	At           time.Time
}

// Verification combines a Format proof result with the issuer key established by the wallet.
type Verification struct {
	KeyResolution KeyResolution
	Issuer        IssuerID
	Root          string
	Algorithm     string
	KeyThumbprint string
	RawDigest     string
	Authorities   map[string][]string   // DCQL trusted_authorities type → values
	Meta          map[string][][]string // sets established only at verification, e.g. SD-JWT VC extends
	Display       []Display             // format metadata; preferred over VCI display (VCI §12.2.4)
	ClaimDisplay  []ClaimDisplay
	At            time.Time
}
