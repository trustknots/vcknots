package credential

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/clockskew"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/issuertrust"
	"github.com/trustknots/vcknots/wallet/key"
)

// KeyResolution identifies the key resolver's mechanism. "host:<name>" names a host resolver.
type KeyResolution string

const (
	KeyResolutionX5C         KeyResolution = "x5c"
	KeyResolutionJWTVCIssuer KeyResolution = "jwt-vc-issuer"
	KeyResolutionDID         KeyResolution = "did"
	// KeyResolutionFederation requires an external profile; no in-scope spec defines it.
	KeyResolutionFederation KeyResolution = "federation"
)

// IsKnown reports whether r is a mechanism above or "host:" followed by a name.
func (r KeyResolution) IsKnown() bool {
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

func (r IssuerRule) validateBinding(issuer KeyIdentity, credentialIssuer string) error {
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

// ResolveRequest asks for the keys one KeyLocator identifies for a subject.
type ResolveRequest struct {
	// Time must pass VerificationTime.Validate; mechanisms without time checks ignore it.
	Time          VerificationTime
	Subject       KeySubject
	Locator       KeyLocator
	ClaimedIssuer string // jwt-vc-issuer and federation input; ignored by other mechanisms
}

// ResolvedKeys holds the identity and key candidates for one KeyLocator.
// When resolving a holder DID, CandidateIDs identify the verification methods
// that authenticate the controller. Other uses may omit CandidateIDs.
type ResolvedKeys struct {
	KeyResolution KeyResolution
	Identity      KeyIdentity
	CandidateIDs  []string        // real verification method IDs, aligned with Candidates for DID resolution
	Candidates    []key.PublicKey // in order; VerifyProof stops at the first that verifies
	Root          string
	Authorities   map[string][]string
}

// KeyIdentityKind is the kind of identifier a mechanism establishes.
type KeyIdentityKind int

const (
	KeyIdentityKindURL KeyIdentityKind = iota + 1
	KeyIdentityKindDID
	KeyIdentityKindX509Subject
)

// KeyIdentity identifies the subject of the resolved keys.
// For certificates, DNSNames and URIs are the leaf subject alternative names.
type KeyIdentity struct {
	Kind     KeyIdentityKind
	Value    string
	DNSNames []string
	URIs     []string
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
	Issuer        KeyIdentity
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
