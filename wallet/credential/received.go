// Package credential holds the Credential aggregate, the values a Format and an
// PublicKeyResolver produce for it, and the Policy that Accept judges them under.
package credential

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/key"
)

// ID is base64url(sha256(raw as received)).
type ID string

// DatasetID groups the instances of one Credential Dataset; it equals the ID for imports.
type DatasetID string

// ClaimPath is a DCQL claims path pointer: string, non-negative int or nil elements (OpenID4VP §7.1).
// NewParsedCredential, Accept and Restore store numbers as int and refuse any other element.
type ClaimPath []any

// Equal reports whether p and q name the same path.
func (p ClaimPath) Equal(q ClaimPath) bool {
	return slices.EqualFunc(p, q, func(a, b any) bool { return reflect.DeepEqual(a, b) })
}

// Claims is the claims tree a Format derives from raw.
type Claims map[string]any

// Validity is the period a credential states; a zero bound is absent.
type Validity struct {
	NotBefore, NotAfter time.Time
}

// Verify checks the validity interval at now with skew. NotBefore is inclusive
// and NotAfter is exclusive after applying the skew.
func (v Validity) Verify(now time.Time, skew time.Duration) error {
	if !v.NotBefore.IsZero() && v.NotBefore.After(now.Add(skew)) {
		return fmt.Errorf("%w: not before %s", ErrNotYetValid, v.NotBefore.Format(time.RFC3339))
	}
	if !v.NotAfter.IsZero() && !v.NotAfter.After(now.Add(-skew)) {
		return fmt.Errorf("%w: not after %s", ErrExpired, v.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// KeyBindingMethod is how a credential names its holder key.
type KeyBindingMethod int

const (
	KeyBindingMethodJWK KeyBindingMethod = iota + 1
	KeyBindingMethodDID
)

// KeyBinding is the holder key a credential is bound to.
type KeyBinding struct {
	Method KeyBindingMethod
	ID     string
	Public key.PublicKey
}

// KeyLocator is what one proof carries to find its signing key.
type KeyLocator struct {
	X5C                [][]byte // DER, leaf first: JOSE x5c, COSE x5chain
	KeyID              string   // JOSE/COSE kid; may be a DID URL
	VerificationMethod string   // DI proof.verificationMethod
	ProofPurpose       string   // DI proof.proofPurpose
}

// Disclosure says which claims a holder may withhold.
type Disclosure struct {
	Selectable bool // false: the whole credential is always disclosed
	Items      []DisclosableClaim
	Mandatory  []ClaimPath
}

// DisclosableClaim is a claim the holder may disclose, with the parent disclosures it needs.
type DisclosableClaim struct {
	Path     ClaimPath
	Requires []ClaimPath
}

// ParsedCredential is what a Format parses from raw; only NewParsedCredential sets raw.
type ParsedCredential struct {
	raw           []byte
	Format        string
	ClaimedIssuer string // carried, never trusted (SD-JWT VC §3.5)
	Types         []string
	Meta          map[string][][]string // keyed by DCQL meta name; each inner slice is one set the credential holds
	Claims        Claims
	Disclosure    Disclosure
	Validity      Validity
	KeyBinding    *KeyBinding
	Status        []StatusReference
	KeyLocators   []KeyLocator // one per proof
}

// NewParsedCredential returns a copy of fields with raw attached and path numbers as int,
// refusing a value no Format may emit.
func NewParsedCredential(raw []byte, fields ParsedCredential) (ParsedCredential, error) {
	r := fields.clone()
	r.raw = bytes.Clone(raw)
	for _, p := range r.Disclosure.paths() {
		if err := p.normalize(); err != nil {
			return ParsedCredential{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
	}
	if err := r.validate(); err != nil {
		return ParsedCredential{}, fmt.Errorf("%w: %w: %w", ErrRefused, ErrMalformed, err)
	}
	return r, nil
}

// validate refuses a ParsedCredential NewParsedCredential would not return; Accept and Restore call it
// because the exported fields stay writable after construction.
func (r ParsedCredential) validate() error {
	switch {
	case len(r.raw) == 0:
		return fmt.Errorf("credential: empty raw")
	case len(r.KeyLocators) == 0:
		return fmt.Errorf("credential: no key locator")
	case !r.Validity.NotBefore.IsZero() && !r.Validity.NotAfter.IsZero() &&
		r.Validity.NotAfter.Before(r.Validity.NotBefore):
		return fmt.Errorf("credential: validity ends before it begins")
	case r.KeyBinding != nil && !isKnown(keyBindingMethodNames, r.KeyBinding.Method):
		return fmt.Errorf("credential: unknown key binding method %d", r.KeyBinding.Method)
	}
	for i, ref := range r.Status {
		if err := ref.Validate(); err != nil {
			return fmt.Errorf("credential: status reference %d: %w", i, err)
		}
	}
	d := r.Disclosure
	for _, p := range d.paths() {
		if !p.isNormal() {
			return fmt.Errorf("credential: path %v is not a DCQL path", p)
		}
	}
	for _, item := range d.Items {
		for _, req := range item.Requires {
			if !containsPath(d.Items, d.Mandatory, req) {
				return fmt.Errorf("credential: %v requires %v, which is neither disclosable nor mandatory", item.Path, req)
			}
		}
	}
	return nil
}

// paths returns every path d names; the elements share their backing arrays with d.
func (d Disclosure) paths() []ClaimPath {
	out := slices.Clone(d.Mandatory)
	for _, item := range d.Items {
		out = append(append(out, item.Path), item.Requires...)
	}
	return out
}

func containsPath(items []DisclosableClaim, mandatory []ClaimPath, p ClaimPath) bool {
	return slices.ContainsFunc(items, func(i DisclosableClaim) bool { return i.Path.Equal(p) }) ||
		slices.ContainsFunc(mandatory, p.Equal)
}

// Raw returns a copy of the bytes as received.
func (r ParsedCredential) Raw() []byte { return bytes.Clone(r.raw) }

// Digest returns base64url(sha256(raw)), the value of ID and Verification.RawDigest.
func (r ParsedCredential) Digest() string {
	return string(IDFromRaw(r.raw))
}

// IDFromRaw computes the credential instance ID from its original bytes.
func IDFromRaw(raw []byte) ID {
	sum := sha256.Sum256(raw)
	return ID(base64.RawURLEncoding.EncodeToString(sum[:]))
}
