// Package key holds public keys, key specifications and the Store port that
// generates and signs with holder keys. Private key material never enters it.
package key

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	_ "crypto/sha256" // registers crypto.SHA256
	_ "crypto/sha512" // registers crypto.SHA384 and crypto.SHA512
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	jose "github.com/go-jose/go-jose/v4"
)

// Algorithm is a JOSE signature algorithm name.
type Algorithm string

const (
	AlgorithmES256 Algorithm = "ES256"
	AlgorithmES384 Algorithm = "ES384"
	AlgorithmES512 Algorithm = "ES512"
	AlgorithmEdDSA Algorithm = "EdDSA"
)

type facts struct {
	kty, crv string         // JWK members of its keys
	curve    elliptic.Curve // nil for AlgorithmEdDSA
	hash     crypto.Hash    // zero for AlgorithmEdDSA, which signs the message itself
	size     int            // JOSE signature bytes: r||s for ECDSA
}

// algorithms is the one table of what each Algorithm fixes (RFC 7518 §3.4, RFC 8037 §3.1).
var algorithms = map[Algorithm]facts{
	AlgorithmES256: {"EC", "P-256", elliptic.P256(), crypto.SHA256, 64},
	AlgorithmES384: {"EC", "P-384", elliptic.P384(), crypto.SHA384, 96},
	AlgorithmES512: {"EC", "P-521", elliptic.P521(), crypto.SHA512, 132},
	AlgorithmEdDSA: {"OKP", "Ed25519", nil, 0, 64},
}

// Algorithms returns every Algorithm this package defines, sorted.
func Algorithms() []Algorithm { return slices.Sorted(maps.Keys(algorithms)) }

// AlgorithmOf returns the signing algorithm for pub, or ErrUnsupported for another key type or curve.
func AlgorithmOf(pub crypto.PublicKey) (Algorithm, error) {
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		if pub != nil {
			for algorithm, facts := range algorithms {
				if facts.curve != nil && pub.Curve == facts.curve {
					return algorithm, nil
				}
			}
		}
	case ed25519.PublicKey:
		if len(pub) == ed25519.PublicKeySize {
			for algorithm, facts := range algorithms {
				if facts.kty == "OKP" && facts.crv == "Ed25519" {
					return algorithm, nil
				}
			}
		}
	}
	return "", fmt.Errorf("%w: public key %T", ErrUnsupported, pub)
}

// Curve returns the elliptic curve of an ECDSA algorithm; nil for AlgorithmEdDSA and undefined names.
func (a Algorithm) Curve() elliptic.Curve { return algorithms[a].curve }

// Hash returns the hash whose digest an ECDSA algorithm signs; zero for AlgorithmEdDSA and undefined names.
func (a Algorithm) Hash() crypto.Hash { return algorithms[a].hash }

// SignatureSize returns the length of a JOSE signature under a; zero for undefined names.
func (a Algorithm) SignatureSize() int { return algorithms[a].size }

// Use is what a key is generated for; the host maps it to an access-control default.
type Use int

const (
	UseCredentialBinding Use = iota + 1
	UseDPoP
	UseClientInstance
)

// Protection lists the key_storage and user_authentication values (VCI Appendix D.2)
// a key may have; an empty list accepts any value.
type Protection struct {
	Storage            []string
	UserAuthentication []string
}

// Spec asks a Store for Count new keys of one Algorithm.
type Spec struct {
	Algorithm Algorithm
	Count     int // one storage component per call (VCI Appendix D)
	Protection
	Use Use
}

// Validate returns the first rule s breaks: Count below 1, or a Use this package does not define.
func (s Spec) Validate() error {
	if s.Count < 1 {
		return fmt.Errorf("key: Spec Count %d, want at least 1", s.Count)
	}
	if _, ok := useNames[s.Use]; !ok {
		return fmt.Errorf("key: Spec Use %d is not defined", s.Use)
	}
	return nil
}

// Ref names a key held by a Store.
type Ref struct {
	ID        string
	Public    PublicKey
	Algorithm Algorithm
}

var (
	// ErrKeyType reports a public key type or RSA modulus this package refuses.
	ErrKeyType = errors.New("key: public key type refused")
	// ErrCancelled reports that the user dismissed a prompt.
	ErrCancelled = errors.New("key: cancelled by the user")
	// ErrInvalidated reports a key deleted or destroyed by platform policy.
	ErrInvalidated = errors.New("key: invalidated")
	// ErrUnsupported reports an algorithm or protection a Store cannot provide.
	ErrUnsupported = errors.New("key: unsupported algorithm or protection")
)

// Store generates holder keys and signs with them; keytest.TestStore is its contract.
type Store interface {
	Algorithms(ctx context.Context) ([]Algorithm, error)
	// Generate returns s.Count new keys with distinct nonempty IDs and public keys.
	// An invalid Spec is a caller error. Unsupported algorithms or protection return ErrUnsupported.
	Generate(ctx context.Context, s Spec) ([]Ref, error)
	// Sign signs message (never a digest) with alg's own hash. ECDSA output is IEEE P1363 r||s.
	Sign(ctx context.Context, id string, alg Algorithm, message []byte) ([]byte, error)
	// Delete removes keys by ID. Already absent keys and an empty list succeed.
	Delete(ctx context.Context, ids ...string) error
}

// PublicKey is an asymmetric public JWK (RFC 7517) that ParsePublicKey accepted; the zero value holds no key.
type PublicKey struct {
	jwk        []byte
	key        crypto.PublicKey
	thumbprint string
}

// privateMembers are refused by name because go-jose ignores p and q when d is absent.
var privateMembers = map[string]bool{"d": true, "p": true, "q": true, "dp": true, "dq": true, "qi": true, "oth": true, "k": true}

// ParsePublicKey parses a public JWK, refusing private members. Unsupported key
// types and RSA moduli rejected by ValidateRSAModulus wrap ErrKeyType.
func ParsePublicKey(jwk []byte) (PublicKey, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(jwk, &members); err != nil {
		return PublicKey{}, fmt.Errorf("key: parse JWK: %w", err)
	}
	kty, crv, err := keyType(members)
	if err != nil {
		return PublicKey{}, err
	}
	if !isSupportedKeyType(kty, crv) {
		return PublicKey{}, fmt.Errorf("%w: JWK kty %q crv %q", ErrKeyType, kty, crv)
	}
	for name := range members {
		if privateMembers[name] {
			return PublicKey{}, fmt.Errorf("key: JWK has private member %q", name)
		}
	}
	var parsed jose.JSONWebKey
	if err := parsed.UnmarshalJSON(jwk); err != nil {
		return PublicKey{}, fmt.Errorf("key: parse JWK: %w", err)
	}
	if pub, ok := parsed.Key.(*rsa.PublicKey); ok {
		if err := ValidateRSAModulus(pub); err != nil {
			return PublicKey{}, err
		}
	}
	sum, err := parsed.Thumbprint(crypto.SHA256)
	if err != nil {
		return PublicKey{}, fmt.Errorf("key: thumbprint: %w", err)
	}
	return PublicKey{jwk: bytes.Clone(jwk), key: parsed.Key, thumbprint: base64.RawURLEncoding.EncodeToString(sum)}, nil
}

// keyType returns the kty member and, for a kty in Algorithms, the crv member (RFC 7517 §4.1, RFC 7518 §6.2.1.1, RFC 8037 §2).
func keyType(members map[string]json.RawMessage) (kty, crv string, err error) {
	if kty, err = stringMember(members, "kty"); err != nil {
		return "", "", err
	}
	for _, f := range algorithms {
		if f.kty == kty {
			crv, err = stringMember(members, "crv")
			return kty, crv, err
		}
	}
	return kty, "", nil
}

func stringMember(members map[string]json.RawMessage, name string) (string, error) {
	var s *string
	if err := json.Unmarshal(members[name], &s); err != nil {
		return "", fmt.Errorf("key: JWK member %q is absent or not a string: %w", name, err)
	}
	if s == nil {
		return "", fmt.Errorf("key: JWK member %q is null", name)
	}
	return *s, nil
}

func isSupportedKeyType(kty, crv string) bool {
	if kty == "RSA" {
		return true
	}
	for _, f := range algorithms {
		if f.kty == kty && f.crv == crv {
			return true
		}
	}
	return false
}

var errZeroPublicKey = errors.New("key: zero PublicKey holds no key")

// JWK returns a copy of the JSON that ParsePublicKey accepted; nil for the zero PublicKey.
func (k PublicKey) JWK() []byte { return bytes.Clone(k.jwk) }

// storedPublic is the JSON form of a PublicKey inside stored records.
type storedPublic struct {
	JWK json.RawMessage
}

// MarshalJSON encodes k as {"JWK": <the accepted JWK>}, the form stored records already carry.
// It refuses the zero PublicKey, which UnmarshalJSON could not read back.
func (k PublicKey) MarshalJSON() ([]byte, error) {
	if k.jwk == nil {
		return nil, errZeroPublicKey
	}
	return json.Marshal(storedPublic{k.jwk})
}

// UnmarshalJSON decodes the form MarshalJSON writes and parses its JWK with ParsePublicKey.
func (k *PublicKey) UnmarshalJSON(data []byte) error {
	var stored storedPublic
	if err := json.Unmarshal(data, &stored); err != nil {
		return fmt.Errorf("key: decode PublicKey: %w", err)
	}
	p, err := ParsePublicKey(stored.JWK)
	if err != nil {
		return err
	}
	*k = p
	return nil
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint of k, base64url without padding.
func (k PublicKey) Thumbprint() (string, error) {
	if k.thumbprint == "" {
		return "", errZeroPublicKey
	}
	return k.thumbprint, nil
}

// CryptoKey returns k as an *ecdsa.PublicKey, ed25519.PublicKey or *rsa.PublicKey.
// Every copy of k returns the same value, so the caller must not modify it.
func (k PublicKey) CryptoKey() (crypto.PublicKey, error) {
	if k.key == nil {
		return nil, errZeroPublicKey
	}
	return k.key, nil
}

// MinRSABits is the minimum RSA modulus size for signatures (RFC 7518 §3.3 and §3.5).
const MinRSABits = 2048

// ValidateRSAModulus refuses a nil key or an RSA modulus below MinRSABits with ErrKeyType.
func ValidateRSAModulus(k *rsa.PublicKey) error {
	if k == nil || k.N == nil || k.N.BitLen() < MinRSABits {
		return fmt.Errorf("%w: nil RSA key or modulus below %d bits", ErrKeyType, MinRSABits)
	}
	return nil
}
