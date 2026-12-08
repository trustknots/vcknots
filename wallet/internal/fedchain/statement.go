package fedchain

import (
	"crypto"
	"encoding/json"
	"encoding/json/jsontext"
	"math/big"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/numericdate"
	"github.com/trustknots/vcknots/wallet/key"
)

// statementTyp is the typ header of an Entity Statement; the media type spelling is not accepted (Section 3).
const statementTyp = "entity-statement+jwt"

// algorithms are every asymmetric algorithm jws accepts; Section 3 says implementations SHOULD verify RS256.
var algorithms = jws.Algorithms()

// standardClaims are the claims of Section 3.1, which crit must not list.
var standardClaims = []string{
	"iss", "sub", "iat", "exp", "jwks", "metadata", "crit", "authority_hints", "trust_anchor_hints",
	"trust_marks", "trust_mark_issuers", "trust_mark_owners", "constraints", "metadata_policy",
	"metadata_policy_crit", "source_endpoint", "aud", "trust_anchor",
}

// decodedStatement is an Entity Statement whose claims are checked but whose signature is not verified yet.
type decodedStatement struct {
	EntityStatement
	signed   *jws.Message
	refused  []refusedKey // jwks entries publicKeys left out
	iat, exp *big.Rat
}

// parseStatement parses and checks the claims of one Entity Statement (Sections 3.1 and 10.2) without verifying its signature.
func parseStatement(raw string) (*decodedStatement, error) {
	signed, payload, err := parseUnverified(raw)
	if err != nil {
		return nil, failure(ErrInvalidChain, "entity statement is not a JWT: %w", err)
	}
	s := &decodedStatement{signed: signed}
	if s.Issuer, err = requiredString(payload, "iss"); err != nil {
		return nil, err
	}
	if s.Subject, err = requiredString(payload, "sub"); err != nil {
		return nil, err
	}
	if s.iat, err = requiredTime(payload, "iat"); err != nil {
		return nil, err
	}
	if s.exp, err = requiredTime(payload, "exp"); err != nil {
		return nil, err
	}
	if s.exp.Cmp(s.iat) <= 0 {
		return nil, failure(ErrInvalidChain, "entity statement expiration is invalid")
	}
	s.IssuedAt, s.ExpiresAt = numericDateTime(s.iat), numericDateTime(s.exp)
	if err := verifyCriticalClaims(payload); err != nil {
		return nil, err
	}
	if err := checkSubordinateClaimsAllowed(payload, s.isSubordinate()); err != nil {
		return nil, err
	}
	if s.JWKS, s.refused, err = jwksClaim(payload["jwks"]); err != nil {
		return nil, err
	}
	for name, field := range map[string]*map[string]any{"metadata": &s.Metadata, "metadata_policy": &s.MetadataPolicy, "constraints": &s.Constraints} {
		value, ok := payload[name]
		if !ok {
			continue
		}
		if *field, ok = value.(map[string]any); !ok {
			return nil, failure(ErrInvalidChain, "entity statement %s claim must be an object", name)
		}
	}
	return s, nil
}

// parseUnverified parses raw under the accepted algorithms and decodes its payload; nothing in it is trusted yet.
func parseUnverified(raw string) (*jws.Message, map[string]any, error) {
	signed, err := jws.Parse(raw, algorithms)
	if err != nil {
		return nil, nil, err
	}
	payload, err := decodeObject(signed.UnverifiedPayload())
	return signed, payload, err
}

// checkSubordinateClaimsAllowed applies Section 3.1: metadata_policy, constraints and metadata_policy_crit belong to Subordinate Statements.
func checkSubordinateClaimsAllowed(payload map[string]any, subordinate bool) error {
	for _, name := range []string{"metadata_policy", "constraints", "metadata_policy_crit"} {
		if _, ok := payload[name]; ok && !subordinate {
			return failure(ErrInvalidChain, "entity statement %s claim is only allowed in subordinate statements", name)
		}
	}
	value, ok := payload["metadata_policy_crit"]
	if !ok {
		return nil
	}
	operators, ok := asNonEmptyStrings(value)
	if !ok || len(operators) == 0 {
		return failure(ErrInvalidChain, "entity statement metadata_policy_crit claim must be a non-empty string array")
	}
	// Every operator this package understands is standard, and Section 3.1 forbids listing those, so any entry refuses.
	if isStandardOperator(operators[0]) {
		return failure(ErrInvalidChain, "entity statement metadata_policy_crit claim must not include standard metadata policy operators")
	}
	return failure(ErrInvalidChain, "metadata_policy_crit operator %q is unsupported", operators[0])
}

// verifyCriticalClaims applies Section 3.1 crit; this package understands no extension claim, so any listed claim refuses.
func verifyCriticalClaims(payload map[string]any) error {
	value, ok := payload["crit"]
	if !ok {
		return nil
	}
	claims, ok := asNonEmptyStrings(value)
	if !ok || len(claims) == 0 {
		return failure(ErrInvalidChain, "entity statement crit claim must be a non-empty string array")
	}
	seen := map[string]bool{}
	for _, claim := range claims {
		if seen[claim] {
			return failure(ErrInvalidChain, "entity statement crit claim must not contain duplicates")
		}
		seen[claim] = true
	}
	claim := claims[0]
	for _, standard := range standardClaims {
		if claim == standard {
			return failure(ErrInvalidChain, "entity statement crit claim must not include standard claims")
		}
	}
	if _, ok := payload[claim]; !ok {
		return failure(ErrInvalidChain, "entity statement critical claim %q is not present", claim)
	}
	return failure(ErrInvalidChain, "entity statement critical claim %q is unsupported", claim)
}

func requiredString(payload map[string]any, name string) (string, error) {
	value, ok := payload[name].(string)
	if !ok || value == "" {
		return "", failure(ErrInvalidChain, "entity statement %s claim is required", name)
	}
	return value, nil
}

func requiredTime(payload map[string]any, name string) (*big.Rat, error) {
	number, ok := payload[name].(json.Number)
	if !ok {
		return nil, failure(ErrInvalidChain, "entity statement %s claim is required", name)
	}
	value, err := numericdate.Parse(jsontext.Value(number.String()))
	if err != nil {
		return nil, failure(ErrInvalidChain, "entity statement %s: %w", name, err)
	}
	seconds := new(big.Int).Quo(value.Num(), value.Denom())
	if value.Sign() <= 0 || !seconds.IsInt64() {
		return nil, failure(ErrInvalidChain, "entity statement %s is outside the supported range", name)
	}
	return value, nil
}

func numericDateTime(date *big.Rat) time.Time {
	seconds := new(big.Int).Quo(date.Num(), date.Denom())
	fraction := new(big.Rat).Sub(date, new(big.Rat).SetInt(seconds))
	nanos := fraction.Mul(fraction, big.NewRat(int64(time.Second), 1))
	return time.Unix(seconds.Int64(), new(big.Int).Quo(nanos.Num(), nanos.Denom()).Int64()).UTC()
}

// jwksClaim reads the required jwks claim through publicKeys.
// A refused entry verifies nothing, so it is left out rather than refusing the statement (RFC 7517 §5).
func jwksClaim(value any) (jose.JSONWebKeySet, []refusedKey, error) {
	object, ok := value.(map[string]any)
	entries, entriesOK := object["keys"].([]any)
	if !ok || !entriesOK || len(entries) == 0 {
		return jose.JSONWebKeySet{}, nil, failure(ErrInvalidChain, "entity statement jwks claim is required")
	}
	set, refused := publicKeys(entries)
	return set, refused, nil
}

// refusedKey is a JWK Set entry key.ParsePublicKey refused; kid is empty when the entry had none.
type refusedKey struct {
	kid string
	err error
}

// publicKeys converts each JWK Set entry through key.ParsePublicKey and records every refusal.
func publicKeys(entries []any) (jose.JSONWebKeySet, []refusedKey) {
	set := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(entries))}
	var refused []refusedKey
	for _, entry := range entries {
		members, isObject := entry.(map[string]any)
		var kid string
		if isObject {
			kid = optionalJWKString(members, "kid")
		}
		public, err := cryptoKey(entry)
		if err != nil {
			refused = append(refused, refusedKey{kid, err})
			continue
		}
		alg := optionalJWKString(members, "alg")
		use := optionalJWKString(members, "use")
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: public, KeyID: kid, Algorithm: alg, Use: use})
	}
	return set, refused
}

func optionalJWKString(members map[string]any, name string) string {
	if value, ok := members[name].(string); ok {
		return value
	}
	return ""
}

func cryptoKey(entry any) (crypto.PublicKey, error) {
	raw, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	parsed, err := key.ParsePublicKey(raw)
	if err != nil {
		return nil, err
	}
	return parsed.CryptoKey()
}

// verifySignature verifies signed under the key of keys that its protected header names in kid (Section 10.2).
// refused names the entries of the same JWK Set that publicKeys left out.
func verifySignature(signed *jws.Message, keys jose.JSONWebKeySet, refused []refusedKey) error {
	if typ, ok := signed.Header.ExtraHeaders[jose.HeaderType].(string); !ok || typ != statementTyp {
		return failure(ErrInvalidChain, "entity statement typ is invalid")
	}
	kid := signed.Header.KeyID
	if kid == "" {
		return failure(ErrInvalidChain, "entity statement kid is required")
	}
	candidates := keys.Key(kid)
	if len(candidates) == 0 {
		if i := slices.IndexFunc(refused, func(r refusedKey) bool { return r.kid == kid }); i >= 0 {
			return failure(ErrInvalidChain, "entity statement kid %q names a JWKS entry that was left out: %w", kid, refused[i].err)
		}
		return failure(ErrInvalidChain, "entity statement kid is not in JWKS")
	}
	var last error
	for _, key := range candidates {
		if key.Algorithm != "" && key.Algorithm != signed.Header.Algorithm || key.Use != "" && key.Use != "sig" {
			continue
		}
		if _, last = signed.Verify(key.Key); last == nil {
			return nil
		}
	}
	if last == nil {
		return failure(ErrInvalidChain, "entity statement signature is invalid: no key of kid %q allows %s", kid, signed.Header.Algorithm)
	}
	return failure(ErrInvalidChain, "entity statement signature is invalid: %w", last)
}
