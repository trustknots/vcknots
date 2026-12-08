// Package fedchain validates and discovers OpenID Federation 1.0 Trust Chains and derives an Entity's metadata from them.
// Nothing read from an Entity Statement is trusted until the whole chain verifies up to a given Trust Anchor;
// which Trust Anchors to accept and which Entity Type metadata to read are the caller's choice.
package fedchain

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/numericdate"
)

var (
	// ErrFetch reports that an Entity Statement fetch was unavailable, including HTTP 408, 429 and 5xx.
	ErrFetch = errors.New("fedchain: entity statement fetch failed")
	// ErrStatementRefused reports a disallowed destination or an unacceptable Entity Statement response.
	ErrStatementRefused = errors.New("fedchain: entity statement refused")
	// ErrInvalidChain reports a Trust Chain that fails validation (Sections 3, 4, 6.2 and 10.2).
	ErrInvalidChain = errors.New("fedchain: trust chain invalid")
	// ErrUnresolved reports discovery that found no chain to a Trust Anchor within the Resolver's bounds (Section 10.1).
	ErrUnresolved = errors.New("fedchain: trust chain unresolved")
	// ErrPolicy reports metadata policies that are malformed, cannot be merged or reject the metadata (Section 6.1).
	ErrPolicy = errors.New("fedchain: metadata policy error")
	// ErrMetadata reports Entity Type metadata that is missing, malformed or disallowed by a constraint.
	ErrMetadata = errors.New("fedchain: metadata derivation failed")
)

// failure wraps sentinel; format may use %w to keep a cause.
func failure(sentinel error, format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{sentinel}, args...)...)
}

// TrustAnchor is a Trust Anchor's Entity Identifier with the Federation Entity Keys obtained for it out of band.
// Build it with NewTrustAnchor; Resolver refuses the zero TrustAnchor with errconfig.ErrConfig.
type TrustAnchor struct {
	entityID string
	keys     jose.JSONWebKeySet
}

// NewTrustAnchor returns the Trust Anchor entityID whose Federation Entity Keys are the JWK Set jwks.
// It refuses with errconfig.ErrConfig an entityID that is not an Entity Identifier, a set with no keys,
// an entry that key.ParsePublicKey refuses, or keys without unique kids (Section 3.1.1).
func NewTrustAnchor(entityID string, jwks json.RawMessage) (TrustAnchor, error) {
	if _, err := parseFederationURL(entityID, "trust anchor entity identifier"); err != nil {
		return TrustAnchor{}, failure(errconfig.ErrConfig, "%w", err)
	}
	object, err := decodeObject(jwks)
	if err != nil {
		return TrustAnchor{}, failure(errconfig.ErrConfig, "trust anchor %s JWKS: %w", entityID, err)
	}
	entries, ok := object["keys"].([]any)
	if !ok {
		return TrustAnchor{}, failure(errconfig.ErrConfig, "trust anchor %s JWKS has no keys", entityID)
	}
	keys, refused := publicKeys(entries)
	switch {
	case len(refused) > 0:
		return TrustAnchor{}, failure(errconfig.ErrConfig, "trust anchor %s JWKS entry %q: %w", entityID, refused[0].kid, refused[0].err)
	case len(keys.Keys) == 0:
		return TrustAnchor{}, failure(errconfig.ErrConfig, "trust anchor %s JWKS has no keys", entityID)
	}
	kids := map[string]bool{}
	for _, k := range keys.Keys {
		if k.KeyID == "" || kids[k.KeyID] {
			return TrustAnchor{}, failure(errconfig.ErrConfig, "trust anchor %s JWKS needs a unique kid on every key, not %q", entityID, k.KeyID)
		}
		kids[k.KeyID] = true
	}
	return TrustAnchor{entityID: entityID, keys: keys}, nil
}

// validateTrustAnchors refuses with errconfig.ErrConfig an empty set or a TrustAnchor not built by NewTrustAnchor.
func validateTrustAnchors(anchors []TrustAnchor) error {
	if len(anchors) == 0 {
		return failure(errconfig.ErrConfig, "no trust anchor configured")
	}
	if slices.ContainsFunc(anchors, func(a TrustAnchor) bool { return a.entityID == "" }) {
		return failure(errconfig.ErrConfig, "trust anchor not built by NewTrustAnchor")
	}
	return nil
}

// EntityStatement is one signature-verified Entity Statement of a Trust Chain (Section 3).
type EntityStatement struct {
	Issuer, Subject     string
	IssuedAt, ExpiresAt time.Time
	JWKS                jose.JSONWebKeySet // left out: entries key.ParsePublicKey refuses
	Metadata            map[string]any     // keyed by Entity Type; nil when absent
	MetadataPolicy      map[string]any     // Subordinate Statements only
	Constraints         map[string]any     // Subordinate Statements only
}

func (s *EntityStatement) isSubordinate() bool { return s.Issuer != s.Subject }

// TrustChain is a validated Trust Chain: the subject's Entity Configuration first and the Trust Anchor's last (Section 4).
type TrustChain struct {
	SubjectEntityID     string
	TrustAnchorEntityID string
	ExpiresAt           time.Time // the earliest exp of the statements (Section 10.4)
	Statements          []EntityStatement
}

func verifyTrustChain(statements []string, subject string, anchors []TrustAnchor, now time.Time, skew time.Duration) (*TrustChain, error) {
	if err := validateTrustAnchors(anchors); err != nil {
		return nil, err
	}
	if len(statements) == 0 {
		return nil, failure(ErrInvalidChain, "trust chain must contain at least one statement")
	}
	decoded := make([]*decodedStatement, 0, len(statements))
	for _, raw := range statements {
		statement, err := parseStatement(raw)
		if err != nil {
			return nil, err
		}
		decoded = append(decoded, statement)
	}
	first, last := decoded[0], decoded[len(decoded)-1]
	for _, statement := range decoded {
		if err := numericdate.Verify(statement.iat, "iat", now, skew); err != nil {
			return nil, failure(ErrInvalidChain, "entity statement is not active yet: %w", err)
		}
		if err := numericdate.Verify(statement.exp, "exp", now, skew); err != nil {
			return nil, failure(ErrInvalidChain, "entity statement has expired: %w", err)
		}
	}
	if first.Issuer != subject || first.Subject != subject {
		return nil, failure(ErrInvalidChain, "trust chain subject does not match")
	}
	for i := range len(decoded) - 1 {
		// Every statement between the two Entity Configurations is a Subordinate Statement (Section 4).
		if decoded[i].Issuer != decoded[i+1].Subject || i > 0 && !decoded[i].isSubordinate() {
			return nil, failure(ErrInvalidChain, "trust chain topology is invalid")
		}
	}
	if err := verifyConstraints(decoded); err != nil {
		return nil, err
	}
	if last.isSubordinate() {
		return nil, failure(ErrInvalidChain, "trust anchor statement must be self-issued")
	}
	i := slices.IndexFunc(anchors, func(a TrustAnchor) bool { return a.entityID == last.Issuer })
	if i < 0 {
		return nil, failure(ErrInvalidChain, "trust anchor is not configured")
	}
	if err := verifyChainSignatures(decoded, anchors[i].keys); err != nil {
		return nil, err
	}
	chain := &TrustChain{SubjectEntityID: subject, TrustAnchorEntityID: anchors[i].entityID, Statements: make([]EntityStatement, len(decoded))}
	for j, statement := range decoded {
		chain.Statements[j] = statement.EntityStatement
		if j == 0 || statement.ExpiresAt.Before(chain.ExpiresAt) {
			chain.ExpiresAt = statement.ExpiresAt
		}
	}
	return chain, nil
}

// verifyChainSignatures checks every signature Section 10.2 requires, and also the anchor's self-signature.
func verifyChainSignatures(statements []*decodedStatement, anchorKeys jose.JSONWebKeySet) error {
	if err := verifySignature(statements[0].signed, statements[0].JWKS, statements[0].refused); err != nil {
		return err
	}
	for i := range len(statements) - 1 {
		if err := verifySignature(statements[i].signed, statements[i+1].JWKS, statements[i+1].refused); err != nil {
			return err
		}
	}
	last := statements[len(statements)-1]
	if err := verifySignature(last.signed, last.JWKS, last.refused); err != nil {
		return err
	}
	return verifySignature(last.signed, anchorKeys, nil)
}

// verifyConstraints applies each Subordinate Statement's constraints to the chain below it (Section 6.2).
func verifyConstraints(statements []*decodedStatement) error {
	for i := 1; i < len(statements); i++ {
		statement := statements[i]
		if !statement.isSubordinate() || statement.Constraints == nil {
			continue
		}
		if err := checkPathLengthAllowed(statement.Constraints, i); err != nil {
			return err
		}
		if err := verifyNamingConstraints(statement.Constraints, statements[:i+1]); err != nil {
			return err
		}
		if value, ok := statement.Constraints["allowed_entity_types"]; ok {
			types, ok := asNonEmptyStrings(value)
			if !ok || slices.Contains(types, federationEntityType) {
				return failure(ErrInvalidChain, "allowed_entity_types must be a string array without federation_entity")
			}
		}
	}
	return nil
}

// checkPathLengthAllowed applies Section 6.2.1; the statement at index i sits above i-1 Intermediate Entities.
func checkPathLengthAllowed(constraints map[string]any, i int) error {
	value, ok := constraints["max_path_length"]
	if !ok {
		return nil
	}
	limit, ok := jsonInteger(value)
	if !ok || limit < 0 {
		return failure(ErrInvalidChain, "constraints max_path_length must be a non-negative integer")
	}
	if int64(i-1) > limit {
		return failure(ErrInvalidChain, "trust chain violates max_path_length constraint")
	}
	return nil
}

// verifyNamingConstraints applies Section 6.2.2 to the hosts of the Entity Identifiers below the constraining statement.
func verifyNamingConstraints(constraints map[string]any, below []*decodedStatement) error {
	value, ok := constraints["naming_constraints"]
	if !ok {
		return nil
	}
	naming, ok := value.(map[string]any)
	if !ok {
		return failure(ErrInvalidChain, "naming_constraints must be an object")
	}
	permitted, err := optionalSubtrees(naming, "permitted")
	if err != nil {
		return err
	}
	excluded, err := optionalSubtrees(naming, "excluded")
	if err != nil {
		return err
	}
	for _, statement := range below {
		parsed, err := url.Parse(statement.Subject)
		if err != nil {
			return failure(ErrInvalidChain, "entity identifier is not a URL: %w", err)
		}
		if parsed.Host == "" {
			return failure(ErrInvalidChain, "entity identifier %q has no host", statement.Subject)
		}
		host := strings.ToLower(parsed.Hostname())
		inside := func(subtree string) bool { return isHostInSubtree(host, subtree) }
		if permitted != nil && !slices.ContainsFunc(permitted, inside) || slices.ContainsFunc(excluded, inside) {
			return failure(ErrInvalidChain, "trust chain violates naming_constraints")
		}
	}
	return nil
}

func optionalSubtrees(naming map[string]any, name string) ([]string, error) {
	value, ok := naming[name]
	if !ok {
		return nil, nil
	}
	subtrees, ok := asNonEmptyStrings(value)
	if !ok {
		return nil, failure(ErrInvalidChain, "naming_constraints.%s must be a string array", name)
	}
	return subtrees, nil
}

// isHostInSubtree follows RFC 5280 §4.2.1.10: ".example.com" matches hosts below it, "example.com" only itself.
func isHostInSubtree(host, subtree string) bool {
	subtree = strings.ToLower(subtree)
	if strings.HasPrefix(subtree, ".") {
		return strings.HasSuffix(host, subtree) && len(host) > len(subtree)
	}
	return host == subtree
}
