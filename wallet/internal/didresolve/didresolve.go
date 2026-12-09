// Package didresolve resolves did:jwk, did:key and did:web DIDs or DID URLs through one document model.
// It returns only verification methods listed under the requested verification relationship.
package didresolve

import (
	"context"
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/btcsuite/btcd/address/v2/base58"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/key"
)

var (
	// ErrMalformed reports a DID, DID URL or DID document that does not follow DID Core or its method's syntax.
	ErrMalformed = errors.New("didresolve: malformed")
	// ErrMethodNotAllowed reports a DID method outside Resolver.Methods.
	ErrMethodNotAllowed = errors.New("didresolve: DID method not allowed")
	// ErrNotFound reports a DID URL fragment that names no verification method of the document.
	ErrNotFound = errors.New("didresolve: verification method not found")
	// ErrRelationship reports a verification method, or a whole document, outside the requested relationship.
	ErrRelationship = errors.New("didresolve: not in the verification relationship")
	// ErrVerificationMaterial reports verification material that is not a supported signing key.
	ErrVerificationMaterial = errors.New("didresolve: verification material is not a supported signing key")
	// ErrFetch reports that a did:web fetch was unavailable, including statuses matched by httpfetch.IsUnavailableStatus.
	ErrFetch = errors.New("didresolve: did:web fetch failed")
	// ErrDocumentRefused reports an oversized did:web document or a non-2xx status not matched by httpfetch.IsUnavailableStatus.
	ErrDocumentRefused = errors.New("didresolve: did:web document refused")
)

// Relationship is a DID Core verification relationship.
type Relationship string

// The verification relationships callers select by.
const (
	RelationshipAssertionMethod Relationship = "assertionMethod"
	RelationshipAuthentication  Relationship = "authentication"
)

// VerificationMethod is one resolved verification method; its controller is always the resolved DID.
type VerificationMethod struct {
	ID     string // absolute DID URL
	Public key.PublicKey
}

// Resolver resolves DIDs of the methods it allows.
type Resolver struct {
	Methods []string     // DID method names to resolve ("jwk", "key", "web"); every other method is refused
	Client  *http.Client // did:web retrievals, which never follow redirects
	Limit   int64        // did:web document bytes; zero means httpfetch.DefaultLimit
}

// Validate reports unusable resolver configuration with errconfig.ErrConfig.
func (r Resolver) Validate() error {
	for _, method := range r.Methods {
		if !slices.Contains([]string{"jwk", "key", "web"}, method) {
			return fmt.Errorf("%w: didresolve: unknown method %q", errconfig.ErrConfig, method)
		}
	}
	if slices.Contains(r.Methods, "web") && r.Client == nil {
		return fmt.Errorf("%w: didresolve: nil client for web", errconfig.ErrConfig)
	}
	return nil
}

// Resolve returns the verification methods that didURL's document lists under rel.
// A DID URL with a fragment selects that one method; a DID selects every method under rel.
func (r Resolver) Resolve(ctx context.Context, didURL string, rel Relationship) ([]VerificationMethod, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	did, method, msid, fragment, err := parseDIDURL(didURL)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(r.Methods, method) {
		return nil, fmt.Errorf("%w: %q", ErrMethodNotAllowed, method)
	}
	var doc *document
	switch method {
	case "jwk":
		doc, err = jwkDocument(did, msid)
	case "key":
		doc, err = keyDocument(did, msid)
	case "web":
		doc, err = r.fetchWebDocument(ctx, did, msid)
	}
	if err != nil {
		return nil, err
	}
	want := ""
	if fragment != "" {
		want = did + "#" + fragment
	}
	return doc.findMethods(want, rel)
}

// parseDIDURL splits a DID URL that carries at most a fragment (DID Core §3.1, §3.2).
func parseDIDURL(didURL string) (did, method, msid, fragment string, err error) {
	did, fragment, hasFragment := strings.Cut(didURL, "#")
	if hasFragment && fragment == "" {
		return "", "", "", "", fmt.Errorf("%w: empty fragment in %q", ErrMalformed, didURL)
	}
	rest, ok := strings.CutPrefix(did, "did:")
	if !ok {
		return "", "", "", "", fmt.Errorf("%w: %q is not a DID", ErrMalformed, didURL)
	}
	method, msid, ok = strings.Cut(rest, ":")
	if !ok || method == "" || strings.IndexFunc(method, func(c rune) bool { return (c < 'a' || c > 'z') && (c < '0' || c > '9') }) >= 0 {
		return "", "", "", "", fmt.Errorf("%w: method name of %q", ErrMalformed, didURL)
	}
	if msid == "" || strings.HasSuffix(msid, ":") || strings.IndexFunc(msid, func(c rune) bool { return !isIDChar(c) }) >= 0 {
		return "", "", "", "", fmt.Errorf("%w: method-specific identifier of %q (paths and queries are not resolved)", ErrMalformed, didURL)
	}
	return did, method, msid, fragment, nil
}

// isIDChar reports whether c belongs to the DID Core idchar set, ":" and the "%" of a pct-encoded triplet.
func isIDChar(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(".-_:%", c)
}

// rawMethod is a verification method as a document states it.
type rawMethod struct {
	ID                 string         `json:"id"`
	Type               string         `json:"type"`
	Controller         string         `json:"controller"`
	PublicKeyJWK       jsontext.Value `json:"publicKeyJwk"`
	PublicKeyMultibase string         `json:"publicKeyMultibase"`
	embeddedIn         Relationship   // the only relationship an embedded method may be used for (DID Core §5.3)
}

// document is a DID document reduced to its methods and the relationships selected by.
type document struct {
	did     string
	methods map[string]rawMethod // by absolute DID URL
	rels    map[Relationship][]string
}

func (d *document) addMethod(m rawMethod) error {
	if _, dup := d.methods[m.ID]; dup {
		return fmt.Errorf("%w: duplicate verification method %q", ErrMalformed, m.ID)
	}
	d.methods[m.ID] = m
	return nil
}

func (d *document) findMethods(want string, rel Relationship) ([]VerificationMethod, error) {
	ids := d.rels[rel]
	if want != "" {
		if !slices.Contains(ids, want) {
			if _, ok := d.methods[want]; ok {
				return nil, fmt.Errorf("%w: %q is not under %s", ErrRelationship, want, rel)
			}
			return nil, fmt.Errorf("%w: %q", ErrNotFound, want)
		}
		ids = []string{want}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: %s of %q is empty", ErrRelationship, rel, d.did)
	}
	out := make([]VerificationMethod, 0, len(ids))
	for _, id := range ids {
		m, ok := d.methods[id]
		if !ok {
			return nil, fmt.Errorf("%w: %s names %q, which is not a verification method of %q", ErrMalformed, rel, id, d.did)
		}
		if m.embeddedIn != "" && m.embeddedIn != rel {
			return nil, fmt.Errorf("%w: %q is embedded in %s, not %s", ErrRelationship, id, m.embeddedIn, rel)
		}
		vm, err := m.verificationMethod(d.did)
		if err != nil {
			return nil, err
		}
		out = append(out, vm)
	}
	return out, nil
}

func (m rawMethod) verificationMethod(did string) (VerificationMethod, error) {
	if !strings.HasPrefix(m.ID, did+"#") || len(m.ID) == len(did)+1 {
		return VerificationMethod{}, fmt.Errorf("%w: verification method %q is not a DID URL of %q", ErrMalformed, m.ID, did)
	}
	if m.Controller != did {
		return VerificationMethod{}, fmt.Errorf("%w: verification method %q has controller %q, not %q", ErrMalformed, m.ID, m.Controller, did)
	}
	var public key.PublicKey
	var err error
	switch {
	case m.PublicKeyJWK != nil && m.PublicKeyMultibase != "":
		return VerificationMethod{}, fmt.Errorf("%w: verification method %q carries two keys", ErrMalformed, m.ID)
	case m.Type == "Multikey" && m.PublicKeyMultibase != "":
		public, err = multikeyJWK(m.PublicKeyMultibase)
	case (m.Type == "JsonWebKey" || m.Type == "JsonWebKey2020") && m.PublicKeyJWK != nil:
		public, err = signingJWK(m.PublicKeyJWK)
	default:
		return VerificationMethod{}, fmt.Errorf("%w: verification method %q of type %q with this key material", ErrVerificationMaterial, m.ID, m.Type)
	}
	if err != nil {
		return VerificationMethod{}, fmt.Errorf("verification method %q: %w", m.ID, err)
	}
	return VerificationMethod{ID: m.ID, Public: public}, nil
}

// signingJWK admits a public JWK of a key type a JWS or Data Integrity proof can be verified under.
func signingJWK(raw []byte) (key.PublicKey, error) {
	var probe struct {
		Use string `json:"use"`
	}
	// RFC 7517 §4 requires ignoring unknown JWK members.
	if err := json.Unmarshal(raw, &probe); err != nil {
		return key.PublicKey{}, fmt.Errorf("%w: JWK: %w", ErrMalformed, err)
	}
	if probe.Use == "enc" {
		return key.PublicKey{}, fmt.Errorf("%w: JWK use \"enc\"", ErrVerificationMaterial)
	}
	public, err := key.ParsePublicKey(raw)
	switch {
	case errors.Is(err, key.ErrKeyType):
		return key.PublicKey{}, fmt.Errorf("%w: %w", ErrVerificationMaterial, err)
	case err != nil:
		return key.PublicKey{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return public, nil
}

// Multicodec codes of the public key types a Multikey may carry here.
const (
	codecEd25519 = 0xed
	codecP256    = 0x1200
)

// multikeyJWK decodes a base58btc Multikey value (Controlled Identifiers §2.2.2) into a JWK.
func multikeyJWK(multibase string) (key.PublicKey, error) {
	encoded, ok := strings.CutPrefix(multibase, "z")
	decoded := base58.Decode(encoded)
	if !ok || len(decoded) == 0 {
		return key.PublicKey{}, fmt.Errorf("%w: %q is not base58btc multibase", ErrMalformed, multibase)
	}
	codec, n := binary.Uvarint(decoded)
	if n <= 0 || n != len(binary.AppendUvarint(nil, codec)) {
		return key.PublicKey{}, fmt.Errorf("%w: multicodec prefix of %q is not a minimal varint", ErrMalformed, multibase)
	}
	raw := decoded[n:]
	var jwk map[string]string
	switch codec {
	case codecEd25519:
		if len(raw) != 32 {
			return key.PublicKey{}, fmt.Errorf("%w: Ed25519 key of %d bytes", ErrMalformed, len(raw))
		}
		jwk = map[string]string{"kty": "OKP", "crv": "Ed25519", "x": b64(raw)}
	case codecP256:
		x, y, err := decompressP256(raw)
		if err != nil {
			return key.PublicKey{}, err
		}
		jwk = map[string]string{"kty": "EC", "crv": "P-256", "x": b64(x), "y": b64(y)}
	default:
		return key.PublicKey{}, fmt.Errorf("%w: multicodec 0x%x", ErrVerificationMaterial, codec)
	}
	data, err := json.Marshal(jwk, json.Deterministic(true))
	if err != nil {
		return key.PublicKey{}, fmt.Errorf("didresolve: encode JWK: %w", err)
	}
	return signingJWK(data)
}
