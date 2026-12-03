package didresolve

import (
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
)

func newDocument(did string) *document {
	return &document{did: did, methods: map[string]rawMethod{}, rels: map[Relationship][]string{}}
}

func (d *document) addSigningMethod(m rawMethod) {
	d.methods[m.ID] = m
	d.rels[RelationshipAssertionMethod] = []string{m.ID}
	d.rels[RelationshipAuthentication] = []string{m.ID}
}

// jwkDocument expands did:jwk to its one verification method "#0".
func jwkDocument(did, msid string) (*document, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(msid)
	if err != nil {
		return nil, fmt.Errorf("%w: did:jwk identifier: %w", ErrMalformed, err)
	}
	m := rawMethod{ID: did + "#0", Type: "JsonWebKey", Controller: did, PublicKeyJWK: raw}
	doc := newDocument(did)
	doc.addSigningMethod(m)
	return doc, nil
}

// keyDocument expands did:key: one Multikey method named by its own multibase value.
func keyDocument(did, msid string) (*document, error) {
	if _, err := multikeyJWK(msid); err != nil {
		return nil, fmt.Errorf("did:key identifier: %w", err)
	}
	doc := newDocument(did)
	doc.addSigningMethod(rawMethod{ID: did + "#" + msid, Type: "Multikey", Controller: did, PublicKeyMultibase: msid})
	return doc, nil
}

func (r Resolver) fetchWebDocument(ctx context.Context, did, msid string) (*document, error) {
	u, err := webDocumentURL(msid)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("didresolve: request: %w", err)
	}
	req.Header.Set("Accept", "application/did+json, application/json")
	resp, err := httpfetch.Do(r.Client, req, httpfetch.Options{Limit: r.Limit})
	if err != nil {
		if errors.Is(err, errconfig.ErrConfig) {
			return nil, err
		}
		cause := ErrFetch
		if errors.Is(err, httpfetch.ErrBodyTooLarge) {
			cause = ErrDocumentRefused
		}
		return nil, fmt.Errorf("%w: %w", cause, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		cause := ErrDocumentRefused
		if httpfetch.IsUnavailableStatus(resp.StatusCode) {
			cause = ErrFetch
		}
		return nil, fmt.Errorf("%w: %s answered HTTP %d", cause, u, resp.StatusCode)
	}
	var raw struct {
		ID                 string           `json:"id"`
		VerificationMethod []rawMethod      `json:"verificationMethod"`
		AssertionMethod    []jsontext.Value `json:"assertionMethod"`
		Authentication     []jsontext.Value `json:"authentication"`
	}
	// Allow document extensions (DID Core §4.1) and extra verification method properties (§5.2).
	if err := json.Unmarshal(resp.Body, &raw); err != nil {
		return nil, fmt.Errorf("%w: did:web document: %w", ErrMalformed, err)
	}
	if raw.ID != did {
		return nil, fmt.Errorf("%w: did:web document id %q is not %q", ErrMalformed, raw.ID, did)
	}
	doc := newDocument(did)
	for _, m := range raw.VerificationMethod {
		if m.ID, err = absoluteID(m.ID, did); err != nil {
			return nil, err
		}
		if err := doc.addMethod(m); err != nil {
			return nil, err
		}
	}
	for rel, entries := range map[Relationship][]jsontext.Value{RelationshipAssertionMethod: raw.AssertionMethod, RelationshipAuthentication: raw.Authentication} {
		for _, entry := range entries {
			id, err := doc.addEntry(entry, rel)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", rel, err)
			}
			if slices.Contains(doc.rels[rel], id) {
				return nil, fmt.Errorf("%w: %s lists %q twice", ErrMalformed, rel, id)
			}
			doc.rels[rel] = append(doc.rels[rel], id)
		}
	}
	return doc, nil
}

// addEntry reads a relationship entry, a reference or an embedded method (DID Core §5.3), and returns its id.
func (d *document) addEntry(entry jsontext.Value, rel Relationship) (string, error) {
	if entry.Kind() == '"' {
		var ref string
		if err := json.Unmarshal(entry, &ref); err != nil {
			return "", fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		return absoluteID(ref, d.did)
	}
	var m rawMethod
	// DID Core §5.2 allows extra verification method properties, including embedded methods (§5.3).
	if err := json.Unmarshal(entry, &m); err != nil {
		return "", fmt.Errorf("%w: embedded verification method: %w", ErrMalformed, err)
	}
	id, err := absoluteID(m.ID, d.did)
	if err != nil {
		return "", err
	}
	m.ID, m.embeddedIn = id, rel
	return id, d.addMethod(m)
}

// absoluteID resolves a fragment-only relative DID URL against did (DID Core §3.2.2).
func absoluteID(ref, did string) (string, error) {
	switch {
	case len(ref) > 1 && ref[0] == '#':
		return did + ref, nil
	case strings.HasPrefix(ref, "did:"):
		return ref, nil
	}
	return "", fmt.Errorf("%w: verification method id %q", ErrMalformed, ref)
}

// webDocumentURL applies the did:web method's DID-to-HTTPS transformation.
func webDocumentURL(msid string) (string, error) {
	parts := strings.Split(msid, ":")
	for i, part := range parts {
		decoded, err := url.PathUnescape(part)
		if err != nil {
			return "", fmt.Errorf("%w: did:web identifier part %d: %w", ErrMalformed, i, err)
		}
		if decoded == "" || decoded == "." || decoded == ".." || strings.ContainsAny(decoded, `/\?#`) {
			return "", fmt.Errorf("%w: did:web identifier part %d", ErrMalformed, i)
		}
		parts[i] = decoded
	}
	host := parts[0]
	if !isWebHost(host) {
		return "", fmt.Errorf("%w: did:web domain %q is not a lowercase ASCII host name with an optional port", ErrMalformed, host)
	}
	path := "/.well-known"
	if len(parts) > 1 {
		segments := make([]string, len(parts)-1)
		for i, s := range parts[1:] {
			segments[i] = url.PathEscape(s)
		}
		path = "/" + strings.Join(segments, "/")
	}
	return "https://" + host + path + "/did.json", nil
}

// isWebHost admits one spelling per host: lowercase LDH labels, no IP address (did:web §3.1), an optional port.
func isWebHost(hostport string) bool {
	host, port, hasPort := strings.Cut(hostport, ":")
	if hasPort && (port == "" || strings.Trim(port, "0123456789") != "") {
		return false
	}
	if net.ParseIP(host) != nil {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func decompressP256(compressed []byte) (x, y []byte, err error) {
	bx, by := elliptic.UnmarshalCompressed(elliptic.P256(), compressed)
	if bx == nil {
		return nil, nil, fmt.Errorf("%w: compressed P-256 point", ErrMalformed)
	}
	return bx.FillBytes(make([]byte, 32)), by.FillBytes(make([]byte, 32)), nil
}
