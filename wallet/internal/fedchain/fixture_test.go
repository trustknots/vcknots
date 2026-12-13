package fedchain

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

const verifierType = "openid_credential_verifier"

var (
	testNow      = time.Date(2026, 5, 19, 4, 0, 0, 0, time.UTC)
	testIssuedAt = testNow.Unix() - 60
)

type signingKey struct {
	kid     string
	alg     jose.SignatureAlgorithm
	private crypto.Signer
	jwks    jose.JSONWebKeySet
}

func newKey(t testing.TB, kid string) signingKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return newSigningKey(kid, jose.ES256, private)
}

func newSigningKey(kid string, alg jose.SignatureAlgorithm, private crypto.Signer) signingKey {
	public := jose.JSONWebKey{Key: private.Public(), KeyID: kid, Algorithm: string(alg), Use: "sig"}
	return signingKey{kid: kid, alg: alg, private: private, jwks: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public}}}
}

// anchor returns the Trust Anchor entityID whose only key is k.
func (k signingKey) anchor(t testing.TB, entityID string) TrustAnchor {
	t.Helper()
	jwks, err := json.Marshal(k.jwks)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := NewTrustAnchor(entityID, jwks)
	if err != nil {
		t.Fatal(err)
	}
	return anchor
}

// statement is the payload of one Entity Statement a test signs; nil claims are left out.
type statement struct {
	iss, sub                                               string
	jwks                                                   any // a jose.JSONWebKeySet, or a decoded JWK Set with arbitrary entries
	iat, exp                                               int64
	metadata, policy, policyCrit, constraints, hints, crit any
	extra                                                  map[string]any
}

type header struct {
	omitKid bool
	typ     string
}

func sign(t testing.TB, s statement, key signingKey, h header) string {
	t.Helper()
	claims := map[string]any{"iss": s.iss, "sub": s.sub, "iat": s.iat, "exp": s.exp, "jwks": s.jwks}
	for name, value := range s.extra {
		claims[name] = value
	}
	for name, value := range map[string]any{
		"metadata": s.metadata, "metadata_policy": s.policy, "metadata_policy_crit": s.policyCrit,
		"constraints": s.constraints, "authority_hints": s.hints, "crit": s.crit,
	} {
		if value != nil {
			claims[name] = value
		}
	}
	if h.typ == "" {
		h.typ = statementTyp
	}
	var signingKeyValue any = jose.JSONWebKey{Key: key.private, KeyID: key.kid}
	if h.omitKid {
		signingKeyValue = key.private
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: key.alg, Key: signingKeyValue}, (&jose.SignerOptions{}).WithType(jose.ContentType(h.typ)))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

// requireErr asserts err wraps sentinel and mentions every fragment.
func requireErr(t testing.TB, err, sentinel error, fragments ...string) {
	t.Helper()
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want %v", err, sentinel)
	}
	if errors.Is(sentinel, errconfig.ErrConfig) {
		for _, expected := range []error{ErrFetch, ErrStatementRefused, ErrInvalidChain, ErrUnresolved, ErrPolicy, ErrMetadata} {
			if errors.Is(err, expected) {
				t.Fatalf("configuration matches expected sentinel %v: %v", expected, err)
			}
		}
	} else if errors.Is(err, errconfig.ErrConfig) {
		t.Fatalf("expected refusal matches ErrConfig: %v", err)
	}
	if errors.Is(sentinel, ErrFetch) && errors.Is(err, ErrStatementRefused) || errors.Is(sentinel, ErrStatementRefused) && errors.Is(err, ErrFetch) {
		t.Fatalf("one statement cannot be both refused and unavailable: %v", err)
	}
	for _, fragment := range fragments {
		if !strings.Contains(err.Error(), fragment) {
			t.Fatalf("err %q does not mention %q", err, fragment)
		}
	}
}

// obj decodes a JSON literal the way a statement payload is decoded.
func obj(t testing.TB, literal string) map[string]any {
	t.Helper()
	value, err := decodeObject([]byte(literal))
	if err != nil {
		t.Fatalf("bad literal %s: %v", literal, err)
	}
	return value
}

func requireJSON(t testing.TB, got map[string]any, want string) {
	t.Helper()
	if !equalJSON(got, obj(t, want)) {
		encoded, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		t.Fatalf("got %s, want %s", encoded, want)
	}
}

func pairs(chain *TrustChain) [][2]string {
	out := make([][2]string, len(chain.Statements))
	for i, s := range chain.Statements {
		out[i] = [2]string{s.Issuer, s.Subject}
	}
	return out
}

func fetchEndpointMetadata(endpoint string) map[string]any {
	return map[string]any{federationEntityType: map[string]any{"federation_fetch_endpoint": endpoint}}
}

// federation serves Entity Statements by URL from one TLS server, so Entity Identifiers are paths on it.
type federation struct {
	*httptest.Server
	mu        sync.Mutex
	responses map[string]string
	requests  []string
}

func newFederation(t testing.TB) *federation {
	t.Helper()
	f := &federation{responses: map[string]string{}}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested := "https://" + r.Host + r.URL.RequestURI()
		f.mu.Lock()
		f.requests = append(f.requests, requested)
		body, ok := f.responses[requested]
		f.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", statementMediaType)
		if _, err := w.Write([]byte(body)); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *federation) entity(name string) string { return f.URL + "/" + name }

func (f *federation) endpoint(name string) string { return f.URL + "/" + name + "/fetch" }

func (f *federation) serveConfiguration(t testing.TB, entityID, jwt string) {
	t.Helper()
	u, err := configurationURL(entityID)
	if err != nil {
		t.Fatal(err)
	}
	f.serve(u, jwt)
}

func (f *federation) serveSubordinate(t testing.TB, endpoint, subject, jwt string) {
	t.Helper()
	u, err := subordinateURL(endpoint, subject)
	if err != nil {
		t.Fatal(err)
	}
	f.serve(u, jwt)
}

func (f *federation) serve(u, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if body == "" {
		delete(f.responses, u)
		return
	}
	f.responses[u] = body
}

func (f *federation) requested() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func (f *federation) resolver(anchors ...TrustAnchor) *Resolver {
	return &Resolver{HTTPClient: f.Client(), TrustAnchors: anchors}
}

// hierarchy is verifier -> intermediate -> anchor, with an optional direct verifier -> anchor edge.
type hierarchy struct {
	*federation
	verifier, intermediate, anchor string
	leafKey, intermediateKey       signingKey
	anchorKey                      signingKey
	trustAnchor                    TrustAnchor
}

type hierarchyOptions struct {
	verifierHints          func(h *hierarchy) []string
	intermediateHints      func(h *hierarchy) []string
	leafPolicy             map[string]any
	intermediatePolicy     map[string]any
	direct                 bool
	directSignedByVerifier bool
	directPolicy           map[string]any
	noAnchor               bool
}

func newHierarchy(t testing.TB, opts hierarchyOptions) *hierarchy {
	t.Helper()
	f := newFederation(t)
	h := &hierarchy{
		federation: f, verifier: f.entity("verifier"), intermediate: f.entity("intermediate"), anchor: f.entity("anchor"),
		leafKey: newKey(t, "leaf-key"), intermediateKey: newKey(t, "intermediate-key"), anchorKey: newKey(t, "anchor-key"),
	}
	h.trustAnchor = h.anchorKey.anchor(t, h.anchor)
	verifierHints, intermediateHints := []string{h.intermediate}, []string{h.anchor}
	if opts.verifierHints != nil {
		verifierHints = opts.verifierHints(h)
	}
	if opts.intermediateHints != nil {
		intermediateHints = opts.intermediateHints(h)
	}
	orNil := func(m map[string]any) any {
		if m == nil {
			return nil
		}
		return m
	}
	f.serveConfiguration(t, h.verifier, sign(t, statement{
		iss: h.verifier, sub: h.verifier, jwks: h.leafKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 600,
		hints: verifierHints, metadata: map[string]any{verifierType: map[string]any{"client_name": "Original verifier"}},
	}, h.leafKey, header{}))
	f.serveConfiguration(t, h.intermediate, sign(t, statement{
		iss: h.intermediate, sub: h.intermediate, jwks: h.intermediateKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 700,
		hints: intermediateHints, metadata: fetchEndpointMetadata(f.endpoint("intermediate")),
	}, h.intermediateKey, header{}))
	f.serveSubordinate(t, f.endpoint("intermediate"), h.verifier, sign(t, statement{
		iss: h.intermediate, sub: h.verifier, jwks: h.leafKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 400,
		policy: orNil(opts.leafPolicy),
	}, h.intermediateKey, header{}))
	if opts.noAnchor {
		return h
	}
	f.serveSubordinate(t, f.endpoint("anchor"), h.intermediate, sign(t, statement{
		iss: h.anchor, sub: h.intermediate, jwks: h.intermediateKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 500,
		policy: orNil(opts.intermediatePolicy),
	}, h.anchorKey, header{}))
	f.serveConfiguration(t, h.anchor, sign(t, statement{
		iss: h.anchor, sub: h.anchor, jwks: h.anchorKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 900,
		metadata: fetchEndpointMetadata(f.endpoint("anchor")),
	}, h.anchorKey, header{}))
	if opts.direct {
		signer := h.anchorKey
		if opts.directSignedByVerifier {
			signer = h.leafKey
		}
		f.serveSubordinate(t, f.endpoint("anchor"), h.verifier, sign(t, statement{
			iss: h.anchor, sub: h.verifier, jwks: h.leafKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 300,
			policy: orNil(opts.directPolicy),
		}, signer, header{}))
	}
	return h
}

// essentialName is a policy no metadata of the hierarchy satisfies.
var essentialName = map[string]any{verifierType: map[string]any{"organization_name": map[string]any{"essential": true}}}

func (h *hierarchy) resolver() *Resolver {
	return h.federation.resolver(h.trustAnchor)
}

func (h *hierarchy) viaIntermediate() [][2]string {
	return [][2]string{{h.verifier, h.verifier}, {h.intermediate, h.verifier}, {h.anchor, h.intermediate}, {h.anchor, h.anchor}}
}

func (h *hierarchy) directPath() [][2]string {
	return [][2]string{{h.verifier, h.verifier}, {h.anchor, h.verifier}, {h.anchor, h.anchor}}
}

func bothHints(h *hierarchy) []string { return []string{h.intermediate, h.anchor} }

// generated serves a configuration and subordinate statement for any Entity name, with hints given as a function.
type generated struct {
	*httptest.Server
	hints  func(name string) []string
	anchor string

	mu       sync.Mutex
	keys     map[string]signingKey
	requests []string
}

func newGenerated(t testing.TB, hints func(name string) []string) *generated {
	t.Helper()
	g := &generated{hints: hints, anchor: "anchor", keys: map[string]signingKey{}}
	g.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.requests = append(g.requests, r.URL.RequestURI())
		count := len(g.requests)
		g.mu.Unlock()
		if count > 2000 { // keeps an unbounded resolver from running for minutes
			http.NotFound(w, r)
			return
		}
		name, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/e/"), "/")
		var body string
		switch rest {
		case ".well-known/openid-federation":
			body = g.configuration(t, name)
		case "fetch":
			body = g.subordinate(t, name, strings.TrimPrefix(r.URL.Query().Get("sub"), g.URL+"/e/"))
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", statementMediaType)
		if _, err := w.Write([]byte(body)); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(g.Close)
	return g
}

func (g *generated) entity(name string) string { return g.URL + "/e/" + name }

func (g *generated) key(t testing.TB, name string) signingKey {
	g.mu.Lock()
	defer g.mu.Unlock()
	key, ok := g.keys[name]
	if !ok {
		key = newKey(t, name+"-key")
		g.keys[name] = key
	}
	return key
}

func (g *generated) configuration(t testing.TB, name string) string {
	s := statement{
		iss: g.entity(name), sub: g.entity(name), jwks: g.key(t, name).jwks, iat: testIssuedAt, exp: testIssuedAt + 600,
		metadata: fetchEndpointMetadata(g.entity(name) + "/fetch"),
	}
	if name != g.anchor {
		var hints []string
		for _, hint := range g.hints(name) {
			hints = append(hints, g.entity(hint))
		}
		s.hints = hints
	}
	return sign(t, s, g.key(t, name), header{})
}

func (g *generated) subordinate(t testing.TB, issuer, subject string) string {
	return sign(t, statement{iss: g.entity(issuer), sub: g.entity(subject), jwks: g.key(t, subject).jwks, iat: testIssuedAt, exp: testIssuedAt + 300},
		g.key(t, issuer), header{})
}

func (g *generated) requested() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.requests...)
}

func (g *generated) resolver(t testing.TB) *Resolver {
	return &Resolver{HTTPClient: g.Client(), TrustAnchors: []TrustAnchor{g.key(t, g.anchor).anchor(t, g.entity(g.anchor))}}
}

// fanOut hints at n parents of every Entity.
func fanOut(n int) func(string) []string {
	return func(name string) []string {
		hints := make([]string, n)
		for i := range hints {
			hints[i] = name + "." + string(rune('a'+i))
		}
		return hints
	}
}

// line hints from "v" through n intermediates to the anchor.
func line(n int) func(string) []string {
	return func(name string) []string {
		var i int
		if name != "v" {
			i = int(name[1]-'0') + 1
		}
		if i >= n {
			return []string{"anchor"}
		}
		return []string{"i" + string(rune('0'+i))}
	}
}
