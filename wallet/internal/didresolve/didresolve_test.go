package didresolve_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2/base58"
	jose "github.com/go-jose/go-jose/v4"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/didresolve"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/key"
)

var allMethods = []string{"jwk", "key", "web"}

type row struct {
	name    string
	didURL  string
	rel     didresolve.Relationship
	wantErr error
	want    []string // "<verification method id> <JWK thumbprint>"
}

func ctx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	return c
}

func run(t *testing.T, r didresolve.Resolver, rows []row) {
	t.Helper()
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			got, err := r.Resolve(ctx(t), tc.didURL, tc.rel)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Resolve(%q, %s) error = %v, want %v", tc.didURL, tc.rel, err, tc.wantErr)
			}
			var ids []string
			for _, vm := range got {
				tp, err := vm.Public.Thumbprint()
				if err != nil {
					t.Fatalf("%s: returned key: %v", vm.ID, err)
				}
				ids = append(ids, vm.ID+" "+tp)
			}
			if !slices.Equal(ids, tc.want) {
				t.Errorf("Resolve(%q, %s) = %q, want %q", tc.didURL, tc.rel, ids, tc.want)
			}
		})
	}
}

func jwkJSON(t *testing.T, pub any) []byte {
	t.Helper()
	raw, err := jose.JSONWebKey{Key: pub}.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func thumbprint(t *testing.T, jwk []byte) string {
	t.Helper()
	p, err := key.ParsePublicKey(jwk)
	if err != nil {
		t.Fatal(err)
	}
	tp, err := p.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	return tp
}

func edPublic(t *testing.T) ed25519.PublicKey {
	return fixture.As[ed25519.PublicKey](fixture.Key(t, jose.EdDSA).Public())
}

func p256Public(t *testing.T) *ecdsa.PublicKey {
	return fixture.As[*ecdsa.PublicKey](fixture.Key(t, jose.ES256).Public())
}

func multikey(codec uint64, raw []byte) string {
	return "z" + base58.Encode(append(binary.AppendUvarint(nil, codec), raw...))
}

func compressed(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	b, err := pub.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{2 + b[64]&1}, b[1:33]...)
}

// nonCanonical sets an unused trailing bit of a did:jwk whose JWK length leaves some.
func nonCanonical(did string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, did[len(did)-1])
	return did[:len(did)-1] + string(alphabet[last|1])
}

func didJWK(raw []byte) string { return "did:jwk:" + base64.RawURLEncoding.EncodeToString(raw) }

func TestDIDJWK(t *testing.T) {
	ed, p256 := jwkJSON(t, edPublic(t)), jwkJSON(t, p256Public(t))
	edDID, p256DID := didJWK(ed), didJWK(p256)
	encDID := didJWK([]byte(`{"kty":"OKP","crv":"Ed25519","use":"enc","x":"` + base64.RawURLEncoding.EncodeToString(edPublic(t)) + `"}`))
	privateDID := didJWK(jwkJSON(t, fixture.Key(t, jose.EdDSA)))
	x25519DID := didJWK([]byte(`{"kty":"OKP","crv":"X25519","x":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `"}`))
	run(t, didresolve.Resolver{Methods: []string{"jwk", "key"}}, []row{
		{name: "resolve Ed25519 assertionMethod", didURL: edDID + "#0", rel: didresolve.RelationshipAssertionMethod, want: []string{edDID + "#0 " + thumbprint(t, ed)}},
		{name: "resolve P-256 authentication by DID", didURL: p256DID, rel: didresolve.RelationshipAuthentication, want: []string{p256DID + "#0 " + thumbprint(t, p256)}},
		{name: "malformed base64url", didURL: "did:jwk:%%%", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed non-canonical base64url", didURL: nonCanonical(edDID), rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed not JSON", didURL: didJWK([]byte("not json")), rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed private JWK", didURL: privateDID, rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed empty fragment", didURL: edDID + "#", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "key-type mismatch X25519", didURL: x25519DID, rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrVerificationMaterial},
		{name: "relationship use enc not assertionMethod", didURL: encDID + "#0", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrVerificationMaterial},
		{name: "relationship use enc not authentication", didURL: encDID, rel: didresolve.RelationshipAuthentication, wantErr: didresolve.ErrVerificationMaterial},
		{name: "fragment other than 0", didURL: edDID + "#1", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrNotFound},
	})
}

func TestDIDKey(t *testing.T) {
	edMSID := multikey(0xed, edPublic(t))
	p256MSID := multikey(0x1200, compressed(t, p256Public(t)))
	edDID, p256DID := "did:key:"+edMSID, "did:key:"+p256MSID
	edTP, p256TP := thumbprint(t, jwkJSON(t, edPublic(t))), thumbprint(t, jwkJSON(t, p256Public(t)))
	run(t, didresolve.Resolver{Methods: []string{"jwk", "key"}}, []row{
		{name: "resolve Ed25519 assertionMethod", didURL: edDID + "#" + edMSID, rel: didresolve.RelationshipAssertionMethod, want: []string{edDID + "#" + edMSID + " " + edTP}},
		{name: "resolve Ed25519 authentication by DID", didURL: edDID, rel: didresolve.RelationshipAuthentication, want: []string{edDID + "#" + edMSID + " " + edTP}},
		{name: "resolve P-256 assertionMethod", didURL: p256DID + "#" + p256MSID, rel: didresolve.RelationshipAssertionMethod, want: []string{p256DID + "#" + p256MSID + " " + p256TP}},
		{name: "resolve P-256 authentication", didURL: p256DID + "#" + p256MSID, rel: didresolve.RelationshipAuthentication, want: []string{p256DID + "#" + p256MSID + " " + p256TP}},
		{name: "malformed no multibase prefix", didURL: "did:key:" + edMSID[1:], rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed base58 alphabet", didURL: "did:key:z0OIl", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed Ed25519 length", didURL: "did:key:" + multikey(0xed, edPublic(t)[:31]), rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed non-minimal multicodec varint", didURL: "did:key:z" + base58.Encode(append([]byte{0xed, 0x81, 0x00}, edPublic(t)...)), rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed P-256 point", didURL: "did:key:" + multikey(0x1200, make([]byte, 33)), rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "key-type mismatch X25519", didURL: "did:key:" + multikey(0xec, make([]byte, 32)), rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrVerificationMaterial},
		{name: "fragment names another key", didURL: edDID + "#" + p256MSID, rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrNotFound},
	})
	run(t, didresolve.Resolver{Methods: []string{"jwk"}}, []row{
		{name: "method not allowed", didURL: edDID, rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMethodNotAllowed},
	})
}

func webHost(host string) string {
	return strings.ReplaceAll(host, ":", "%3A")
}

// webServer serves h over TLS and returns a client that dials it for every host; its certificate covers example.com.
func webServer(t *testing.T, h http.Handler) *http.Client {
	server, client := fixture.NewTLSServer(t, h)
	transport := fixture.As[*http.Transport](client.Transport).Clone()
	addr := server.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	c := *client
	c.Transport = transport
	return &c
}

func TestDIDWeb(t *testing.T) {
	docs := map[string]func(did string) any{}
	client := webServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/did.json")
		doc, ok := docs[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/did+json")
		if s, ok := doc("").(string); ok {
			if _, err := w.Write([]byte(s)); err != nil {
				t.Error(err)
			}
			return
		}
		if err := json.NewEncoder(w).Encode(doc("did:web:" + webHost(r.Host) + ":" + name)); err != nil {
			t.Error(err)
		}
	}))
	base := "did:web:example.com"
	ed, p256 := jwkJSON(t, edPublic(t)), jwkJSON(t, p256Public(t))
	p256Multikey := multikey(0x1200, compressed(t, p256Public(t)))
	x25519 := json.RawMessage(`{"kty":"OKP","crv":"X25519","x":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `"}`)
	vm := func(did, id, typ string, material map[string]any) map[string]any {
		m := map[string]any{"id": id, "type": typ, "controller": did}
		m["https://example.com/extension"] = true
		for k, v := range material {
			m[k] = v
		}
		return m
	}
	docs["ok"] = func(did string) any {
		return map[string]any{
			"@context":           "https://www.w3.org/ns/did/v1",
			"id":                 did,
			"verificationMethod": []any{vm(did, "#a", "JsonWebKey", map[string]any{"publicKeyJwk": json.RawMessage(ed)})},
			"assertionMethod":    []any{"#a"},
			"authentication":     []any{vm(did, did+"#b", "Multikey", map[string]any{"publicKeyMultibase": p256Multikey})},
		}
	}
	docs["x25519"] = func(did string) any {
		return map[string]any{"id": did, "assertionMethod": []any{vm(did, "#k", "JsonWebKey", map[string]any{"publicKeyJwk": x25519})}}
	}
	docs["typemismatch"] = func(did string) any {
		return map[string]any{"id": did, "assertionMethod": []any{vm(did, "#k", "Multikey", map[string]any{"publicKeyJwk": json.RawMessage(ed)})}}
	}
	docs["wrongid"] = func(string) any { return map[string]any{"id": "did:web:example.com", "assertionMethod": []any{}} }
	docs["notjson"] = func(string) any { return "<html></html>" }
	docs["foreign"] = func(did string) any {
		return map[string]any{"id": did, "assertionMethod": []any{"did:example:other#k"}}
	}
	docs["noassertion"] = func(did string) any {
		return map[string]any{"id": did, "authentication": []any{vm(did, "#a", "JsonWebKey", map[string]any{"publicKeyJwk": json.RawMessage(ed)})}}
	}
	docs["foreignmethod"] = func(did string) any {
		return map[string]any{"id": did, "assertionMethod": []any{vm("did:example:other", "did:example:other#k", "JsonWebKey", map[string]any{"publicKeyJwk": json.RawMessage(ed)})}}
	}
	docs["duplicate"] = func(did string) any {
		k := vm(did, "#a", "JsonWebKey", map[string]any{"publicKeyJwk": json.RawMessage(ed)})
		return map[string]any{"id": did, "verificationMethod": []any{k}, "assertionMethod": []any{k}}
	}
	docs["nocontroller"] = func(did string) any {
		return map[string]any{"id": did, "assertionMethod": []any{vm("", "#a", "JsonWebKey", map[string]any{"publicKeyJwk": json.RawMessage(ed)})}}
	}
	docs["othercontroller"] = func(did string) any {
		return map[string]any{"id": did, "assertionMethod": []any{vm("did:example:attacker", "#a", "JsonWebKey", map[string]any{"publicKeyJwk": json.RawMessage(ed)})}}
	}
	docs["dupref"] = func(did string) any {
		return map[string]any{"id": did, "verificationMethod": []any{vm(did, "#a", "JsonWebKey", map[string]any{"publicKeyJwk": json.RawMessage(ed)})}, "assertionMethod": []any{"#a", "#a"}}
	}
	docs["crossembed"] = func(did string) any {
		return map[string]any{"id": did, "authentication": []any{vm(did, "#b", "JsonWebKey", map[string]any{"publicKeyJwk": json.RawMessage(ed)})}, "assertionMethod": []any{"#b"}}
	}
	docs["encjwk"] = func(did string) any {
		enc := json.RawMessage(`{"kty":"OKP","crv":"Ed25519","use":"enc","x":"` + base64.RawURLEncoding.EncodeToString(edPublic(t)) + `"}`)
		return map[string]any{"id": did, "assertionMethod": []any{vm(did, "#a", "JsonWebKey", map[string]any{"publicKeyJwk": enc})}}
	}
	docs["twokeys"] = func(did string) any {
		return map[string]any{"id": did, "assertionMethod": []any{vm(did, "#a", "JsonWebKey", map[string]any{"publicKeyJwk": json.RawMessage(ed), "publicKeyMultibase": p256Multikey})}}
	}
	ok := base + ":ok"
	okPort := "did:web:example.com%3A8443:ok"
	run(t, didresolve.Resolver{Methods: allMethods, Client: client}, []row{
		{name: "resolve referenced JsonWebKey assertionMethod", didURL: ok + "#a", rel: didresolve.RelationshipAssertionMethod, want: []string{ok + "#a " + thumbprint(t, ed)}},
		{name: "resolve embedded Multikey P-256 authentication", didURL: ok + "#b", rel: didresolve.RelationshipAuthentication, want: []string{ok + "#b " + thumbprint(t, p256)}},
		{name: "resolve every assertionMethod by DID", didURL: ok, rel: didresolve.RelationshipAssertionMethod, want: []string{ok + "#a " + thumbprint(t, ed)}},
		{name: "relationship assertion key not authentication", didURL: ok + "#a", rel: didresolve.RelationshipAuthentication, wantErr: didresolve.ErrRelationship},
		{name: "relationship authentication key not assertionMethod", didURL: ok + "#b", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrRelationship},
		{name: "resolve with explicit port", didURL: okPort + "#a", rel: didresolve.RelationshipAssertionMethod, want: []string{okPort + "#a " + thumbprint(t, ed)}},
		{name: "relationship method embedded in authentication referenced from assertionMethod", didURL: base + ":crossembed#b", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrRelationship},
		{name: "key-type mismatch JWK use enc", didURL: base + ":encjwk#a", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrVerificationMaterial},
		{name: "malformed controller other than the DID", didURL: base + ":othercontroller#a", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed method listed twice in one relationship", didURL: base + ":dupref", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed method carrying two keys", didURL: base + ":twokeys#a", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed IPv4 host", didURL: "did:web:127.0.0.1", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed IPv6 host", didURL: "did:web:%5B%3A%3A1%5D%3A8443", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed dot-dot segment", didURL: base + ":admin:..:ok", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed encoded dot-dot segment", didURL: base + ":admin:%2E%2E:ok", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed uppercase host", didURL: "did:web:EXAMPLE.com:ok", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed trailing-dot host", didURL: "did:web:example.com.:ok", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed empty port", didURL: "did:web:example.com%3A:ok", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed non-ASCII host", didURL: "did:web:%C3%A9xample.com:ok", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "relationship empty", didURL: base + ":noassertion", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrRelationship},
		{name: "fragment not in document", didURL: ok + "#zz", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrNotFound},
		{name: "key-type mismatch X25519", didURL: base + ":x25519", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrVerificationMaterial},
		{name: "key-type mismatch Multikey carrying a JWK", didURL: base + ":typemismatch#k", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrVerificationMaterial},
		{name: "malformed document id", didURL: base + ":wrongid", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed document body", didURL: base + ":notjson", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed reference to another DID", didURL: base + ":foreign", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed method of another DID", didURL: base + ":foreignmethod", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed duplicate method id", didURL: base + ":duplicate", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed method without controller", didURL: base + ":nocontroller", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed path separator in part", didURL: base + ":a%2Fb", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed query", didURL: ok + "?versionId=1", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "malformed userinfo in domain", didURL: "did:web:example.com%40evil.example", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMalformed},
		{name: "document not found", didURL: base + ":missing", rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrDocumentRefused},
	})
	run(t, didresolve.Resolver{Methods: []string{"key"}, Client: client}, []row{
		{name: "method not allowed", didURL: ok, rel: didresolve.RelationshipAssertionMethod, wantErr: didresolve.ErrMethodNotAllowed},
	})
}

func TestDIDWebHTTPStatus(t *testing.T) {
	const did = "did:web:example.com"
	public := jwkJSON(t, edPublic(t))
	for _, tc := range []struct {
		name      string
		status    int
		wantErr   error
		wantCause error
	}{
		{name: "200", status: 200},
		{name: "299", status: 299},
		{name: "300", status: 300, wantErr: didresolve.ErrDocumentRefused},
		{name: "302", status: 302, wantErr: didresolve.ErrDocumentRefused},
		{name: "399", status: 399, wantErr: didresolve.ErrDocumentRefused},
		{name: "400", status: 400, wantErr: didresolve.ErrDocumentRefused},
		{name: "404", status: 404, wantErr: didresolve.ErrDocumentRefused},
		{name: "408", status: 408, wantErr: didresolve.ErrFetch},
		{name: "410", status: 410, wantErr: didresolve.ErrDocumentRefused},
		{name: "429", status: 429, wantErr: didresolve.ErrFetch},
		{name: "499", status: 499, wantErr: didresolve.ErrDocumentRefused},
		{name: "500", status: 500, wantErr: didresolve.ErrFetch},
		{name: "599", status: 599, wantErr: didresolve.ErrFetch},
		{name: "600", status: 600, wantErr: didresolve.ErrDocumentRefused},
		{name: "transport failure", wantErr: didresolve.ErrFetch, wantCause: io.EOF},
		{name: "timeout", wantErr: didresolve.ErrFetch, wantCause: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := webServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch tc.name {
				case "transport failure":
					panic(http.ErrAbortHandler)
				case "timeout":
					<-r.Context().Done()
				default:
					w.Header().Set("Location", "/redirected/did.json")
					w.WriteHeader(tc.status)
					if err := json.NewEncoder(w).Encode(map[string]any{
						"id": did,
						"assertionMethod": []any{map[string]any{
							"id": "#a", "type": "JsonWebKey", "controller": did, "publicKeyJwk": json.RawMessage(public),
						}},
					}); err != nil {
						t.Error(err)
					}
				}
			}))
			if tc.name == "timeout" {
				client.Timeout = 20 * time.Millisecond
			}
			got, err := (didresolve.Resolver{Methods: allMethods, Client: client}).Resolve(ctx(t), did, didresolve.RelationshipAssertionMethod)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Resolve error = %v, want %v", err, tc.wantErr)
			}
			for _, sentinel := range []error{didresolve.ErrFetch, didresolve.ErrDocumentRefused} {
				if errors.Is(err, sentinel) != errors.Is(tc.wantErr, sentinel) {
					t.Fatalf("Resolve error = %v, errors.Is(%v) = %v", err, sentinel, errors.Is(err, sentinel))
				}
			}
			if tc.wantCause != nil && !errors.Is(err, tc.wantCause) {
				t.Fatalf("Resolve error = %v, want cause %v", err, tc.wantCause)
			}
			if tc.wantErr == nil && (len(got) != 1 || got[0].ID != did+"#a" || thumbprint(t, got[0].Public.JWK()) != thumbprint(t, public)) {
				t.Fatalf("Resolve = %v, want document's verification method", got)
			}
		})
	}
}

func TestDIDWebBoundedFetchNoRedirect(t *testing.T) {
	var targetHits atomic.Int32
	client := webServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		did := "did:web:" + webHost(r.Host)
		switch r.URL.Path {
		case "/redirect/did.json":
			http.Redirect(w, r, "/target/did.json", http.StatusFound)
		case "/target/did.json":
			targetHits.Add(1)
			if _, err := w.Write([]byte(`{"id":"` + did + `:redirect","assertionMethod":[]}`)); err != nil {
				t.Error(err)
			}
		case "/large/did.json":
			_, _ = w.Write([]byte(`{"id":"` + did + `:large","padding":"` + strings.Repeat("x", 4096) + `"}`)) //nolint:errcheck // The client can close the connection when the size limit is reached.
		default:
			http.NotFound(w, r)
		}
	}))
	base := "did:web:example.com"
	unbounded := *client
	unbounded.Timeout = 0
	rows := []struct {
		name      string
		r         didresolve.Resolver
		ctx       context.Context
		didURL    string
		wantErr   error
		wantCause error
	}{
		{name: "redirect refused", r: didresolve.Resolver{Methods: allMethods, Client: client}, ctx: ctx(t), didURL: base + ":redirect", wantErr: didresolve.ErrDocumentRefused},
		{name: "body over limit", r: didresolve.Resolver{Methods: allMethods, Client: client, Limit: 1024}, ctx: ctx(t), didURL: base + ":large", wantErr: didresolve.ErrDocumentRefused, wantCause: httpfetch.ErrBodyTooLarge},
		{name: "no deadline", r: didresolve.Resolver{Methods: allMethods, Client: &unbounded}, ctx: t.Context(), didURL: base + ":large", wantErr: wallet.ErrConfig},
		{name: "nil client", r: didresolve.Resolver{Methods: allMethods}, ctx: ctx(t), didURL: base + ":large", wantErr: wallet.ErrConfig},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.r.Resolve(tc.ctx, tc.didURL, didresolve.RelationshipAssertionMethod)
			if errors.Is(tc.wantErr, wallet.ErrConfig) {
				assertConfig(t, err)
			}
			if !errors.Is(err, tc.wantErr) || (tc.wantCause != nil && !errors.Is(err, tc.wantCause)) {
				t.Fatalf("Resolve(%q) error = %v, want %v wrapping %v", tc.didURL, err, tc.wantErr, tc.wantCause)
			}
			for _, sentinel := range []error{didresolve.ErrFetch, didresolve.ErrDocumentRefused} {
				if errors.Is(err, sentinel) != errors.Is(tc.wantErr, sentinel) {
					t.Fatalf("Resolve error = %v, errors.Is(%v) = %v", err, sentinel, errors.Is(err, sentinel))
				}
			}
		})
	}
	if n := targetHits.Load(); n != 0 {
		t.Errorf("redirect target fetched %d times, want 0", n)
	}
}

func TestConfigurationBeforeDID(t *testing.T) {
	for _, r := range []didresolve.Resolver{{Methods: []string{"web"}}, {Methods: []string{"unknown"}}} {
		_, err := r.Resolve(t.Context(), "not a DID", didresolve.RelationshipAssertionMethod)
		assertConfig(t, err)
	}
}

func assertConfig(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("error = %v, want ErrConfig", err)
	}
	for _, expected := range []error{didresolve.ErrMalformed, didresolve.ErrMethodNotAllowed, didresolve.ErrNotFound, didresolve.ErrRelationship, didresolve.ErrVerificationMaterial, didresolve.ErrFetch, didresolve.ErrDocumentRefused} {
		if errors.Is(err, expected) {
			t.Fatalf("configuration matches expected sentinel %v: %v", expected, err)
		}
	}
}
