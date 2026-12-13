package did_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2/base58"
	jose "github.com/go-jose/go-jose/v4"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/didresolve"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/did"
)

func publicJWK(t *testing.T, private ed25519.PrivateKey) json.RawMessage {
	t.Helper()
	raw, err := (jose.JSONWebKey{Key: private.Public()}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signedRequest(t *testing.T, private ed25519.PrivateKey, header map[string]any, clientID string) oid4vp.SignedRequest {
	t.Helper()
	payload, err := json.Marshal(map[string]string{"client_id": clientID, "nonce": "request-nonce"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := jws.Sign(jose.EdDSA, header, payload, func(message []byte) ([]byte, error) {
		return ed25519.Sign(private, message), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	return oid4vp.SignedRequest{ClientID: clientID, SigningInput: []byte(parts[0] + "." + parts[1]), Signature: sig}
}

func TestAuthenticate(t *testing.T) {
	private := fixture.As[ed25519.PrivateKey](fixture.Key(t, jose.EdDSA))
	other := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := publicJWK(t, private)
	jwkDID := "did:jwk:" + base64.RawURLEncoding.EncodeToString(public)
	otherDID := "did:jwk:" + base64.RawURLEncoding.EncodeToString(publicJWK(t, other))
	encryptionJWK := append(append(json.RawMessage(nil), public[:len(public)-1]...), []byte(`,"use":"enc"}`)...)
	encryptionDID := "did:jwk:" + base64.RawURLEncoding.EncodeToString(encryptionJWK)
	multibase := "z" + base58.Encode(append([]byte{0xed, 0x01}, fixture.As[ed25519.PublicKey](private.Public())...))
	keyDID := "did:key:" + multibase
	webDID := "did:web:example.com"
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/did.json" {
			t.Errorf("unexpected DID document path %q", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/did+json")
		doc := map[string]any{
			"id": webDID,
			"verificationMethod": []any{
				map[string]any{"id": "#auth", "type": "JsonWebKey", "controller": webDID, "publicKeyJwk": public},
				map[string]any{"id": "#assertion", "type": "JsonWebKey", "controller": webDID, "publicKeyJwk": public},
			},
			"authentication":  []string{"#auth"},
			"assertionMethod": []string{"#assertion"},
		}
		if err := json.NewEncoder(w).Encode(doc); err != nil {
			t.Errorf("write DID document: %v", err)
		}
	}))
	transport := fixture.As[*http.Transport](client.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	client.Transport = transport
	client.Timeout = time.Minute
	prefix := string(presentation.PrefixDecentralizedIdentifier) + ":"
	rows := []struct {
		name    string
		did     string
		kid     string
		methods []string
		jwk     json.RawMessage
		x5c     []string
		signer  ed25519.PrivateKey
		mutate  func(*oid4vp.SignedRequest)
		cause   error
		refused bool
	}{
		{name: "valid did jwk", did: jwkDID, kid: jwkDID + "#0"},
		{name: "valid did key", did: keyDID, kid: keyDID + "#" + multibase},
		{name: "valid did web", did: webDID, kid: webDID + "#auth"},
		{name: "matching header jwk", did: jwkDID, kid: jwkDID + "#0", jwk: public},
		{name: "header jwk metadata does not change key identity", did: jwkDID, kid: jwkDID + "#0", jwk: append(append(json.RawMessage(nil), public[:len(public)-1]...), []byte(`,"kid":"different-name","use":"sig"}`)...)},
		{name: "x5c is not the verification key", did: jwkDID, kid: jwkDID + "#0", x5c: []string{base64.StdEncoding.EncodeToString(server.Certificate().Raw)}},
		{name: "kid of another DID", did: jwkDID, kid: otherDID + "#0", signer: other, refused: true},
		{name: "kid of another DID with the same key", did: jwkDID, kid: keyDID + "#" + multibase, refused: true},
		{name: "method not allowed", did: jwkDID, kid: jwkDID + "#0", methods: []string{"key"}, cause: didresolve.ErrMethodNotAllowed, refused: true},
		{name: "key is not signing material", did: encryptionDID, kid: encryptionDID + "#0", cause: didresolve.ErrVerificationMaterial, refused: true},
		{name: "key outside authentication", did: webDID, kid: webDID + "#assertion", cause: didresolve.ErrRelationship, refused: true},
		{name: "missing verification method", did: jwkDID, kid: jwkDID + "#missing", cause: didresolve.ErrNotFound, refused: true},
		{name: "missing kid", did: jwkDID, refused: true},
		{name: "kid is a bare DID", did: jwkDID, kid: jwkDID, refused: true},
		{name: "kid has an empty fragment", did: jwkDID, kid: jwkDID + "#", refused: true},
		{name: "relative kid", did: jwkDID, kid: "#0", refused: true},
		{name: "client id has a fragment", did: jwkDID + "#0", kid: jwkDID + "#0", refused: true},
		{name: "header jwk names another key", did: jwkDID, kid: jwkDID + "#0", jwk: publicJWK(t, other), refused: true},
		{name: "header jwk never authorizes another signer", did: jwkDID, kid: jwkDID + "#0", jwk: publicJWK(t, other), signer: other, refused: true},
		{name: "null header jwk", did: jwkDID, kid: jwkDID + "#0", jwk: json.RawMessage("null"), refused: true},
		{name: "signature uses an unauthorized key", did: jwkDID, kid: jwkDID + "#0", signer: other, cause: jws.ErrSignature, refused: true},
		{name: "tampered signature", did: jwkDID, kid: jwkDID + "#0", mutate: func(r *oid4vp.SignedRequest) { r.Signature[0] ^= 1 }, cause: jws.ErrSignature, refused: true},
		{name: "tampered signed header", did: jwkDID, kid: jwkDID + "#0", mutate: func(r *oid4vp.SignedRequest) {
			header, err := r.ProtectedHeader()
			if err != nil {
				t.Fatal(err)
			}
			_, payload, _ := strings.Cut(string(r.SigningInput), ".")
			r.SigningInput = []byte(base64.RawURLEncoding.EncodeToString(append([]byte(`{"changed":true,`), header[1:]...)) + "." + payload)
		}, cause: jws.ErrSignature, refused: true},
		{name: "wrong client identifier prefix", did: jwkDID, kid: jwkDID + "#0", mutate: func(r *oid4vp.SignedRequest) { r.ClientID = "redirect_uri:https://example.com" }, refused: true},
		{name: "malformed DID", did: "did:jwk:not-base64", kid: "did:jwk:not-base64#0", cause: didresolve.ErrMalformed, refused: true},
	}
	for _, tt := range rows {
		t.Run(tt.name, func(t *testing.T) {
			methods := tt.methods
			if methods == nil {
				methods = []string{"jwk", "key", "web"}
			}
			a, err := did.New(did.Options{Methods: methods, Client: client})
			if err != nil {
				t.Fatal(err)
			}
			header := map[string]any{"kid": tt.kid}
			if tt.jwk != nil {
				header["jwk"] = tt.jwk
			}
			if tt.x5c != nil {
				header["x5c"] = tt.x5c
			}
			signer := tt.signer
			if signer == nil {
				signer = private
			}
			r := signedRequest(t, signer, header, prefix+tt.did)
			if tt.mutate != nil {
				tt.mutate(&r)
			}
			got, err := a.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now})
			if tt.refused {
				if !errors.Is(err, presentation.ErrRefused) || errors.Is(err, wallet.ErrConfig) || errors.Is(err, wallet.ErrUnavailable) {
					t.Fatalf("Authenticate error = %v; want only ErrRefused", err)
				}
				if tt.cause != nil && !errors.Is(err, tt.cause) {
					t.Errorf("Authenticate lost cause %v: %v", tt.cause, err)
				}
				if got.ClientID != "" || got.Prefix != "" || got.Root != "" || len(got.Identity) != 0 {
					t.Errorf("refused request returned authentication: %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Prefix != presentation.PrefixDecentralizedIdentifier || got.ClientID != prefix+tt.did || got.Root != "" || len(got.Identity) != 0 {
				t.Errorf("authentication = %+v", got)
			}
		})
	}
}

func TestNew(t *testing.T) {
	for _, tt := range []struct {
		name string
		opts did.Options
	}{
		{name: "no methods"},
		{name: "unsupported method", opts: did.Options{Methods: []string{"example"}}},
		{name: "web without client", opts: did.Options{Methods: []string{"web"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, err := did.New(tt.opts)
			if a != nil || !errors.Is(err, wallet.ErrConfig) || errors.Is(err, presentation.ErrRefused) || errors.Is(err, wallet.ErrUnavailable) {
				t.Errorf("New = %v, %v; want nil, ErrConfig", a, err)
			}
		})
	}
	methods := []string{"jwk"}
	a, err := did.New(did.Options{Methods: methods})
	if err != nil {
		t.Fatal(err)
	}
	methods[0] = "example"
	private := fixture.As[ed25519.PrivateKey](fixture.Key(t, jose.EdDSA))
	jwkDID := "did:jwk:" + base64.RawURLEncoding.EncodeToString(publicJWK(t, private))
	r := signedRequest(t, private, map[string]any{"kid": jwkDID + "#0"}, "decentralized_identifier:"+jwkDID)
	if _, err := a.Authenticate(t.Context(), r, credential.VerificationTime{Now: fixture.Now}); err != nil {
		t.Fatalf("caller mutation changed the allowed methods: %v", err)
	}
	for _, zero := range []*did.Authenticator{nil, {}} {
		_, err := zero.Authenticate(t.Context(), oid4vp.SignedRequest{}, credential.VerificationTime{Now: fixture.Now})
		if !errors.Is(err, wallet.ErrConfig) || errors.Is(err, presentation.ErrRefused) {
			t.Errorf("unconstructed Authenticate error = %v; want ErrConfig before input refusal", err)
		}
	}
}

func TestAuthenticateWebErrors(t *testing.T) {
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/notfound/did.json":
			http.Error(w, "not found", http.StatusNotFound)
		case "/unavailable/did.json":
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case "/throttled/did.json":
			http.Error(w, "too many requests", http.StatusTooManyRequests)
		case "/redirect/did.json":
			http.Redirect(w, r, "/target/did.json", http.StatusFound)
		case "/large/did.json":
			if _, err := w.Write([]byte(strings.Repeat(" ", 2048))); err != nil {
				t.Errorf("write large document: %v", err)
			}
		case "/malformed/did.json":
			if _, err := w.Write([]byte("not a DID document")); err != nil {
				t.Errorf("write malformed document: %v", err)
			}
		case "/target/did.json":
			t.Error("did:web followed a redirect")
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
		}
	}))
	transport := fixture.As[*http.Transport](client.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	client.Transport = transport
	client.Timeout = time.Minute
	private := fixture.As[ed25519.PrivateKey](fixture.Key(t, jose.EdDSA))
	for _, tt := range []struct {
		name  string
		want  error
		cause error
	}{
		{name: "notfound", want: presentation.ErrRefused, cause: didresolve.ErrDocumentRefused},
		{name: "unavailable", want: wallet.ErrUnavailable, cause: didresolve.ErrFetch},
		{name: "throttled", want: wallet.ErrUnavailable, cause: didresolve.ErrFetch},
		{name: "redirect", want: presentation.ErrRefused, cause: didresolve.ErrDocumentRefused},
		{name: "large", want: presentation.ErrRefused, cause: httpfetch.ErrBodyTooLarge},
		{name: "malformed", want: presentation.ErrRefused, cause: didresolve.ErrMalformed},
		{name: "cancelled", want: wallet.ErrUnavailable, cause: context.Canceled},
		{name: "unbounded", want: wallet.ErrConfig},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := *client
			ctx := t.Context()
			if tt.name == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if tt.name == "unbounded" {
				c.Timeout = 0
			}
			a, err := did.New(did.Options{Methods: []string{"web"}, Client: &c, Limit: 1024})
			if err != nil {
				t.Fatal(err)
			}
			id := "did:web:example.com:" + tt.name
			r := signedRequest(t, private, map[string]any{"kid": id + "#auth"}, "decentralized_identifier:"+id)
			got, err := a.Authenticate(ctx, r, credential.VerificationTime{Now: fixture.Now})
			if !errors.Is(err, tt.want) {
				t.Fatalf("Authenticate error = %v; want %v", err, tt.want)
			}
			for _, other := range []error{presentation.ErrRefused, wallet.ErrUnavailable, wallet.ErrConfig} {
				if !errors.Is(tt.want, other) && errors.Is(err, other) {
					t.Errorf("Authenticate error unexpectedly matches %v: %v", other, err)
				}
			}
			if tt.cause != nil && !errors.Is(err, tt.cause) {
				t.Errorf("Authenticate lost cause %v: %v", tt.cause, err)
			}
			if got.Prefix != "" || got.ClientID != "" || got.Root != "" || len(got.Identity) != 0 {
				t.Errorf("unsuccessful request returned authentication: %+v", got)
			}
		})
	}
}
