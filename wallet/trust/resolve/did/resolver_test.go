package did_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2/base58"
	jose "github.com/go-jose/go-jose/v4"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/didresolve"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"
)

func publicJWK(t *testing.T, alg jose.SignatureAlgorithm) ([]byte, string) {
	t.Helper()
	jwk := jose.JSONWebKey{Key: fixture.Key(t, alg).Public()}
	raw, err := jwk.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	sum, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return raw, base64.RawURLEncoding.EncodeToString(sum)
}

func newResolver(t *testing.T, o did.Options) trust.KeyResolver {
	t.Helper()
	r, err := did.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type resolution struct {
	name    string
	locator credential.KeyLocator
	issuer  string
	want    []string
	err     error
	cause   error
}

func testResolution(t *testing.T, r trust.KeyResolver, rows []resolution) {
	t.Helper()
	for _, subject := range []credential.KeySubject{credential.KeySubjectCredentialIssuer, credential.KeySubjectStatusIssuer} {
		for _, row := range rows {
			t.Run(fmt.Sprintf("%d/%s", subject, row.name), func(t *testing.T) {
				got, err := r.Resolve(t.Context(), credential.ResolveRequest{
					Subject: subject, Locator: row.locator, ClaimedIssuer: "https://unrelated.example",
				})
				if !errors.Is(err, row.err) || row.cause != nil && !errors.Is(err, row.cause) {
					t.Fatalf("Resolve error = %v, want %v with cause %v", err, row.err, row.cause)
				}
				if err != nil {
					if errors.Is(err, wallet.ErrConfig) || len(got.Candidates) != 0 ||
						errors.Is(err, credential.ErrRefused) != errors.Is(row.err, credential.ErrRefused) ||
						errors.Is(err, wallet.ErrUnavailable) != errors.Is(row.err, wallet.ErrUnavailable) {
						t.Fatalf("failure returned wrong class or keys: %+v, %v", got, err)
					}
					return
				}
				if r.KeyResolution() != credential.KeyResolutionDID || got.KeyResolution != credential.KeyResolutionDID ||
					got.Identity.Kind != credential.KeyIdentityKindDID || got.Identity.Value != row.issuer {
					t.Fatalf("issuer = %+v, want DID %s", got, row.issuer)
				}
				var thumbprints []string
				for _, candidate := range got.Candidates {
					tp, err := candidate.Thumbprint()
					if err != nil {
						t.Fatal(err)
					}
					thumbprints = append(thumbprints, tp)
				}
				if !slices.Equal(thumbprints, row.want) {
					t.Fatalf("key thumbprints = %v, want %v", thumbprints, row.want)
				}
			})
		}
	}
}

func TestResolveLocal(t *testing.T) {
	raw, tp := publicJWK(t, jose.EdDSA)
	jwkDID := "did:jwk:" + base64.RawURLEncoding.EncodeToString(raw)
	aliasDID := "did:jwk:" + base64.RawURLEncoding.EncodeToString(append([]byte(" "), raw...))
	ed, ok := fixture.Key(t, jose.EdDSA).Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("EdDSA fixture did not supply an ed25519.PublicKey")
	}
	multibase := "z" + base58.Encode(append([]byte{0xed, 0x01}, ed...))
	keyDID := "did:key:" + multibase
	r := newResolver(t, did.Options{Methods: []string{"jwk", "key"}})
	locator := credential.KeyLocator{VerificationMethod: jwkDID + "#0", KeyID: keyDID, ProofPurpose: "assertionMethod"}
	if err := (credential.Policy{DIDMethods: []string{"jwk"}}).CheckDIDMethodAllowed(locator); err != nil {
		t.Fatal(err)
	}
	testResolution(t, r, []resolution{
		{name: "jwk", locator: credential.KeyLocator{KeyID: jwkDID + "#0"}, issuer: jwkDID, want: []string{tp}},
		{name: "jwk alias same key", locator: credential.KeyLocator{KeyID: aliasDID + "#0"}, issuer: aliasDID, want: []string{tp}},
		{name: "key", locator: credential.KeyLocator{KeyID: keyDID + "#" + multibase}, issuer: keyDID, want: []string{tp}},
		{name: "bare DID", locator: credential.KeyLocator{KeyID: keyDID}, issuer: keyDID, want: []string{tp}},
		{name: "policy-selected verification method wins", locator: locator, issuer: jwkDID, want: []string{tp}},
		{name: "invalid verification method does not fall back", locator: credential.KeyLocator{VerificationMethod: "#invalid", KeyID: jwkDID}, err: credential.ErrRefused, cause: didresolve.ErrMalformed},
		{name: "authentication purpose refused", locator: credential.KeyLocator{KeyID: jwkDID, ProofPurpose: "authentication"}, err: credential.ErrRefused},
		{name: "unknown purpose refused", locator: credential.KeyLocator{KeyID: jwkDID, ProofPurpose: "unknown"}, err: credential.ErrRefused},
		{name: "relative kid", locator: credential.KeyLocator{KeyID: "#0"}, err: credential.ErrRefused, cause: didresolve.ErrMalformed},
		{name: "no locator", err: credential.ErrRefused, cause: didresolve.ErrMalformed},
		{name: "missing method", locator: credential.KeyLocator{KeyID: jwkDID + "#1"}, err: credential.ErrRefused, cause: didresolve.ErrNotFound},
		{name: "malformed DID", locator: credential.KeyLocator{KeyID: "did:jwk:%%%"}, err: credential.ErrRefused, cause: didresolve.ErrMalformed},
		{name: "unsupported signing key", locator: credential.KeyLocator{KeyID: "did:jwk:" + base64.RawURLEncoding.EncodeToString([]byte(`{"kty":"OKP","crv":"X25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`))}, err: credential.ErrRefused, cause: didresolve.ErrVerificationMaterial},
	})
	testResolution(t, newResolver(t, did.Options{Methods: []string{"key"}}), []resolution{
		{name: "method not allowed", locator: credential.KeyLocator{KeyID: jwkDID}, err: credential.ErrRefused, cause: didresolve.ErrMethodNotAllowed},
	})
}

func TestResolveWeb(t *testing.T) {
	ed, edTP := publicJWK(t, jose.EdDSA)
	ec, ecTP := publicJWK(t, jose.ES256)
	const base = "did:web:example.com"
	const issuer = base + ":ok"
	var redirectHits atomic.Int64
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok/did.json":
			if _, err := fmt.Fprintf(w, `{"id":%q,"verificationMethod":[
				{"id":"#a","type":"JsonWebKey","controller":%q,"publicKeyJwk":%s},
				{"id":"#b","type":"JsonWebKey","controller":%q,"publicKeyJwk":%s},
				{"id":"#c","type":"JsonWebKey","controller":%q,"publicKeyJwk":%s}],
				"assertionMethod":["#a","#b"],"authentication":["#c"]}`, issuer, issuer, ed, issuer, ec, issuer, ed); err != nil {
				t.Error(err)
			}
		case "/down/did.json":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/redirect/did.json":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/target":
			redirectHits.Add(1)
		case "/malformed/did.json":
			if _, err := w.Write([]byte(`{"id":`)); err != nil {
				t.Error(err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	baseTransport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("TLS fixture transport = %T, want *http.Transport", client.Transport)
	}
	transport := baseTransport.Clone()
	addr := server.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	client.Transport = transport
	client.Timeout = time.Minute
	r := newResolver(t, did.Options{Methods: []string{"web"}, Client: client})
	testResolution(t, r, []resolution{
		{name: "all assertion keys in order", locator: credential.KeyLocator{KeyID: issuer}, issuer: issuer, want: []string{edTP, ecTP}},
		{name: "one verification method", locator: credential.KeyLocator{VerificationMethod: issuer + "#b", ProofPurpose: "assertionMethod"}, issuer: issuer, want: []string{ecTP}},
		{name: "authentication-only method refused", locator: credential.KeyLocator{KeyID: issuer + "#c"}, err: credential.ErrRefused, cause: didresolve.ErrRelationship},
		{name: "unknown verification method", locator: credential.KeyLocator{KeyID: issuer + "#missing"}, err: credential.ErrRefused, cause: didresolve.ErrNotFound},
		{name: "malformed document", locator: credential.KeyLocator{KeyID: base + ":malformed"}, err: credential.ErrRefused, cause: didresolve.ErrMalformed},
		{name: "unavailable", locator: credential.KeyLocator{KeyID: base + ":down"}, err: wallet.ErrUnavailable, cause: didresolve.ErrFetch},
		{name: "not found refused", locator: credential.KeyLocator{KeyID: base + ":missing"}, err: credential.ErrRefused, cause: didresolve.ErrDocumentRefused},
		{name: "redirect refused", locator: credential.KeyLocator{KeyID: base + ":redirect"}, err: credential.ErrRefused, cause: didresolve.ErrDocumentRefused},
	})
	testResolution(t, newResolver(t, did.Options{Methods: []string{"web"}, Client: client, Limit: 16}), []resolution{
		{name: "document bounded", locator: credential.KeyLocator{KeyID: issuer}, err: credential.ErrRefused, cause: httpfetch.ErrBodyTooLarge},
	})
	for _, row := range []resolution{
		{name: "holder missing method", locator: credential.KeyLocator{KeyID: issuer + "#missing"}, err: credential.ErrRefused, cause: didresolve.ErrNotFound},
		{name: "holder missing authentication", locator: credential.KeyLocator{KeyID: issuer + "#a"}, err: credential.ErrRefused, cause: didresolve.ErrRelationship},
		{name: "holder fetch", locator: credential.KeyLocator{KeyID: base + ":down"}, err: wallet.ErrUnavailable, cause: didresolve.ErrFetch},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := r.Resolve(t.Context(), credential.ResolveRequest{Subject: credential.KeySubjectHolder, Locator: row.locator})
			if !errors.Is(err, row.err) || !errors.Is(err, row.cause) || len(got.Candidates) != 0 || errors.Is(err, wallet.ErrUnavailable) != errors.Is(row.err, wallet.ErrUnavailable) || errors.Is(err, credential.ErrRefused) != errors.Is(row.err, credential.ErrRefused) {
				t.Fatal("holder classification", got, err)
			}
		})
	}
	if redirectHits.Load() != 0 {
		t.Fatal("redirect followed")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := r.Resolve(cancelled, credential.ResolveRequest{Subject: credential.KeySubjectCredentialIssuer, Locator: credential.KeyLocator{KeyID: issuer}})
	if !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled fetch = %v, want ErrUnavailable with context.Canceled", err)
	}

	_, err = r.Resolve(cancelled, credential.ResolveRequest{Subject: credential.KeySubjectHolder, Locator: credential.KeyLocator{KeyID: issuer}})
	if !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatal("holder cancellation", err)
	}
	client.Timeout = 0
	_, holderConfig := r.Resolve(t.Context(), credential.ResolveRequest{Subject: credential.KeySubjectHolder, Locator: credential.KeyLocator{KeyID: issuer}})
	if !errors.Is(holderConfig, wallet.ErrConfig) || errors.Is(holderConfig, wallet.ErrUnavailable) || errors.Is(holderConfig, credential.ErrRefused) {
		t.Fatal("holder config", holderConfig)
	}
	_, err = r.Resolve(context.Background(), credential.ResolveRequest{Subject: credential.KeySubjectCredentialIssuer, Locator: credential.KeyLocator{KeyID: issuer}})
	if !errors.Is(err, wallet.ErrConfig) || errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, credential.ErrRefused) {
		t.Fatalf("unbounded client = %v, want only ErrConfig", err)
	}
}

func TestMethodsFrozen(t *testing.T) {
	raw, tp := publicJWK(t, jose.EdDSA)
	issuer := "did:jwk:" + base64.RawURLEncoding.EncodeToString(raw)
	methods := []string{"jwk"}
	r := newResolver(t, did.Options{Methods: methods})
	methods[0] = "key"
	testResolution(t, r, []resolution{
		{name: "original guard retained", locator: credential.KeyLocator{KeyID: issuer}, issuer: issuer, want: []string{tp}},
	})
}

func TestClientNetworkPolicy(t *testing.T) {
	denied := errors.New("address denied by integrator")
	var dials atomic.Int64
	client := &http.Client{Timeout: time.Minute, Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, denied
		},
	}}
	r := newResolver(t, did.Options{Methods: []string{"web"}, Client: client})
	testResolution(t, r, []resolution{
		{name: "client refusal propagated", locator: credential.KeyLocator{KeyID: "did:web:example.com"}, err: wallet.ErrUnavailable, cause: denied},
	})
	before := dials.Load()
	testResolution(t, newResolver(t, did.Options{Methods: []string{"key"}, Client: client}), []resolution{
		{name: "disallowed web never fetched", locator: credential.KeyLocator{KeyID: "did:web:example.com"}, err: credential.ErrRefused, cause: didresolve.ErrMethodNotAllowed},
	})
	if dials.Load() != before {
		t.Fatal("disallowed DID method caused a network dial")
	}
}

func TestConfiguration(t *testing.T) {
	for _, row := range []struct {
		name string
		opts did.Options
	}{
		{name: "no methods"},
		{name: "empty method", opts: did.Options{Methods: []string{""}}},
		{name: "unknown method", opts: did.Options{Methods: []string{"jwk", "unknown"}}},
		{name: "nil web client", opts: did.Options{Methods: []string{"jwk", "web"}}},
		{name: "negative document limit", opts: did.Options{Methods: []string{"jwk"}, Limit: -1}},
	} {
		t.Run(row.name, func(t *testing.T) {
			r, err := did.New(row.opts)
			if r != nil || !errors.Is(err, wallet.ErrConfig) || errors.Is(err, credential.ErrRefused) || errors.Is(err, wallet.ErrUnavailable) {
				t.Fatalf("New(%+v) = %v, %v, want nil and only ErrConfig", row.opts, r, err)
			}
		})
	}
	for _, r := range []*did.Resolver{nil, {}} {
		_, err := r.Resolve(t.Context(), credential.ResolveRequest{})
		if !errors.Is(err, wallet.ErrConfig) || errors.Is(err, credential.ErrRefused) {
			t.Fatalf("unconstructed Resolve = %v, want only ErrConfig", err)
		}
	}
}
