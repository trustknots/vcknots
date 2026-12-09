package haip_test

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/profile/haip"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

var profileNow = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

type walletAttestFunc func(context.Context, key.PublicKey, string) (string, string, error)

func (f walletAttestFunc) Attest(ctx context.Context, public key.PublicKey, server string) (string, string, error) {
	return f(ctx, public, server)
}

type keyAttestFunc func(context.Context, oid4vci.KeyAttestationRequest) (string, error)

func (f keyAttestFunc) Attest(ctx context.Context, r oid4vci.KeyAttestationRequest) (string, error) {
	return f(ctx, r)
}

type profileFixture struct {
	t           testing.TB
	server      *httptest.Server
	signer      *ecdsa.PrivateKey
	issuerRoot  *x509.Certificate
	issuerCAKey *ecdsa.PrivateKey
	leaf        []byte
	issuerLeaf  []byte
	issuerCRL   []byte
	clientID    string
	metadata    map[string]any
	authority   map[string]any
	par         chan url.Values
	tokens      chan url.Values
	responses   chan url.Values
	statusCalls atomic.Int32
	typeCalls   atomic.Int32
	crlCalls    atomic.Int32
	walletCalls atomic.Int32
	keyCalls    atomic.Int32
	attested    key.PublicKey
	w           *wallet.Wallet
	repo        *mem.Repository
	vci         *oid4vci.Client
	vp          *oid4vp.Client
	options     wallet.Options
	vpOptions   oid4vp.Options
	vciOptions  oid4vci.Options
	requestJWT  string
	client      haip.Config
	// privateKeyJWT is set on the preset's issuance options and checked by the fixture's PAR and token endpoints.
	privateKeyJWT *oid4vci.PrivateKeyJWTConfig
}

func newProfileFixture(t *testing.T) *profileFixture {
	t.Helper()
	f := &profileFixture{t: t, repo: mem.New(), par: make(chan url.Values, 4), tokens: make(chan url.Values, 4), responses: make(chan url.Values, 4)}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Profile Root"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, NotBefore: profileNow.Add(-time.Hour), NotAfter: profileNow.Add(time.Hour)}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	f.issuerRoot, err = x509.ParseCertificate(root)
	if err != nil {
		t.Fatal(err)
	}
	f.issuerCAKey = caKey
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Issuer and Verifier"}, KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
	f.leaf, err = x509.CreateCertificate(rand.Reader, leaf, ca, &f.signer.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	f.issuerLeaf = f.leaf
	digest := sha256.Sum256(f.leaf)
	f.clientID = "x509_hash:" + base64.RawURLEncoding.EncodeToString(digest[:])
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	httpClient := f.server.Client()
	httpClient.Timeout = 5 * time.Second
	u := f.server.URL
	f.metadata = map[string]any{"credential_issuer": u, "credential_endpoint": u + "/credential", "nonce_endpoint": u + "/nonce", "credential_configurations_supported": map[string]any{"identity": map[string]any{"format": "dc+sd-jwt", "scope": "identity", "vct": u + "/type", "cryptographic_binding_methods_supported": []string{"jwk"}, "proof_types_supported": map[string]any{"attestation": map[string]any{"proof_signing_alg_values_supported": []string{"ES256"}}}}}}
	f.authority = map[string]any{"issuer": u, "authorization_endpoint": u + "/authorize", "token_endpoint": u + "/token", "pushed_authorization_request_endpoint": u + "/par", "grant_types_supported": []string{"authorization_code"}, "code_challenge_methods_supported": []string{"S256"}, "dpop_signing_alg_values_supported": []string{"ES256"}, "token_endpoint_auth_methods_supported": []string{"attest_jwt_client_auth"}, "authorization_response_iss_parameter_supported": true}
	roots, err := static.New(map[trust.Purpose][]trust.Root{
		trust.PurposeIssuerKeys: {{Certificate: root}}, trust.PurposeStatusLists: {{Certificate: root}}, trust.PurposeVerifiers: {{Certificate: root}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.client = haip.Config{
		Repository: f.repo, Keys: &soft.Store{}, HTTPClient: httpClient, Roots: roots, ClientID: "wallet", RedirectURI: "https://wallet.example/callback", Now: func() time.Time { return profileNow },
		WalletAttester: walletAttestFunc(func(_ context.Context, public key.PublicKey, server string) (string, string, error) {
			f.walletCalls.Add(1)
			f.attested = public
			token, err := f.jwt("oauth-client-attestation+jwt", map[string]any{"iss": "wallet-provider", "sub": "wallet", "iat": profileNow.Unix(), "exp": profileNow.Add(time.Hour).Unix(), "aud": server, "cnf": map[string]any{"jwk": json.RawMessage(public.JWK())}}, f.leaf)
			return token, "wallet", err
		}),
		KeyAttester: keyAttestFunc(func(_ context.Context, r oid4vci.KeyAttestationRequest) (string, error) {
			f.keyCalls.Add(1)
			var public []json.RawMessage
			for _, p := range r.Keys {
				public = append(public, p.JWK())
			}
			return f.jwt("key-attestation+jwt", map[string]any{"iat": profileNow.Unix(), "exp": profileNow.Add(time.Hour).Unix(), "nonce": r.Nonce, "aud": r.Audience, "attested_keys": public}, f.leaf)
		}),
	}
	f.compose()
	return f
}

func (f *profileFixture) compose() {
	f.t.Helper()
	var err error
	f.options, f.vciOptions, f.vpOptions, err = haip.Preset(f.client)
	if err != nil {
		f.t.Fatal(err)
	}
	f.vciOptions.PrivateKeyJWT = f.privateKeyJWT
	f.w, err = wallet.New(f.options)
	if err != nil {
		f.t.Fatal(err)
	}
	f.vci, err = oid4vci.New(f.w, f.vciOptions)
	if err != nil {
		f.t.Fatal(err)
	}
	f.vp, err = oid4vp.New(f.w, f.vpOptions)
	if err != nil {
		f.t.Fatal(err)
	}
}

// jwt and verified return errors because the server handler calls them, and FailNow must run only on the test goroutine.
func (f *profileFixture) jwt(typ string, claims any, certificate []byte) (string, error) {
	o := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	if certificate != nil {
		o.WithHeader("x5c", []string{base64.StdEncoding.EncodeToString(certificate)})
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: f.signer}, o)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	message, err := signer.Sign(raw)
	if err != nil {
		return "", err
	}
	return message.CompactSerialize()
}

func verified(token string, public any) (map[string]json.RawMessage, error) {
	m, err := jws.Parse(token, jws.Algorithms())
	if err != nil {
		return nil, err
	}
	raw, err := m.Verify(public)
	if err != nil {
		return nil, err
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// reject records a handler failure without FailNow and ends the request with status.
func (f *profileFixture) reject(w http.ResponseWriter, status int, err error) {
	f.t.Error(err)
	http.Error(w, err.Error(), status)
}

func (f *profileFixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	write := func(value any) {
		if err := json.NewEncoder(w).Encode(value); err != nil {
			f.t.Error(err)
		}
	}
	u := f.server.URL
	switch r.URL.Path {
	case "/.well-known/openid-credential-issuer":
		write(f.metadata)
	case "/.well-known/oauth-authorization-server":
		write(f.authority)
	case "/par", "/token":
		if err := r.ParseForm(); err != nil {
			f.reject(w, http.StatusBadRequest, err)
			return
		}
		methods, ok := f.authority["token_endpoint_auth_methods_supported"].([]string)
		if !ok {
			f.reject(w, http.StatusInternalServerError, errors.New("fixture authorization methods must be a string slice"))
			return
		}
		var err error
		if f.privateKeyJWT != nil {
			err = f.verifyClientAssertion(r)
		} else if !slices.Contains(methods, "none") {
			err = f.verifyClientAttestation(r)
		}
		if err == nil {
			err = f.verifyDPoP(r)
		}
		if err != nil {
			f.reject(w, http.StatusUnauthorized, err)
			return
		}
		if r.URL.Path == "/par" {
			f.par <- r.PostForm
			w.WriteHeader(201)
			write(map[string]any{"request_uri": "urn:example:par", "expires_in": 60})
		} else {
			f.tokens <- r.PostForm
			write(map[string]any{"access_token": "access", "token_type": "DPoP", "refresh_token": "refresh", "scope": "identity", "authorization_details": []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "identity", "credential_identifiers": []string{"dataset"}}}})
		}
	case "/nonce":
		write(map[string]any{"c_nonce": "issuer-nonce"})
	case "/credential":
		if err := f.verifyDPoP(r); err != nil {
			f.reject(w, http.StatusUnauthorized, err)
			return
		}
		if r.Header.Get("Authorization") != "DPoP access" {
			f.reject(w, http.StatusUnauthorized, errors.New("credential request is not DPoP-bound"))
			return
		}
		var body struct {
			Proofs struct {
				Attestation []string `json:"attestation"`
			} `json:"proofs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.reject(w, http.StatusBadRequest, fmt.Errorf("attestation proof: %w", err))
			return
		}
		if len(body.Proofs.Attestation) != 1 {
			f.reject(w, http.StatusBadRequest, fmt.Errorf("attestation proof count: got %d, want 1", len(body.Proofs.Attestation)))
			return
		}
		claims, err := verified(body.Proofs.Attestation[0], &f.signer.PublicKey)
		if err != nil {
			f.reject(w, http.StatusBadRequest, fmt.Errorf("key attestation: %w", err))
			return
		}
		if string(claims["nonce"]) != `"issuer-nonce"` {
			f.reject(w, http.StatusBadRequest, errors.New("key attestation did not bind c_nonce"))
			return
		}
		var keys []json.RawMessage
		if err := json.Unmarshal(claims["attested_keys"], &keys); err != nil {
			f.reject(w, http.StatusBadRequest, fmt.Errorf("attested keys: %w", err))
			return
		}
		if len(keys) != 1 {
			f.reject(w, http.StatusBadRequest, fmt.Errorf("attested keys count: got %d, want 1", len(keys)))
			return
		}
		raw, err := f.jwt("dc+sd-jwt", map[string]any{"iss": u, "vct": u + "/type", "iat": profileNow.Unix(), "exp": profileNow.Add(time.Hour).Unix(), "name": "Ada", "cnf": map[string]any{"jwk": keys[0]}, "status": map[string]any{"status_list": map[string]any{"idx": 0, "uri": u + "/status"}}}, f.issuerLeaf)
		if err != nil {
			f.reject(w, http.StatusInternalServerError, err)
			return
		}
		write(map[string]any{"credentials": []any{map[string]any{"credential": raw + "~"}}})
	case "/status":
		f.statusCalls.Add(1)
		var compressed bytes.Buffer
		z := zlib.NewWriter(&compressed)
		if _, err := z.Write([]byte{0}); err != nil {
			f.reject(w, http.StatusInternalServerError, err)
			return
		}
		if err := z.Close(); err != nil {
			f.reject(w, http.StatusInternalServerError, err)
			return
		}
		token, err := f.jwt("statuslist+jwt", map[string]any{"iss": u, "sub": u + "/status", "iat": profileNow.Unix(), "exp": profileNow.Add(time.Hour).Unix(), "status_list": map[string]any{"bits": 1, "lst": base64.RawURLEncoding.EncodeToString(compressed.Bytes())}}, f.leaf)
		if err != nil {
			f.reject(w, http.StatusInternalServerError, err)
			return
		}
		w.Header().Set("Content-Type", "application/statuslist+jwt")
		if _, err := fmt.Fprint(w, token); err != nil {
			f.t.Error(err)
		}
	case "/type":
		f.typeCalls.Add(1)
		write(map[string]any{"vct": u + "/type"})
	case "/issuer.crl":
		f.crlCalls.Add(1)
		w.Header().Set("Content-Type", "application/pkix-crl")
		if _, err := w.Write(f.issuerCRL); err != nil {
			f.t.Error(err)
		}
	case "/request":
		w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
		if _, err := fmt.Fprint(w, f.requestJWT); err != nil {
			f.t.Error(err)
		}
	case "/response":
		if err := r.ParseForm(); err != nil {
			f.reject(w, http.StatusBadRequest, err)
			return
		}
		f.responses <- r.PostForm
		write(map[string]any{"redirect_uri": u + "/done"})
	default:
		http.NotFound(w, r)
	}
}

func (f *profileFixture) verifyClientAttestation(r *http.Request) error {
	claims, err := verified(r.Header.Get("OAuth-Client-Attestation"), &f.signer.PublicKey)
	if err != nil {
		return fmt.Errorf("wallet attestation: %w", err)
	}
	var cnf struct {
		JWK jose.JSONWebKey `json:"jwk"`
	}
	if err := json.Unmarshal(claims["cnf"], &cnf); err != nil {
		return fmt.Errorf("wallet attestation cnf: %w", err)
	}
	pop, err := verified(r.Header.Get("OAuth-Client-Attestation-PoP"), cnf.JWK.Key)
	if err != nil {
		return fmt.Errorf("wallet attestation PoP: %w", err)
	}
	if string(pop["aud"]) != fmt.Sprintf("%q", f.server.URL) {
		return errors.New("wallet attestation PoP audience")
	}
	return nil
}

func (f *profileFixture) verifyDPoP(r *http.Request) error {
	m, err := jws.Parse(r.Header.Get("DPoP"), jws.Algorithms())
	if err != nil {
		return fmt.Errorf("DPoP proof: %w", err)
	}
	if m.Header.JSONWebKey == nil {
		return errors.New("DPoP proof has no public key")
	}
	claims, err := verified(r.Header.Get("DPoP"), m.Header.JSONWebKey.Key)
	if err != nil {
		return fmt.Errorf("DPoP proof: %w", err)
	}
	if string(claims["htu"]) != fmt.Sprintf("%q", f.server.URL+r.URL.Path) || string(claims["htm"]) != `"POST"` {
		return errors.New("DPoP target binding")
	}
	return nil
}

func (f *profileFixture) verifyClientAssertion(r *http.Request) error {
	assertion := r.PostForm.Get("client_assertion")
	if r.Header.Get("OAuth-Client-Attestation") != "" || r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		return errors.New("the registered client must authenticate only with its assertion")
	}
	m, err := jws.Parse(assertion, jws.Algorithms())
	if err != nil {
		return fmt.Errorf("client assertion: %w", err)
	}
	if m.Header.KeyID != f.privateKeyJWT.KeyID {
		return errors.New("client assertion kid does not match the registered key")
	}
	public, err := f.privateKeyJWT.Key.Public.CryptoKey()
	if err != nil {
		return err
	}
	claims, err := verified(assertion, public)
	if err != nil {
		return fmt.Errorf("client assertion: %w", err)
	}
	if string(claims["iss"]) != `"wallet"` || string(claims["sub"]) != `"wallet"` || string(claims["aud"]) != fmt.Sprintf("%q", f.privateKeyJWT.Audience) {
		return fmt.Errorf("client assertion claims: %s", claims)
	}
	return nil
}

func (f *profileFixture) offer() string {
	raw, err := json.Marshal(map[string]any{"credential_issuer": f.server.URL, "credential_configuration_ids": []string{"identity"}, "grants": map[string]any{"authorization_code": map[string]any{}}})
	if err != nil {
		f.t.Fatal(err)
	}
	return "haip-vci://?" + url.Values{"credential_offer": {string(raw)}}.Encode()
}

func (f *profileFixture) authorize() *oid4vci.Flow {
	f.t.Helper()
	flow, err := f.vci.ReceiveOffer(f.t.Context(), f.offer())
	if err != nil {
		f.t.Fatal(err)
	}
	location, err := flow.BeginAuthorization(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	u, err := url.Parse(location)
	if err != nil || u.Query().Get("request_uri") != "urn:example:par" || len(u.Query()) != 2 {
		f.t.Fatalf("PAR authorization URL: %s %v", location, err)
	}
	par := <-f.par
	if par.Get("code_challenge_method") != "S256" || par.Get("scope") != "identity" || par.Has("authorization_details") {
		f.t.Fatalf("HAIP PAR: %v", par)
	}
	callback := f.client.RedirectURI + "?" + url.Values{"code": {"code"}, "state": {par.Get("state")}, "iss": {f.server.URL}}.Encode()
	if err := flow.ReceiveAuthorizationResponse(f.t.Context(), callback); err != nil {
		f.t.Fatal(err)
	}
	token := <-f.tokens
	digest := sha256.Sum256([]byte(token.Get("code_verifier")))
	if token.Get("code_verifier") == "" || base64.RawURLEncoding.EncodeToString(digest[:]) != par.Get("code_challenge") {
		f.t.Fatal("PKCE verifier does not match S256 challenge")
	}
	return flow
}

func (f *profileFixture) issue() credential.Record {
	f.t.Helper()
	flow := f.authorize()
	if err := flow.RequestCredentials(f.t.Context()); err != nil {
		f.t.Fatal(err)
	}
	records, err := f.repo.List(f.t.Context())
	if err != nil || len(records) != 1 {
		f.t.Fatalf("issued records: %d %v", len(records), err)
	}
	return records[0]
}

func (f *profileFixture) request(mode string) (map[string]any, *ecdsa.PrivateKey) {
	f.t.Helper()
	encryption, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	return map[string]any{"client_id": f.clientID, "response_type": "vp_token", "aud": "https://self-issued.me/v2", "response_mode": mode, "response_uri": f.server.URL + "/response", "nonce": "verifier-nonce", "iat": profileNow.Unix(), "exp": profileNow.Add(time.Minute).Unix(), "dcql_query": map[string]any{"credentials": []any{map[string]any{"id": "identity", "format": "dc+sd-jwt", "meta": map[string]any{"vct_values": []string{f.server.URL + "/type"}}, "require_cryptographic_holder_binding": false, "claims": []any{map[string]any{"path": []string{"name"}}}}}}, "client_metadata": map[string]any{"jwks": map[string]any{"keys": []jose.JSONWebKey{{Key: &encryption.PublicKey, Algorithm: "ECDH-ES", Use: "enc", KeyID: "response"}}}, "encrypted_response_enc_values_supported": []string{"A128GCM", "A256GCM"}}}, encryption
}

func (f *profileFixture) receive(mode string) (*oid4vp.Exchange, *ecdsa.PrivateKey, error) {
	claims, encryption := f.request(mode)
	if strings.HasPrefix(mode, "dc_api") {
		delete(claims, "client_id")
		raw, err := json.Marshal(claims)
		if err != nil {
			f.t.Fatal(err)
		}
		e, err := f.vp.ReceiveDCAPIRequest(f.t.Context(), oid4vp.DCAPIInvocation{Protocol: "openid4vp-v1-unsigned", Origin: f.server.URL, Data: raw})
		return e, encryption, err
	}
	var err error
	f.requestJWT, err = f.jwt("oauth-authz-req+jwt", claims, f.leaf)
	if err != nil {
		f.t.Fatal(err)
	}
	invocation := "haip-vp://?" + url.Values{"client_id": {f.clientID}, "request_uri": {f.server.URL + "/request"}}.Encode()
	e, err := f.vp.ReceiveRequest(f.t.Context(), invocation)
	return e, encryption, err
}

func (f *profileFixture) present(mode string, record credential.Record) {
	f.t.Helper()
	e, encryption, err := f.receive(mode)
	if err != nil {
		f.t.Fatal(err)
	}
	s, err := e.Session()
	if err != nil {
		f.t.Fatal(err)
	}
	if err := s.Select([]presentation.Selection{{QueryID: "identity", CredentialID: credential.ID(record.Verification.RawDigest)}}, nil); err != nil {
		f.t.Fatal(err)
	}
	if err := s.Approve(s.Snapshot().Version); err != nil {
		f.t.Fatal(err)
	}
	delivery, err := e.Send(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	var compact string
	if mode == "dc_api.jwt" {
		if delivery.DCAPI == nil || delivery.RedirectURI != "" || len(f.responses) != 0 {
			f.t.Fatalf("DC API delivery: %+v", delivery)
		}
		var response struct {
			Response string `json:"response"`
		}
		if err := json.Unmarshal(delivery.DCAPI.Data, &response); err != nil {
			f.t.Fatal(err)
		}
		compact = response.Response
	} else {
		if delivery.RedirectURI != f.server.URL+"/done" || delivery.DCAPI != nil {
			f.t.Fatalf("redirect delivery: %+v", delivery)
		}
		form := <-f.responses
		if len(form) != 1 {
			f.t.Fatalf("plaintext response fields: %v", form)
		}
		compact = form.Get("response")
	}
	message, err := jose.ParseEncryptedCompact(compact, []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A128GCM, jose.A256GCM})
	if err != nil {
		f.t.Fatal(err)
	}
	raw, err := message.Decrypt(encryption)
	if err != nil {
		f.t.Fatal(err)
	}
	var response struct {
		VPToken map[string][]string `json:"vp_token"`
	}
	if err := json.Unmarshal(raw, &response); err != nil || len(response.VPToken["identity"]) != 1 {
		f.t.Fatalf("VP token: %s %v", raw, err)
	}
	parts := strings.Split(response.VPToken["identity"][0], "~")
	if len(parts) < 2 || parts[len(parts)-1] == "" {
		f.t.Fatal("bound credential presented without KB-JWT")
	}
	parsed, err := f.options.Formats[0].Parse(f.t.Context(), record.Raw)
	if err != nil {
		f.t.Fatal(err)
	}
	public, err := parsed.KeyBinding.Public.CryptoKey()
	if err != nil {
		f.t.Fatal(err)
	}
	claims, err := verified(parts[len(parts)-1], public)
	if err != nil {
		f.t.Fatal(err)
	}
	if string(claims["nonce"]) != `"verifier-nonce"` || string(claims["aud"]) != fmt.Sprintf("%q", s.Request().Audience()) {
		f.t.Fatalf("KB-JWT request binding: %s", claims)
	}
}

func TestHAIPIssuanceAndPresentation(t *testing.T) {
	for _, mode := range []string{"direct_post.jwt", "dc_api.jwt"} {
		t.Run(mode, func(t *testing.T) {
			f := newProfileFixture(t)
			record := f.issue()
			if f.walletCalls.Load() != 1 || f.keyCalls.Load() != 1 {
				t.Fatal("attestation ports were not composed")
			}
			if f.statusCalls.Load() == 0 || len(record.StatusChecks) != 1 || record.StatusChecks[0].Meaning != credential.MeaningValid {
				t.Fatalf("unchecked credential: %+v", record)
			}
			if f.typeCalls.Load() == 0 {
				t.Fatal("type metadata was not fetched through the configured client")
			}
			f.present(mode, record)
		})
	}
}

func TestHAIPIssuerCRLPolicyIsAppliedByResolver(t *testing.T) {
	f := newProfileFixture(t)
	req := credential.ResolveRequest{
		Subject: credential.KeySubjectCredentialIssuer,
		Time:    credential.VerificationTime{Now: profileNow},
		Locator: credential.KeyLocator{X5C: [][]byte{f.issuerLeaf}},
	}
	if _, err := f.options.KeyResolvers[0].Resolve(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	f.client.CheckIssuerCRLs = true
	f.compose()
	if _, err := f.options.KeyResolvers[0].Resolve(t.Context(), req); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("issuer with no CRL distribution point: %v", err)
	}
	leaf, err := x509.ParseCertificate(f.issuerLeaf)
	if err != nil {
		t.Fatal(err)
	}
	leaf.CRLDistributionPoints = []string{f.server.URL + "/issuer.crl"}
	der, err := x509.CreateCertificate(rand.Reader, leaf, f.issuerRoot, &f.signer.PublicKey, f.issuerCAKey)
	if err != nil {
		t.Fatal(err)
	}
	f.issuerCRL, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: profileNow.Add(-time.Minute), NextUpdate: profileNow.Add(time.Minute),
	}, f.issuerRoot, f.issuerCAKey)
	if err != nil {
		t.Fatal(err)
	}
	req.Locator.X5C = [][]byte{der}
	if _, err := f.options.KeyResolvers[0].Resolve(t.Context(), req); err != nil || f.crlCalls.Load() != 1 {
		t.Fatalf("issuer CRL through configured transport: calls=%d, err=%v", f.crlCalls.Load(), err)
	}
}

func TestHAIPMatrix(t *testing.T) {
	for _, clause := range []struct {
		name     string
		metadata string
		value    any
		message  string
	}{
		{"DPoP", "dpop_signing_alg_values_supported", []string{}, "DPoP"},
		{"PAR", "pushed_authorization_request_endpoint", nil, "PAR"},
		{"PKCE S256", "code_challenge_methods_supported", []string{"plain"}, "S256"},
		{"wallet attestation", "token_endpoint_auth_methods_supported", []string{"none"}, "client attestation authentication is not advertised"},
	} {
		t.Run(clause.name, func(t *testing.T) {
			f := newProfileFixture(t)
			if clause.value == nil {
				delete(f.authority, clause.metadata)
			} else {
				f.authority[clause.metadata] = clause.value
			}
			flow, err := f.vci.ReceiveOffer(t.Context(), f.offer())
			if err != nil {
				t.Fatal(err)
			}
			location, err := flow.BeginAuthorization(t.Context())
			if err == nil || location != "" || !strings.Contains(err.Error(), clause.message) || len(f.tokens) != 0 {
				t.Fatalf("HAIP %s: location=%q err=%v", clause.name, location, err)
			}
		})
	}
	t.Run("scope authorization", func(t *testing.T) {
		f := newProfileFixture(t)
		configs, ok := f.metadata["credential_configurations_supported"].(map[string]any)
		if !ok {
			t.Fatal("fixture credential configurations must be an object")
		}
		identity, ok := configs["identity"].(map[string]any)
		if !ok {
			t.Fatal("fixture identity configuration must be an object")
		}
		delete(identity, "scope")
		flow, err := f.vci.ReceiveOffer(t.Context(), f.offer())
		if err != nil {
			t.Fatal(err)
		}
		if location, err := flow.BeginAuthorization(t.Context()); !errors.Is(err, oid4vci.ErrMalformed) || location != "" || !strings.Contains(err.Error(), "has no scope") {
			t.Fatalf("scope downgrade: location=%q err=%v", location, err)
		}
	})
	t.Run("authorization response iss", func(t *testing.T) {
		f := newProfileFixture(t)
		f.authority["authorization_response_iss_parameter_supported"] = false
		flow, err := f.vci.ReceiveOffer(t.Context(), f.offer())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := flow.BeginAuthorization(t.Context()); err != nil {
			t.Fatal(err)
		}
		par := <-f.par
		callback := f.client.RedirectURI + "?" + url.Values{"code": {"code"}, "state": {par.Get("state")}}.Encode()
		if err := flow.ReceiveAuthorizationResponse(t.Context(), callback); !errors.Is(err, oid4vci.ErrMalformed) || len(f.tokens) != 0 || !strings.Contains(err.Error(), "iss mismatch") {
			t.Fatalf("missing issuer accepted: %v", err)
		}
	})
	t.Run("key attestation", func(t *testing.T) {
		f := newProfileFixture(t)
		f.client.KeyAttester = nil
		f.compose()
		if _, err := f.vci.ReceiveOffer(t.Context(), f.offer()); !errors.Is(err, errors.ErrUnsupported) || !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("missing key attester: %v", err)
		}
	})
	t.Run("x5c", func(t *testing.T) {
		f := newProfileFixture(t)
		flow := f.authorize()
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ca := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "Untrusted Root"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: profileNow.Add(-time.Hour), NotAfter: profileNow.Add(time.Hour)}
		rootDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		root, err := x509.ParseCertificate(rootDER)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(f.leaf)
		if err != nil {
			t.Fatal(err)
		}
		f.issuerLeaf, err = x509.CreateCertificate(rand.Reader, leaf, root, &f.signer.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		issued, err := x509.ParseCertificate(f.issuerLeaf)
		if err != nil {
			t.Fatal(err)
		}
		if err := issued.CheckSignatureFrom(root); err != nil {
			t.Fatal(err)
		}
		var authority x509.UnknownAuthorityError
		if err := flow.RequestCredentials(t.Context()); !errors.Is(err, credential.ErrRefused) || !errors.As(err, &authority) {
			t.Fatalf("bad x5c accepted: %v", err)
		}
		if records, err := f.repo.List(t.Context()); err != nil || len(records) != 0 {
			t.Fatalf("bad x5c stored: %v %v", records, err)
		}
	})
	t.Run("x509_hash", func(t *testing.T) {
		f := newProfileFixture(t)
		f.clientID = "x509_hash:wrong"
		if _, _, err := f.receive("direct_post.jwt"); !errors.Is(err, presentation.ErrRefused) || !strings.Contains(err.Error(), "leaf hash") {
			t.Fatalf("wrong certificate hash: %v", err)
		}
	})
	t.Run("Final wire only", func(t *testing.T) {
		f := newProfileFixture(t)
		claims, _ := f.request("direct_post.jwt")
		claims["presentation_definition"] = map[string]any{"id": "draft"}
		var err error
		f.requestJWT, err = f.jwt("oauth-authz-req+jwt", claims, f.leaf)
		if err != nil {
			t.Fatal(err)
		}
		invocation := "haip-vp://?" + url.Values{"client_id": {f.clientID}, "request_uri": {f.server.URL + "/request"}}.Encode()
		if _, err := f.vp.ReceiveRequest(t.Context(), invocation); !errors.Is(err, presentation.ErrMalformed) || !strings.Contains(err.Error(), "draft parameter") {
			t.Fatalf("draft VP request: %v", err)
		}
		raw := `{"credential_issuer":"` + f.server.URL + `","credentials":["identity"]}`
		if _, err := f.vci.ReceiveOffer(t.Context(), "haip-vci://?"+url.Values{"credential_offer": {raw}}.Encode()); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("draft VCI offer: %v", err)
		}
	})
	t.Run("no HTTP", func(t *testing.T) {
		f := newProfileFixture(t)
		if _, err := f.vci.ReceiveOffer(t.Context(), "haip-vci://?credential_offer_uri=http%3A%2F%2F127.0.0.1%2Foffer"); !errors.Is(err, oid4vci.ErrMalformed) || !strings.Contains(err.Error(), "invalid endpoint") {
			t.Fatalf("HTTP offer: %v", err)
		}
	})
}

func TestHAIPNoPlaintextDowngrade(t *testing.T) {
	for _, mode := range []string{"direct_post", "dc_api"} {
		t.Run(mode, func(t *testing.T) {
			f := newProfileFixture(t)
			e, _, err := f.receive(mode)
			if !errors.Is(err, errors.ErrUnsupported) || e != nil || len(f.responses) != 0 {
				t.Fatalf("plaintext accepted: exchange=%v err=%v", e, err)
			}
		})
	}
}

type offlineTypeMetadata struct{ calls atomic.Int32 }

func (m *offlineTypeMetadata) Fetch(context.Context, string) ([]byte, error) {
	m.calls.Add(1)
	return nil, fmt.Errorf("%w: metadata offline", wallet.ErrUnavailable)
}

type hostIssuerKeys struct{ trust.KeyResolver }

func (r hostIssuerKeys) KeyResolution() credential.KeyResolution { return "host:issuer" }

func (r hostIssuerKeys) Resolve(ctx context.Context, req credential.ResolveRequest) (credential.ResolvedKeys, error) {
	result, err := r.KeyResolver.Resolve(ctx, req)
	result.KeyResolution = r.KeyResolution()
	return result, err
}

func TestHostPortsAndOptionalTypeMetadata(t *testing.T) {
	f := newProfileFixture(t)
	metadata := &offlineTypeMetadata{}
	keys := &soft.Store{}
	f.client.TypeMetadata, f.client.Keys = metadata, keys
	f.client.KeyResolvers = []trust.KeyResolver{hostIssuerKeys{f.options.KeyResolvers[0]}}
	f.compose()
	if f.options.Keys != keys || f.vciOptions.Keys != keys {
		t.Fatal("host key store was replaced")
	}
	f.options.CredentialPolicy.Issuers[0].KeyResolution = "host:issuer"
	var err error
	f.w, err = wallet.New(f.options)
	if err != nil {
		t.Fatal(err)
	}
	f.vci, err = oid4vci.New(f.w, f.vciOptions)
	if err != nil {
		t.Fatal(err)
	}
	record := f.issue()
	if record.Verification.KeyResolution != "host:issuer" || metadata.calls.Load() == 0 {
		t.Fatalf("host ports not reached: %+v", record.Verification)
	}
}

// signingOnly is a host client key store that cannot create, allocate or delete keys.
type signingOnly struct {
	keys   key.SigningStore
	mu     sync.Mutex
	signed []string
}

func (s *signingOnly) Algorithms(ctx context.Context) ([]key.Algorithm, error) {
	return s.keys.Algorithms(ctx)
}

func (s *signingOnly) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	s.mu.Lock()
	s.signed = append(s.signed, id)
	s.mu.Unlock()
	return s.keys.Sign(ctx, id, alg, message)
}

// walletStore is the Wallet's own store; it records each allocated key's use and signs through signingOnly.
type walletStore struct {
	*soft.Store
	signer *signingOnly
	mu     sync.Mutex
	uses   map[string]key.Use
}

func newWalletStore() *walletStore {
	s := &soft.Store{}
	return &walletStore{Store: s, signer: &signingOnly{keys: s}, uses: map[string]key.Use{}}
}

func (s *walletStore) Allocate(ctx context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	refs, err := s.Store.Allocate(ctx, id, spec)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ref := range refs {
		s.uses[ref.ID] = spec.Use
	}
	return refs, err
}

func (s *walletStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	return s.signer.Sign(ctx, id, alg, message)
}

// requireHolderAndDPoPSignatures fails unless the Wallet store signed with exactly its DPoP and holder keys.
func (s *walletStore) requireHolderAndDPoPSignatures(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	signed := map[key.Use]bool{}
	for _, id := range s.signer.signed {
		use, ok := s.uses[id]
		if !ok {
			t.Fatalf("the Wallet store signed unallocated key %q", id)
		}
		signed[use] = true
	}
	if len(signed) != 2 || !signed[key.UseDPoP] || !signed[key.UseCredentialBinding] {
		t.Fatalf("the Wallet store signed with key uses %v, want DPoP and holder keys only", signed)
	}
}

func clientInstanceKey(t *testing.T, store *soft.Store) key.Ref {
	t.Helper()
	refs, err := store.Generate(t.Context(), key.Spec{Algorithm: "ES256", Count: 1, Use: key.UseClientInstance})
	if err != nil {
		t.Fatal(err)
	}
	return refs[0]
}

func sameKey(t *testing.T, a, b key.PublicKey) bool {
	t.Helper()
	x, err := a.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	y, err := b.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	return x == y
}

func TestHAIPHostClientInstanceKey(t *testing.T) {
	t.Run("independent signing-only store", func(t *testing.T) {
		f := newProfileFixture(t)
		walletKeys := newWalletStore()
		hostKeys := &soft.Store{}
		instance := clientInstanceKey(t, hostKeys)
		host := &signingOnly{keys: hostKeys}
		f.client.Keys, f.client.ClientKeys, f.client.ClientInstanceKey = walletKeys, host, &instance
		f.compose()
		f.present("direct_post.jwt", f.issue())
		if f.walletCalls.Load() != 1 || !sameKey(t, f.attested, instance.Public) {
			t.Fatal("the configured client instance key was not attested")
		}
		if len(host.signed) == 0 || slices.ContainsFunc(host.signed, func(id string) bool { return id != instance.ID }) {
			t.Fatalf("host signer signed %v, want only the client instance key", host.signed)
		}
		walletKeys.requireHolderAndDPoPSignatures(t)
		if _, err := walletKeys.Store.Sign(t.Context(), instance.ID, instance.Algorithm, []byte("probe")); err == nil {
			t.Fatal("the Wallet store holds the host client instance key")
		}
	})
	t.Run("shared store", func(t *testing.T) {
		f := newProfileFixture(t)
		walletKeys, ok := f.client.Keys.(*soft.Store)
		if !ok {
			t.Fatal("fixture Wallet keys must be the soft store")
		}
		instance := clientInstanceKey(t, walletKeys)
		f.client.ClientInstanceKey = &instance
		f.compose()
		f.issue()
		if f.walletCalls.Load() != 1 || !sameKey(t, f.attested, instance.Public) {
			t.Fatal("the shared store's client instance key was not attested")
		}
	})
	t.Run("Wallet-managed attestation ignores the host signer", func(t *testing.T) {
		f := newProfileFixture(t)
		hostKeys := &soft.Store{}
		hostInstance := clientInstanceKey(t, hostKeys)
		host := &signingOnly{keys: hostKeys}
		f.client.ClientKeys = host
		f.compose()
		f.issue()
		if f.walletCalls.Load() != 1 || len(host.signed) != 0 || sameKey(t, f.attested, hostInstance.Public) {
			t.Fatalf("Wallet-managed keys reached the host signer: %v", host.signed)
		}
	})
	t.Run("instance key outside the shared store", func(t *testing.T) {
		f := newProfileFixture(t)
		instance := clientInstanceKey(t, &soft.Store{})
		f.client.ClientInstanceKey = &instance
		f.compose()
		flow, err := f.vci.ReceiveOffer(t.Context(), f.offer())
		if err != nil {
			t.Fatal(err)
		}
		if location, err := flow.BeginAuthorization(t.Context()); err == nil || location != "" || len(f.par) != 0 {
			t.Fatalf("signed with a key the shared store does not hold: location=%q err=%v", location, err)
		}
	})
}

func TestHAIPHostPrivateKeyJWT(t *testing.T) {
	f := newProfileFixture(t)
	walletKeys := newWalletStore()
	hostKeys := &soft.Store{}
	registered := clientInstanceKey(t, hostKeys)
	host := &signingOnly{keys: hostKeys}
	f.client.Keys, f.client.ClientKeys, f.client.WalletAttester = walletKeys, host, nil
	f.authority["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
	f.authority["token_endpoint_auth_signing_alg_values_supported"] = []string{"ES256"}
	f.privateKeyJWT = &oid4vci.PrivateKeyJWTConfig{AuthorizationServer: f.server.URL, Key: registered, KeyID: "registered-key", Audience: f.server.URL}
	f.compose()
	f.present("direct_post.jwt", f.issue())
	if len(host.signed) != 2 || slices.ContainsFunc(host.signed, func(id string) bool { return id != registered.ID }) {
		t.Fatalf("host signer signed %v, want the registered key for PAR and token", host.signed)
	}
	walletKeys.requireHolderAndDPoPSignatures(t)
	if _, err := walletKeys.Store.Sign(t.Context(), registered.ID, registered.Algorithm, []byte("probe")); err == nil {
		t.Fatal("the Wallet store holds the registered client key")
	}
}

// handlerFailures stands in for the test's testing.TB so that a case can expect the handler to record a failure.
type handlerFailures struct {
	testing.TB
	recorded []string
}

func (h *handlerFailures) Error(args ...any) { h.recorded = append(h.recorded, fmt.Sprint(args...)) }

func TestHAIPFixtureHandlerRejectsFailedChecks(t *testing.T) {
	f := newProfileFixture(t)
	u := f.server.URL
	dpop := func(path string) string {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: f.signer}, (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(map[string]any{"htm": "POST", "htu": u + path})
		if err != nil {
			t.Fatal(err)
		}
		message, err := signer.Sign(raw)
		if err != nil {
			t.Fatal(err)
		}
		token, err := message.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	proof := func(claims map[string]any) string {
		token, err := f.jwt("key-attestation+jwt", claims, f.leaf)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(map[string]any{"proofs": map[string]any{"attestation": []string{token}}})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	for _, c := range []struct {
		name, path, dpop, authorization, contentType, body, want string
		status                                                   int
	}{
		{name: "wallet attestation", want: "wallet attestation", path: "/token", dpop: dpop("/token"), contentType: "application/x-www-form-urlencoded", body: "grant_type=authorization_code", status: http.StatusUnauthorized},
		{name: "DPoP proof", want: "DPoP proof", path: "/credential", authorization: "DPoP access", body: "{}", status: http.StatusUnauthorized},
		{name: "DPoP target", want: "DPoP target binding", path: "/credential", dpop: dpop("/token"), authorization: "DPoP access", body: "{}", status: http.StatusUnauthorized},
		{name: "Authorization", want: "not DPoP-bound", path: "/credential", dpop: dpop("/credential"), authorization: "Bearer access", body: "{}", status: http.StatusUnauthorized},
		{name: "attestation proof", want: "attestation proof", path: "/credential", dpop: dpop("/credential"), authorization: "DPoP access", body: "{}", status: http.StatusBadRequest},
		{name: "c_nonce", want: "c_nonce", path: "/credential", dpop: dpop("/credential"), authorization: "DPoP access", body: proof(map[string]any{"nonce": "other", "attested_keys": []any{map[string]any{}}}), status: http.StatusBadRequest},
		{name: "attested keys", want: "attested keys", path: "/credential", dpop: dpop("/credential"), authorization: "DPoP access", body: proof(map[string]any{"nonce": "issuer-nonce", "attested_keys": []any{map[string]any{}, map[string]any{}}}), status: http.StatusBadRequest},
		{name: "response form", want: "invalid URL escape", path: "/response", contentType: "application/x-www-form-urlencoded", body: "response=%zz", status: http.StatusBadRequest},
	} {
		t.Run(c.name, func(t *testing.T) {
			failures := &handlerFailures{TB: t}
			f.t = failures
			t.Cleanup(func() { f.t = t })
			r := httptest.NewRequest(http.MethodPost, u+c.path, strings.NewReader(c.body))
			for name, value := range map[string]string{"DPoP": c.dpop, "Authorization": c.authorization, "Content-Type": c.contentType} {
				if value != "" {
					r.Header.Set(name, value)
				}
			}
			w := httptest.NewRecorder()
			f.serve(w, r)
			body := w.Body.String()
			if w.Code != c.status || len(failures.recorded) != 1 || !strings.Contains(failures.recorded[0], c.want) || strings.Contains(body, "access_token") || strings.Contains(body, "credentials") || strings.Contains(body, "redirect_uri") {
				t.Fatalf("status=%d failures=%q body=%q", w.Code, failures.recorded, body)
			}
			if len(f.tokens) != 0 || len(f.responses) != 0 {
				t.Fatalf("a rejected request reached the fixture: tokens=%d responses=%d", len(f.tokens), len(f.responses))
			}
		})
	}
}
