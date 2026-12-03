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
	t           *testing.T
	server      *httptest.Server
	http        *http.Client
	signer      *ecdsa.PrivateKey
	leaf        []byte
	issuerLeaf  []byte
	clientID    string
	metadata    map[string]any
	authority   map[string]any
	par         chan url.Values
	tokens      chan url.Values
	responses   chan url.Values
	statusCalls atomic.Int32
	walletCalls atomic.Int32
	keyCalls    atomic.Int32
	w           *wallet.Wallet
	repo        *mem.Repository
	vci         *oid4vci.Client
	vp          *oid4vp.Client
	options     wallet.Options
	vpOptions   oid4vp.Options
	vciOptions  oid4vci.Options
	requestJWT  string
	client      haip.Config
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
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Profile Root"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: profileNow.Add(-time.Hour), NotAfter: profileNow.Add(time.Hour)}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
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
	f.http = f.server.Client()
	f.http.Timeout = 5 * time.Second
	u := f.server.URL
	f.metadata = map[string]any{"credential_issuer": u, "credential_endpoint": u + "/credential", "nonce_endpoint": u + "/nonce", "credential_configurations_supported": map[string]any{"identity": map[string]any{"format": "dc+sd-jwt", "scope": "identity", "vct": u + "/type", "cryptographic_binding_methods_supported": []string{"jwk"}, "proof_types_supported": map[string]any{"attestation": map[string]any{"proof_signing_alg_values_supported": []string{"ES256"}}}}}}
	f.authority = map[string]any{"issuer": u, "authorization_endpoint": u + "/authorize", "token_endpoint": u + "/token", "pushed_authorization_request_endpoint": u + "/par", "grant_types_supported": []string{"authorization_code"}, "code_challenge_methods_supported": []string{"S256"}, "dpop_signing_alg_values_supported": []string{"ES256"}, "token_endpoint_auth_methods_supported": []string{"attest_jwt_client_auth"}, "authorization_response_iss_parameter_supported": true}
	roots, err := static.New(map[credential.TrustPurpose][]credential.RootOfTrust{
		credential.TrustPurposeIssuerKeys: {{Certificate: root}}, credential.TrustPurposeStatusLists: {{Certificate: root}}, credential.TrustPurposeVerifiers: {{Certificate: root}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.client = haip.Config{
		Repository: f.repo, Keys: &soft.Store{}, HTTPClient: f.http, Roots: roots, ClientID: "wallet", RedirectURI: "https://wallet.example/callback", Now: func() time.Time { return profileNow },
		WalletAttester: walletAttestFunc(func(_ context.Context, public key.PublicKey, server string) (string, string, error) {
			f.walletCalls.Add(1)
			return f.jwt("oauth-client-attestation+jwt", map[string]any{"iss": "wallet-provider", "sub": "wallet", "iat": profileNow.Unix(), "exp": profileNow.Add(time.Hour).Unix(), "aud": server, "cnf": map[string]any{"jwk": json.RawMessage(public.JWK())}}, f.leaf), "wallet", nil
		}),
		KeyAttester: keyAttestFunc(func(_ context.Context, r oid4vci.KeyAttestationRequest) (string, error) {
			f.keyCalls.Add(1)
			var public []json.RawMessage
			for _, p := range r.Keys {
				public = append(public, p.JWK())
			}
			return f.jwt("key-attestation+jwt", map[string]any{"iat": profileNow.Unix(), "exp": profileNow.Add(time.Hour).Unix(), "nonce": r.Nonce, "aud": r.Audience, "attested_keys": public}, f.leaf), nil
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
	f.w, err = wallet.New(f.options)
	if err != nil {
		f.t.Fatal(err)
	}
	f.vci, err = oid4vci.New(f.w, f.http, f.vciOptions)
	if err != nil {
		f.t.Fatal(err)
	}
	f.vp, err = oid4vp.New(f.w, f.http, f.vpOptions)
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *profileFixture) jwt(typ string, claims any, certificate []byte) string {
	f.t.Helper()
	o := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	if certificate != nil {
		o.WithHeader("x5c", []string{base64.StdEncoding.EncodeToString(certificate)})
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: f.signer}, o)
	if err != nil {
		f.t.Fatal(err)
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		f.t.Fatal(err)
	}
	message, err := signer.Sign(raw)
	if err != nil {
		f.t.Fatal(err)
	}
	token, err := message.CompactSerialize()
	if err != nil {
		f.t.Fatal(err)
	}
	return token
}

func (f *profileFixture) verified(token string, public any) map[string]json.RawMessage {
	f.t.Helper()
	m, err := jws.Parse(token, jws.Algorithms())
	if err != nil {
		f.t.Fatal(err)
	}
	raw, err := m.Verify(public)
	if err != nil {
		f.t.Fatal(err)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(raw, &claims); err != nil {
		f.t.Fatal(err)
	}
	return claims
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
			f.t.Error(err)
			w.WriteHeader(400)
			return
		}
		methods, ok := f.authority["token_endpoint_auth_methods_supported"].([]string)
		if !ok {
			f.t.Error("fixture authorization methods must be a string slice")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if !slices.Contains(methods, "none") {
			claims := f.verified(r.Header.Get("OAuth-Client-Attestation"), &f.signer.PublicKey)
			var cnf struct {
				JWK jose.JSONWebKey `json:"jwk"`
			}
			if err := json.Unmarshal(claims["cnf"], &cnf); err != nil {
				f.t.Error(err)
				return
			}
			pop := f.verified(r.Header.Get("OAuth-Client-Attestation-PoP"), cnf.JWK.Key)
			if string(pop["aud"]) != fmt.Sprintf("%q", u) {
				f.t.Error("wallet attestation PoP audience")
			}
		}
		f.verifyDPoP(r)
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
		f.verifyDPoP(r)
		if r.Header.Get("Authorization") != "DPoP access" {
			f.t.Error("credential request is not DPoP-bound")
		}
		var body struct {
			Proofs struct {
				Attestation []string `json:"attestation"`
			} `json:"proofs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Proofs.Attestation) != 1 {
			f.t.Errorf("attestation proof: %+v %v", body, err)
			w.WriteHeader(400)
			return
		}
		claims := f.verified(body.Proofs.Attestation[0], &f.signer.PublicKey)
		if string(claims["nonce"]) != `"issuer-nonce"` {
			f.t.Error("key attestation did not bind c_nonce")
		}
		var keys []json.RawMessage
		if err := json.Unmarshal(claims["attested_keys"], &keys); err != nil || len(keys) != 1 {
			f.t.Errorf("attested keys: %v", err)
			return
		}
		raw := f.jwt("dc+sd-jwt", map[string]any{"iss": u, "vct": u + "/type", "iat": profileNow.Unix(), "exp": profileNow.Add(time.Hour).Unix(), "name": "Ada", "cnf": map[string]any{"jwk": keys[0]}, "status": map[string]any{"status_list": map[string]any{"idx": 0, "uri": u + "/status"}}}, f.issuerLeaf) + "~"
		write(map[string]any{"credentials": []any{map[string]any{"credential": raw}}})
	case "/status":
		f.statusCalls.Add(1)
		var compressed bytes.Buffer
		z := zlib.NewWriter(&compressed)
		if _, err := z.Write([]byte{0}); err != nil {
			f.t.Error(err)
		}
		if err := z.Close(); err != nil {
			f.t.Error(err)
		}
		w.Header().Set("Content-Type", "application/statuslist+jwt")
		if _, err := fmt.Fprint(w, f.jwt("statuslist+jwt", map[string]any{"iss": u, "sub": u + "/status", "iat": profileNow.Unix(), "exp": profileNow.Add(time.Hour).Unix(), "status_list": map[string]any{"bits": 1, "lst": base64.RawURLEncoding.EncodeToString(compressed.Bytes())}}, f.leaf)); err != nil {
			f.t.Error(err)
		}
	case "/type":
		write(map[string]any{"vct": u + "/type"})
	case "/request":
		w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
		if _, err := fmt.Fprint(w, f.requestJWT); err != nil {
			f.t.Error(err)
		}
	case "/response":
		if err := r.ParseForm(); err != nil {
			f.t.Error(err)
			return
		}
		f.responses <- r.PostForm
		write(map[string]any{"redirect_uri": u + "/done"})
	default:
		http.NotFound(w, r)
	}
}

func (f *profileFixture) verifyDPoP(r *http.Request) {
	f.t.Helper()
	m, err := jws.Parse(r.Header.Get("DPoP"), jws.Algorithms())
	if err != nil || m.Header.JSONWebKey == nil {
		f.t.Errorf("DPoP proof: %v", err)
		return
	}
	claims := f.verified(r.Header.Get("DPoP"), m.Header.JSONWebKey.Key)
	if string(claims["htu"]) != fmt.Sprintf("%q", f.server.URL+r.URL.Path) || string(claims["htm"]) != `"POST"` {
		f.t.Error("DPoP target binding")
	}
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
	f.requestJWT = f.jwt("oauth-authz-req+jwt", claims, f.leaf)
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
	claims := f.verified(parts[len(parts)-1], public)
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
			if f.statusCalls.Load() == 0 || len(record.Status) != 1 || record.Status[0].Meaning != credential.MeaningValid {
				t.Fatalf("unchecked credential: %+v", record)
			}
			f.present(mode, record)
		})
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
		f.requestJWT = f.jwt("oauth-authz-req+jwt", claims, f.leaf)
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

type hostIssuerKeys struct{ wallet.PublicKeyResolver }

func (r hostIssuerKeys) KeyResolution() credential.KeyResolution { return "host:issuer" }

func (r hostIssuerKeys) Resolve(ctx context.Context, req credential.ResolveRequest) (credential.IssuerKey, error) {
	result, err := r.PublicKeyResolver.Resolve(ctx, req)
	result.KeyResolution = r.KeyResolution()
	return result, err
}

func TestHostPortsAndOptionalTypeMetadata(t *testing.T) {
	f := newProfileFixture(t)
	metadata := &offlineTypeMetadata{}
	keys := &soft.Store{}
	f.client.TypeMetadata, f.client.Keys = metadata, keys
	f.client.IssuerKeys = []wallet.PublicKeyResolver{hostIssuerKeys{f.options.IssuerKeys[0]}}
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
	f.vci, err = oid4vci.New(f.w, f.http, f.vciOptions)
	if err != nil {
		t.Fatal(err)
	}
	record := f.issue()
	if record.Verification.KeyResolution != "host:issuer" || metadata.calls.Load() == 0 {
		t.Fatalf("host ports not reached: %+v", record.Verification)
	}
}
