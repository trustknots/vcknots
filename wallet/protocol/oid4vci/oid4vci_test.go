package oid4vci

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/format"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/didresolve"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"
)

type proofPayload struct {
	Name   string
	Holder *credential.KeyBinding
	Status []credential.StatusReference
	Types  []string `json:",omitempty"`
}

type proofFormat struct{}

func (proofFormat) ID() string { return "test-signed" }
func (f proofFormat) Parse(_ context.Context, raw []byte) (credential.ParsedCredential, error) {
	m, err := jws.Parse(string(raw), []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		return credential.ParsedCredential{}, err
	}
	var p proofPayload
	if err := json.Unmarshal(m.UnverifiedPayload(), &p); err != nil {
		return credential.ParsedCredential{}, err
	}
	return credential.NewParsedCredential(raw, credential.ParsedCredential{Format: f.ID(), Claims: credential.Claims{"name": p.Name}, Types: p.Types, KeyBinding: p.Holder, StatusReferences: p.Status, KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}}})
}

func (f proofFormat) VerifyProof(ctx context.Context, raw []byte, keys []credential.ResolvedKeys, at credential.VerificationTime) (credential.ProofVerification, error) {
	if len(keys) != 1 || len(keys[0].Candidates) != 1 {
		return credential.ProofVerification{}, credential.ErrRefused
	}
	m, err := jws.Parse(string(raw), []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		return credential.ProofVerification{}, err
	}
	pub, err := keys[0].Candidates[0].CryptoKey()
	if err != nil {
		return credential.ProofVerification{}, err
	}
	if _, err := m.Verify(pub); err != nil {
		return credential.ProofVerification{}, err
	}
	parsed, err := f.Parse(ctx, raw)
	if err != nil {
		return credential.ProofVerification{}, err
	}
	return credential.ProofVerification{Candidates: []int{0}, RawDigest: parsed.Digest(), Algorithm: "EdDSA", At: at.Now}, nil
}

func (proofFormat) CreatePresentation(context.Context, presentation.TokenInput, format.HolderSigner) (presentation.Presentation, error) {
	return presentation.Presentation{}, errors.ErrUnsupported
}

type issuerKeys struct{ public key.PublicKey }

func (issuerKeys) KeyResolution() credential.KeyResolution { return credential.KeyResolutionX5C }
func (r issuerKeys) Resolve(context.Context, credential.ResolveRequest) (credential.ResolvedKeys, error) {
	return credential.ResolvedKeys{KeyResolution: r.KeyResolution(), Identity: credential.KeyIdentity{Kind: credential.KeyIdentityKindX509Subject, Value: "CN=Issuer"}, Root: "test-root", Candidates: []key.PublicKey{r.public}}, nil
}

type revokedStatus struct{}

func (revokedStatus) Mechanism() credential.StatusMechanism {
	return credential.StatusMechanismBitstringStatusList
}

func (revokedStatus) Resolve(_ context.Context, _ string, _ func() credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
	outcomes := make([]wallet.StatusOutcome, len(queries))
	for n, query := range queries {
		outcomes[n].Check = credential.StatusCheck{Reference: query.Reference, Meaning: credential.MeaningRevoked, CheckedAt: fixture.Now, ValidUntil: fixture.Now.Add(time.Hour)}
	}
	return outcomes, nil
}

type generationStore struct {
	key.AllocatingStore
	specs []key.Spec
}

func (s *generationStore) Allocate(ctx context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	s.specs = append(s.specs, spec)
	return s.AllocatingStore.Allocate(ctx, id, spec)
}

func (s *generationStore) Generate(ctx context.Context, spec key.Spec) ([]key.Ref, error) {
	s.specs = append(s.specs, spec)
	return s.AllocatingStore.Generate(ctx, spec)
}

func TestConstructorNilPorts(t *testing.T) {
	x := newOfferFixture(t)
	if _, err := NewWithIssuances(x.client.issuances, Options{HTTPClient: x.client.options.HTTPClient}); err != nil {
		t.Fatalf("absent optional ports: %v", err)
	}
	for name, o := range map[string]Options{
		"keys":            {Keys: (*generationStore)(nil)},
		"wallet attester": {WalletAttester: walletAttestFunc(nil)},
		"key attester":    {KeyAttester: keyAttestFunc(nil)},
	} {
		t.Run(name, func(t *testing.T) {
			o.HTTPClient = x.client.options.HTTPClient
			if _, err := NewWithIssuances(x.client.issuances, o); !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("typed nil: %v, want ErrConfig", err)
			}
		})
	}
}

func TestAuthorizationStateUsesInjectedTokenGenerator(t *testing.T) {
	tokens := []string{
		"AAAAAAAAAAAAAAAAAAAAAAAAAA",
		"BBBBBBBBBBBBBBBBBBBBBBBBBB",
		"CCCCCCCCCCCCCCCCCCCCCCCCCC",
	}
	options := Options{NewToken: func() string {
		token := tokens[0]
		tokens = tokens[1:]
		return token
	}}
	authorization := newAuthorizationState(options)
	if authorization.State != "AAAAAAAAAAAAAAAAAAAAAAAAAA" ||
		authorization.CodeVerifier != "BBBBBBBBBBBBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCCCCCCCCCCC" ||
		!isCodeVerifier(authorization.CodeVerifier) || len(tokens) != 0 {
		t.Fatalf("state and code verifier did not use the configured token source: %+v", authorization)
	}
}

func TestCredentialProofUsesWalletKeyStore(t *testing.T) {
	x := newIssuanceFixture(t)
	options := x.client.options
	options.Keys = &soft.Store{}
	client, err := NewWithIssuances(x.client.issuances, options)
	if err != nil {
		t.Fatal(err)
	}
	x.client = client
	if err := x.authorized().RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(x.proofs) == 0 {
		t.Fatal("issuer received no holder proof")
	}
}

func TestRefreshDPoPKeyUsesWalletStoreForItsEntireLifetime(t *testing.T) {
	x := newIssuanceFixture(t)
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.token["token_type"] = "DPoP"
	x.token["refresh_token"] = "original"
	authKeys := &soft.Store{}
	x.client.options.Keys = authKeys

	flow := x.authorized()
	ref := *flow.dpop
	if err := flow.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := authKeys.Sign(t.Context(), ref.ID, ref.Algorithm, nil); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("DPoP key was generated by the OAuth client authentication store: %v", err)
	}
	if _, err := x.keys.Sign(t.Context(), ref.ID, ref.Algorithm, nil); err != nil {
		t.Fatalf("DPoP key is missing from the Wallet store: %v", err)
	}
	built, err := wallet.New(x.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	for _, issued := range flow.issuance.Record().Issued {
		if _, err := built.Credentials().Delete(t.Context(), issued.ID); err != nil {
			t.Fatal(err)
		}
	}
	// Delete records the retirement and leaves the key store to reconciliation.
	if _, err := x.keys.Sign(t.Context(), ref.ID, ref.Algorithm, nil); err != nil {
		t.Fatalf("Delete touched the DPoP key: %v", err)
	}
	if err := built.ReconcileKeyCleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := x.keys.Sign(t.Context(), ref.ID, ref.Algorithm, nil); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("Wallet did not retire the DPoP key: %v", err)
	}
}

// grantKeyStoreOverride replaces the signing side of the grant keys; the
// Wallet still allocates and removes them.
type grantKeyStoreOverride struct {
	IssuanceOperations
	store key.SigningStore
}

func (o grantKeyStoreOverride) GrantKeyStore() key.SigningStore { return o.store }

func replaceIssuances(c *Client, issuances IssuanceOperations) {
	c.issuances = issuances
	c.grantKeys = issuances.GrantKeyStore()
}

// useGrantKeyStore signs grant keys with store. A store that also allocates
// becomes the Wallet's key store, as one Wallet holds one key store, so the
// Wallet allocates and removes the keys store then signs with.
// Passing x.keys restores the fixture's own store.
func (x *issuanceFixture) useGrantKeyStore(store key.SigningStore) {
	if x.baseKeys == nil {
		x.baseKeys = x.keys.AllocatingStore
	}
	if store == key.SigningStore(x.keys) {
		x.keys.AllocatingStore = x.baseKeys
	} else if keys, ok := store.(key.AllocatingStore); ok {
		x.keys.AllocatingStore = keys
	}
	replaceIssuances(x.client, grantKeyStoreOverride{x.client.issuances, store})
}

type issuanceFixture struct {
	diVPExpect    func(*dataintegrity.VerifyOptions)
	walletOptions wallet.Options
	refusal       string
	// credentialTypes are the types every issued credential states.
	credentialTypes             []string
	tokenRefusal                string
	issuerNonce                 string
	t                           *testing.T
	server                      *httptest.Server
	client                      *Client
	repo                        wallet.Repository
	keys                        *generationStore
	baseKeys                    key.AllocatingStore
	metadata                    map[string]any
	authorization               map[string]any
	token                       map[string]any
	tokenForms                  []url.Values
	tokenBody                   []byte
	tokenHeader                 http.Header
	proofs                      []map[string]any
	proofHeaders                []jose.Header
	credentialBodies            []map[string]any
	dpopHeaders                 []jose.Header
	dpopClaims                  []map[string]any
	credentialCalls, nonceCalls int
	invalidNonces               int
	revoked, partial            bool
	tokenDrop                   bool
	tokenNonce, credentialNonce bool
}

func newIssuanceFixture(t *testing.T) *issuanceFixture {
	t.Helper()
	x := &issuanceFixture{t: t, repo: mem.New(), keys: &generationStore{AllocatingStore: &soft.Store{}}}
	server := httptest.NewTLSServer(http.HandlerFunc(x.serve))
	t.Cleanup(server.Close)
	x.server = server
	x.metadata = map[string]any{"credential_issuer": server.URL, "credential_endpoint": server.URL + "/credential", "nonce_endpoint": server.URL + "/nonce", "batch_credential_issuance": map[string]any{"batch_size": 2}, "credential_configurations_supported": map[string]any{"degree": map[string]any{"format": "test-signed", "cryptographic_binding_methods_supported": []string{"jwk"}, "proof_types_supported": map[string]any{"jwt": map[string]any{"proof_signing_alg_values_supported": []string{"ES256"}}}}}}
	x.authorization = map[string]any{"issuer": server.URL, "token_endpoint": server.URL + "/token", "grant_types_supported": []string{preAuthorizedCode}, "pre-authorized_grant_anonymous_access_supported": true}
	x.token = map[string]any{"access_token": "secret", "token_type": "Bearer", "authorization_details": []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"dataset"}}}}
	raw, err := (jose.JSONWebKey{Key: fixture.Key(t, jose.EdDSA).Public()}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := did.New(did.Options{Methods: []string{"jwk", "key"}})
	if err != nil {
		t.Fatal(err)
	}
	x.walletOptions = wallet.Options{Repository: x.repo, Keys: x.keys, Formats: []wallet.Format{proofFormat{}}, KeyResolvers: []trust.KeyResolver{issuerKeys{public: pub}, holder}, Status: []wallet.StatusResolver{revokedStatus{}}, CredentialPolicy: credential.Policy{Formats: []string{"test-signed"}, Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}}, SigningAlgorithms: []string{"EdDSA"}, RequireKeyBinding: true, DIDMethods: []string{"jwk", "key"}}, PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}, Now: func() time.Time { return fixture.Now }}
	w, err := wallet.New(x.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	hc := server.Client()
	hc.Timeout = time.Second
	x.client, err = New(w, Options{HTTPClient: hc, Keys: x.keys, Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func (x *issuanceFixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-credential-issuer":
		x.write(w, x.metadata)
	case "/.well-known/oauth-authorization-server":
		x.write(w, x.authorization)
	case "/token":
		if x.tokenDrop {
			panic(http.ErrAbortHandler)
		}
		if err := r.ParseForm(); err != nil {
			x.t.Error(err)
			return
		}
		x.tokenForms = append(x.tokenForms, r.PostForm)
		if x.tokenRefusal != "" {
			w.WriteHeader(400)
			x.write(w, map[string]any{"error": x.tokenRefusal, "error_description": "wrong transaction code"})
			return
		}
		x.verifyDPoP(r, false)
		if x.tokenNonce && len(x.tokenForms) == 1 {
			w.Header().Set("DPoP-Nonce", "as-nonce")
			w.WriteHeader(400)
			x.write(w, map[string]any{"error": "use_dpop_nonce"})
			return
		}
		for name, values := range x.tokenHeader {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		if x.tokenBody != nil {
			if _, err := w.Write(x.tokenBody); err != nil {
				x.t.Error(err)
			}
			return
		}
		x.write(w, x.token)
	case "/nonce":
		if x.issuerNonce != "" {
			w.Header().Set("DPoP-Nonce", x.issuerNonce)
		}
		x.nonceCalls++
		x.write(w, map[string]any{"c_nonce": fmt.Sprintf("nonce-%d", x.nonceCalls)})
	case "/credential":
		x.credentialCalls++
		if x.refusal != "" {
			w.WriteHeader(400)
			x.write(w, map[string]any{"error": x.refusal, "error_description": "credential issuance refused"})
			return
		}
		if r.Header.Get("Authorization") != fixture.As[string](x.token["token_type"])+" secret" {
			x.t.Errorf("Authorization: %q", r.Header.Get("Authorization"))
		}
		x.verifyDPoP(r, true)
		var body struct {
			Identifier      string `json:"credential_identifier"`
			ConfigurationID string `json:"credential_configuration_id"`
			Proofs          struct {
				Attestation []string         `json:"attestation"`
				JWT         []string         `json:"jwt"`
				DIVP        []jsontext.Value `json:"di_vp"`
			} `json:"proofs"`
		}
		if err := json.UnmarshalRead(r.Body, &body); err != nil {
			x.t.Error(err)
			return
		}
		if len(body.Proofs.JWT) != 0 && len(body.Proofs.DIVP) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			x.write(w, map[string]any{"error": "invalid_proof"})
			return
		}
		x.credentialBodies = append(x.credentialBodies, map[string]any{"identifier": body.Identifier, "configuration": body.ConfigurationID})
		if x.credentialNonce && x.credentialCalls == 1 {
			w.Header().Set("DPoP-Nonce", "issuer-nonce")
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof"`)
			w.WriteHeader(401)
			return
		}

		var holders []*credential.KeyBinding
		if len(body.Proofs.Attestation) != 0 {
			if len(body.Proofs.Attestation) != 1 || len(body.Proofs.JWT) != 0 || len(body.Proofs.DIVP) != 0 {
				x.t.Fatal("attestation must be one JWT for the whole batch")
			}
			for _, public := range x.verifyKeyAttestation(body.Proofs.Attestation[0]) {
				holders = append(holders, &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: public})
			}
		}
		for _, compact := range body.Proofs.JWT {
			public, header, claims := x.verifyProof(compact)
			x.proofHeaders = append(x.proofHeaders, header)
			x.proofs = append(x.proofs, claims)
			if claims["nonce"] != fmt.Sprintf("nonce-%d", x.nonceCalls) {
				x.t.Errorf("proof nonce: %v", claims)
			}
			if token, ok := header.ExtraHeaders["key_attestation"].(string); ok {
				if len(body.Proofs.JWT) != 1 {
					x.t.Error("whole-batch key attestation requires exactly one jwt proof")
				}
				attested := x.verifyKeyAttestation(token)
				thumbprint, err := public.Thumbprint()
				if err != nil {
					x.t.Fatal(err)
				}
				signedByAttested := false
				for _, bound := range attested {
					thumb, err := bound.Thumbprint()
					if err != nil {
						x.t.Fatal(err)
					}
					signedByAttested = signedByAttested || thumb == thumbprint
					holders = append(holders, &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: bound})
				}
				if !signedByAttested {
					x.t.Fatal("JWT proof not signed by an attested key")
				}
			} else {
				holder := &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: public}
				if header.KeyID != "" {
					holder.Method = credential.KeyBindingMethodDID
					holder.ID = header.KeyID
				}
				holders = append(holders, holder)
			}
		}
		for _, proof := range body.Proofs.DIVP {
			holder, err := x.verifyDIVP(proof)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				x.write(w, map[string]any{"error": "invalid_proof", "error_description": err.Error()})
				return
			}
			holders = append(holders, holder)
		}
		var credentials []any
		for n, holder := range holders {
			payload := proofPayload{Name: fmt.Sprintf("credential-%d", n), Holder: holder, Types: x.credentialTypes}
			if x.revoked || x.partial && n == 1 {
				payload.Status = []credential.StatusReference{{Mechanism: credential.StatusMechanismBitstringStatusList, URI: x.server.URL + "/status", Index: n, Purpose: "revocation", Size: 1}}
			}
			raw, err := json.Marshal(payload)
			if err != nil {
				x.t.Error(err)
				return
			}
			token, err := jws.Sign(jose.EdDSA, map[string]any{"kid": "issuer"}, raw, func(message []byte) ([]byte, error) {
				return ed25519.Sign(fixture.As[ed25519.PrivateKey](fixture.Key(x.t, jose.EdDSA)), message), nil
			})
			if err != nil {
				x.t.Error(err)
				return
			}
			credentials = append(credentials, map[string]any{"credential": token})
		}
		if x.credentialCalls <= x.invalidNonces {
			w.WriteHeader(400)
			x.write(w, map[string]any{"error": "invalid_nonce"})
			return
		}
		x.write(w, map[string]any{"credentials": credentials})
	default:
		x.t.Errorf("unexpected path %s", r.URL.Path)
		w.WriteHeader(404)
	}
}

func (x *issuanceFixture) write(w http.ResponseWriter, value any) {
	if err := json.MarshalWrite(w, value); err != nil {
		x.t.Error(err)
	}
}

func (x *issuanceFixture) verifyProof(compact string) (key.PublicKey, jose.Header, map[string]any) {
	x.t.Helper()
	m, err := jws.Parse(compact, []jose.SignatureAlgorithm{jose.ES256, jose.ES384})
	if err != nil {
		x.t.Fatal(err)
	}
	var raw []byte
	if m.Header.JSONWebKey != nil {
		raw, err = m.Header.JSONWebKey.MarshalJSON()
	} else if strings.HasPrefix(m.Header.KeyID, "did:key:") {
		methods, resolveErr := (didresolve.Resolver{Methods: []string{"key"}}).Resolve(x.t.Context(), m.Header.KeyID, didresolve.RelationshipAuthentication)
		if resolveErr != nil {
			x.t.Fatal(resolveErr)
		}
		raw = methods[0].Public.JWK()
	} else {
		id := strings.TrimSuffix(strings.TrimPrefix(m.Header.KeyID, "did:jwk:"), "#0")
		raw, err = base64.RawURLEncoding.DecodeString(id)
	}
	if err != nil {
		x.t.Fatal(err)
	}
	pub, err := key.ParsePublicKey(raw)
	if err != nil {
		x.t.Fatal(err)
	}
	crypto, err := pub.CryptoKey()
	if err != nil {
		x.t.Fatal(err)
	}
	payload, err := m.Verify(crypto)
	if err != nil {
		x.t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		x.t.Fatal(err)
	}
	return pub, m.Header, claims
}

func (x *issuanceFixture) verifyDPoP(r *http.Request, authenticated bool) {
	if r.Header.Get("DPoP") == "" {
		return
	}
	_, header, claims := x.verifyProof(r.Header.Get("DPoP"))
	x.dpopHeaders = append(x.dpopHeaders, header)
	x.dpopClaims = append(x.dpopClaims, claims)
	if header.ExtraHeaders["typ"] != "dpop+jwt" || claims["htm"] != "POST" || claims["htu"] != x.server.URL+r.URL.Path || claims["jti"] == "" {
		x.t.Errorf("DPoP: %v %v", header, claims)
	}
	if _, ok := claims["ath"]; ok != authenticated {
		x.t.Errorf("DPoP ath: %v", claims)
	}
}

func (x *issuanceFixture) receive() (*Flow, error) {
	offer := fmt.Sprintf(`{"credential_issuer":%q,"credential_configuration_ids":["degree"],"grants":{%q:{"pre-authorized_code":"one-use"}}}`, x.server.URL, preAuthorizedCode)
	return x.client.ReceiveOffer(x.t.Context(), "openid-credential-offer://?credential_offer="+url.QueryEscape(offer))
}

func (x *issuanceFixture) authorized() *Flow {
	x.t.Helper()
	f, err := x.receive()
	if err != nil {
		x.t.Fatal(err)
	}
	if err := f.RequestToken(x.t.Context(), ""); err != nil {
		x.t.Fatal(err)
	}
	return f
}

func (x *issuanceFixture) stored() int {
	x.t.Helper()
	rows, err := x.repo.List(x.t.Context())
	if err != nil {
		x.t.Fatal(err)
	}
	return len(rows)
}

func TestProofBinding(t *testing.T) {
	for _, method := range []string{"jwk", "did:jwk", "did:key"} {
		t.Run(method, func(t *testing.T) {
			x := newIssuanceFixture(t)
			fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["cryptographic_binding_methods_supported"] = []string{method}
			f := x.authorized()
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			if x.stored() != 1 || len(x.proofHeaders) != 1 {
				t.Fatalf("stored=%d proofs=%d", x.stored(), len(x.proofHeaders))
			}
			h := x.proofHeaders[0]
			if method == "jwk" && (h.JSONWebKey == nil || h.KeyID != "") || method == "did:jwk" && (!strings.HasPrefix(h.KeyID, "did:jwk:") || !strings.HasSuffix(h.KeyID, "#0") || h.JSONWebKey != nil) {
				t.Fatalf("binding header: %+v", h)
			}
			if method == "did:key" && (!strings.HasPrefix(h.KeyID, "did:key:") || h.JSONWebKey != nil || h.ExtraHeaders["x5c"] != nil) {
				t.Fatalf("did:key binding header: %+v", h)
			}
			if x.proofs[0]["aud"] != x.server.URL || x.proofs[0]["iss"] != nil || h.ExtraHeaders["typ"] != "openid4vci-proof+jwt" {
				t.Fatalf("proof: %+v %+v", h, x.proofs[0])
			}
		})
	}
}

func TestRevokedNotStored(t *testing.T) {
	x := newIssuanceFixture(t)
	x.revoked = true
	f := x.authorized()
	err := f.RequestCredentials(t.Context())
	if !errors.Is(err, credential.ErrRevoked) || x.stored() != 0 || f.issuance.State() != issuance.StateFailed {
		t.Fatalf("err=%v stored=%d state=%v", err, x.stored(), f.issuance.State())
	}
}

func TestInvalidNonceRetriedOnce(t *testing.T) {
	for _, failures := range []int{1, 2} {
		t.Run(fmt.Sprint(failures), func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.invalidNonces = failures
			f := x.authorized()
			err := f.RequestCredentials(t.Context())
			if (err == nil) != (failures == 1) || x.credentialCalls != 2 || x.nonceCalls != 2 {
				t.Fatalf("err=%v requests=%d nonces=%d", err, x.credentialCalls, x.nonceCalls)
			}
			if len(x.keys.specs) != 1 {
				t.Fatalf("key generations=%v", x.keys.specs)
			}
		})
	}
}

func TestBatchUsesOneGenerate(t *testing.T) {
	x := newIssuanceFixture(t)
	x.client.options.BatchSize = 2
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(x.keys.specs, []key.Spec{{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding}}) || x.stored() != 2 {
		t.Fatalf("specs=%+v stored=%d", x.keys.specs, x.stored())
	}
}

func TestPartialBatchNotStored(t *testing.T) {
	x := newIssuanceFixture(t)
	x.client.options.BatchSize = 2
	x.partial = true
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, credential.ErrRevoked) || x.stored() != 0 {
		t.Fatalf("err=%v stored=%d", err, x.stored())
	}
}
