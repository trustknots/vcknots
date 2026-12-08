package oid4vci

import (
	"context"
	"crypto/ed25519"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/wire"
	"pgregory.net/rapid"
)

type keyAttestFunc func(context.Context, KeyAttestationRequest) (string, error)

type storeBeforeClientSignature struct {
	key.AllocatingStore
	hook func(context.Context) error
}

func (s storeBeforeClientSignature) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	if err := s.hook(ctx); err != nil {
		return nil, err
	}
	return s.AllocatingStore.Sign(ctx, id, alg, message)
}

func (fn keyAttestFunc) Attest(ctx context.Context, r KeyAttestationRequest) (string, error) {
	return fn(ctx, r)
}

type walletAttestFunc func(context.Context, key.PublicKey, string) (string, string, error)

func (fn walletAttestFunc) Attest(ctx context.Context, public key.PublicKey, server string) (string, string, error) {
	return fn(ctx, public, server)
}

type attestationRoundTripFunc func(*http.Request) (*http.Response, error)

func (fn attestationRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func signedAttestation(t *testing.T, typ string, claims map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jws.Sign(jose.EdDSA, map[string]any{"typ": typ}, raw, func(message []byte) ([]byte, error) {
		return ed25519.Sign(fixture.As[ed25519.PrivateKey](fixture.Key(t, jose.EdDSA)), message), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func keyAttester(t *testing.T, mutate func(*KeyAttestationRequest, map[string]any)) KeyAttester {
	t.Helper()
	return keyAttestFunc(func(_ context.Context, r KeyAttestationRequest) (string, error) {
		claims := map[string]any{"iat": fixture.Now.Unix(), "exp": fixture.Now.Add(time.Hour).Unix(), "nonce": r.Nonce, "aud": r.Audience, "key_storage": r.Required.Storage, "user_authentication": r.Required.UserAuthentication}
		if mutate != nil {
			mutate(&r, claims)
		}
		keys := make([]jsontext.Value, len(r.Keys))
		for i, public := range r.Keys {
			keys[i] = jsontext.Value(public.JWK())
		}
		claims["attested_keys"] = keys
		return signedAttestation(t, "key-attestation+jwt", claims), nil
	})
}

func walletJWT(t *testing.T, public key.PublicKey, server string, mutate func(map[string]any)) (string, string) {
	t.Helper()
	id := "wallet:" + server
	claims := map[string]any{"iss": "wallet-provider", "sub": id, "iat": fixture.Now.Unix(), "exp": fixture.Now.Add(time.Hour).Unix(), "cnf": map[string]any{"jwk": jsontext.Value(public.JWK())}}
	if mutate != nil {
		mutate(claims)
	}
	return signedAttestation(t, "oauth-client-attestation+jwt", claims), id
}

func enableWalletAttestation(t *testing.T, x *issuanceFixture) {
	t.Helper()
	x.client.options.RequireClientAuthentication = true
	x.authorization["token_endpoint_auth_methods_supported"] = []string{clientAttestationMethod}
	x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, public key.PublicKey, server string) (string, string, error) {
		jwt, id := walletJWT(t, public, server, nil)
		return jwt, id, nil
	})
}

func interceptAttestationRequests(x *issuanceFixture, intercept func(http.ResponseWriter, *http.Request) bool) {
	base := x.client.options.HTTPClient.Transport
	x.client.options.HTTPClient.Transport = attestationRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		recorder := httptest.NewRecorder()
		recorder.Header().Set("Content-Type", "application/json")
		if intercept(recorder, r) {
			return recorder.Result(), nil
		}
		return base.RoundTrip(r)
	})
}

func verifyClientAttestation(t *testing.T, r *http.Request, server string) map[string]any {
	t.Helper()
	attestation, err := jws.Parse(r.Header.Get("OAuth-Client-Attestation"), []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := attestation.Verify(fixture.Key(t, jose.EdDSA).Public())
	if err != nil {
		t.Fatal(err)
	}
	var claims wire.AttestationClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	public, err := key.ParsePublicKey(claims.Confirmation.JWK)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := public.CryptoKey()
	if err != nil {
		t.Fatal(err)
	}
	pop, err := jws.Parse(r.Header.Get("OAuth-Client-Attestation-PoP"), jws.Algorithms())
	if err != nil {
		t.Fatal(err)
	}
	raw, err = pop.Verify(pub)
	if err != nil {
		t.Fatal(err)
	}
	var proof map[string]any
	if err := json.Unmarshal(raw, &proof); err != nil {
		t.Fatal(err)
	}
	if pop.Header.ExtraHeaders["typ"] != "oauth-client-attestation-pop+jwt" || proof["aud"] != server || proof["jti"] == "" || proof["iat"] != float64(fixture.Now.Unix()) {
		t.Fatalf("invalid PoP: %v", proof)
	}
	return proof
}

func testWalletAttestationRequired(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	sent := 0
	interceptAttestationRequests(x, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/token" {
			verifyClientAttestation(t, r, x.server.URL)
			sent++
		}
		return false
	})
	f, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if sent != 1 || x.tokenForms[0].Get("client_id") != "wallet:"+x.server.URL {
		t.Fatalf("wallet authentication not sent: %d %v", sent, x.tokenForms)
	}
}

func testKeyAttestationRequired(t *testing.T) {
	x := newIssuanceFixture(t)
	x.keys.AllocatingStore = protectedStore{x.keys.AllocatingStore}
	x.client.options.BatchSize = 2
	calls := 0
	x.client.options.KeyAttester = keyAttester(t, func(_ *KeyAttestationRequest, _ map[string]any) { calls++ })
	config := fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])
	config["proof_types_supported"] = map[string]any{"jwt": map[string]any{"proof_signing_alg_values_supported": []string{"ES256", "EdDSA"}, "key_attestations_required": map[string]any{"key_storage": []string{"iso_18045_high"}, "user_authentication": []string{"iso_18045_moderate"}}}}
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	last := x.keys.specs[len(x.keys.specs)-1]
	if calls != 1 || x.stored() != 2 || !reflect.DeepEqual(last.Protection, key.Protection{Storage: []string{"iso_18045_high"}, UserAuthentication: []string{"iso_18045_moderate"}}) || len(x.proofHeaders) != 1 || x.proofHeaders[0].ExtraHeaders["key_attestation"] == nil {
		t.Fatalf("required protection lost: %v %v", last, x.proofHeaders)
	}
}

func TestKeyAttestationChecked(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*KeyAttestationRequest, map[string]any)
		valid  bool
	}{
		{name: "valid", valid: true},
		{name: "wrong nonce", mutate: func(_ *KeyAttestationRequest, c map[string]any) { c["nonce"] = "other" }},
		{name: "missing iat", mutate: func(_ *KeyAttestationRequest, c map[string]any) { delete(c, "iat") }},
		{name: "future iat", mutate: func(_ *KeyAttestationRequest, c map[string]any) { c["iat"] = fixture.Now.Add(time.Second).Unix() }},
		{name: "expired", mutate: func(_ *KeyAttestationRequest, c map[string]any) { c["exp"] = fixture.Now.Unix() }},
		{name: "wrong audience", mutate: func(_ *KeyAttestationRequest, c map[string]any) { c["aud"] = "other" }},
		{name: "different keys", mutate: func(r *KeyAttestationRequest, _ map[string]any) { r.Keys[0] = publicFixtureKey(t) }},
		{name: "missing keys", mutate: func(r *KeyAttestationRequest, _ map[string]any) { r.Keys = nil }},
		{name: "duplicate keys", mutate: func(r *KeyAttestationRequest, _ map[string]any) { r.Keys[1] = r.Keys[0] }},
		{name: "mutated request protection", mutate: func(r *KeyAttestationRequest, c map[string]any) {
			r.Required.Storage[0] = "forged"
			c["key_storage"] = []string{"forged"}
		}},
		{name: "wrong protection", mutate: func(_ *KeyAttestationRequest, c map[string]any) { c["key_storage"] = []string{"iso_18045_basic"} }},
		{name: "optional expiry", mutate: func(_ *KeyAttestationRequest, c map[string]any) { delete(c, "exp") }, valid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.client.options.BatchSize = 2
			x.keys.AllocatingStore = protectedStore{x.keys.AllocatingStore}
			calls := 0
			x.client.options.KeyAttester = keyAttester(t, func(r *KeyAttestationRequest, claims map[string]any) {
				calls++
				if x.nonceCalls != calls || r.Nonce != fmt.Sprintf("nonce-%d", calls) || r.Audience != x.server.URL || len(r.Keys) != 2 {
					t.Fatalf("attestation not after nonce or not once per batch: %+v", r)
				}
				if tc.mutate != nil {
					tc.mutate(r, claims)
				}
			})
			fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["proof_types_supported"] = map[string]any{"attestation": map[string]any{"proof_signing_alg_values_supported": []string{"EdDSA"}, "key_attestations_required": map[string]any{"key_storage": []string{"iso_18045_high"}}}}
			f, err := x.receive()
			if err != nil {
				t.Fatal(err)
			}
			if err := f.RequestToken(t.Context(), ""); err != nil {
				t.Fatal(err)
			}
			err = f.RequestCredentials(t.Context())
			if (err == nil) != tc.valid || calls != 1 || x.credentialCalls != boolInt(tc.valid) {
				t.Fatalf("valid=%t err=%v attester=%d credentials=%d", tc.valid, err, calls, x.credentialCalls)
			}
			if !tc.valid && !errors.Is(err, ErrMalformed) {
				t.Fatalf("cause lost: %v", err)
			}
			if tc.valid && (x.stored() != 2 || len(x.keys.specs) != 1 || x.keys.specs[0].Algorithm == key.AlgorithmEdDSA) {
				t.Fatalf("attester alg incorrectly limits bound keys: %v", x.keys.specs)
			}
		})
	}
}

func publicFixtureKey(t *testing.T) key.PublicKey {
	t.Helper()
	raw, err := (jose.JSONWebKey{Key: fixture.Key(t, jose.EdDSA).Public()}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return public
}

func (x *issuanceFixture) verifyKeyAttestation(token string) []key.PublicKey {
	x.t.Helper()
	message, err := jws.Parse(token, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		x.t.Fatal(err)
	}
	raw, err := message.Verify(fixture.Key(x.t, jose.EdDSA).Public())
	if err != nil {
		x.t.Fatal(err)
	}
	var claims wire.AttestationClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		x.t.Fatal(err)
	}
	if message.Header.ExtraHeaders["typ"] != "key-attestation+jwt" || claims.Nonce != fmt.Sprintf("nonce-%d", x.nonceCalls) {
		x.t.Fatalf("invalid attestation: %+v", claims)
	}
	var public []key.PublicKey
	for _, raw := range claims.Keys {
		p, err := key.ParsePublicKey(raw)
		if err != nil {
			x.t.Fatal(err)
		}
		public = append(public, p)
	}
	return public
}

func TestWalletAttestationPerAuthorizationServer(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	refs, err := x.keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
	if err != nil {
		t.Fatal(err)
	}
	x.client.options.ClientInstanceKey = &refs[0]
	calls := map[string]int{}
	x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, public key.PublicKey, server string) (string, string, error) {
		calls[server]++
		token, id := walletJWT(t, public, server, nil)
		return token, id, nil
	})
	var server string
	seen := map[any]bool{}
	interceptAttestationRequests(x, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/.well-known/oauth-authorization-server/") {
			metadata := map[string]any{"issuer": server, "token_endpoint": x.server.URL + "/token", "grant_types_supported": []string{preAuthorizedCode}, "token_endpoint_auth_methods_supported": []string{clientAttestationMethod}}
			x.write(w, metadata)
			return true
		}
		if r.URL.Path == "/token" {
			proof := verifyClientAttestation(t, r, server)
			if seen[proof["jti"]] {
				t.Fatal("PoP JWT reused")
			}
			seen[proof["jti"]] = true
			if r.Header.Get("OAuth-Client-Attestation") == "" {
				t.Fatal("missing attestation")
			}
		}
		return false
	})
	for _, suffix := range []string{"/one", "/two", "/one"} {
		server = x.server.URL + suffix
		x.metadata["authorization_servers"] = []string{server}
		f := x.authorized()
		if f.clientID != "wallet:"+server {
			t.Fatalf("wrong per-server client ID: %s", f.clientID)
		}
	}
	if len(calls) != 2 || calls[x.server.URL+"/one"] != 1 || calls[x.server.URL+"/two"] != 1 {
		t.Fatalf("not one attestation per AS: %v", calls)
	}
}

func TestWalletAttestationValidity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
		valid  bool
	}{
		{name: "valid", valid: true},
		{name: "missing iss", mutate: func(c map[string]any) { delete(c, "iss") }},
		{name: "future nbf", mutate: func(c map[string]any) { c["nbf"] = fixture.Now.Add(time.Second).Unix() }},
		{name: "missing iat", mutate: func(c map[string]any) { delete(c, "iat") }},
		{name: "future iat", mutate: func(c map[string]any) { c["iat"] = fixture.Now.Add(time.Second).Unix() }},
		{name: "missing exp", mutate: func(c map[string]any) { delete(c, "exp") }},
		{name: "expired", mutate: func(c map[string]any) { c["exp"] = fixture.Now.Unix() }},
		{name: "wrong sub", mutate: func(c map[string]any) { c["sub"] = "other" }},
		{name: "wrong cnf", mutate: func(c map[string]any) { c["cnf"] = map[string]any{"jwk": jsontext.Value(publicFixtureKey(t).JWK())} }},
		{name: "wrong aud", mutate: func(c map[string]any) { c["aud"] = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			enableWalletAttestation(t, x)
			x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, public key.PublicKey, server string) (string, string, error) {
				token, id := walletJWT(t, public, server, tc.mutate)
				return token, id, nil
			})
			f, err := x.receive()
			if err != nil {
				t.Fatal(err)
			}
			err = f.RequestToken(t.Context(), "")
			if (err == nil) != tc.valid || len(x.tokenForms) != boolInt(tc.valid) {
				t.Fatalf("valid=%t err=%v sends=%d", tc.valid, err, len(x.tokenForms))
			}
			if !tc.valid && !errors.Is(err, ErrMalformed) {
				t.Fatalf("cause lost: %v", err)
			}
		})
	}
}

func TestWalletAttestationChallenge(t *testing.T) {
	for _, repeated := range []bool{false, true} {
		t.Run(fmt.Sprint(repeated), func(t *testing.T) {
			x := newIssuanceFixture(t)
			enableWalletAttestation(t, x)
			x.authorization["challenge_endpoint"] = x.server.URL + "/challenge"
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"] = "DPoP"
			x.tokenNonce = true
			challenges, sends := 0, 0
			var firstForm string
			var jtis []any
			interceptAttestationRequests(x, func(w http.ResponseWriter, r *http.Request) bool {
				switch r.URL.Path {
				case "/challenge":
					if r.Method != http.MethodPost || r.Header.Get("OAuth-Client-Attestation") != "" || r.Header.Get("DPoP") != "" {
						t.Fatal("invalid challenge request")
					}
					challenges++
					w.Header().Set("DPoP-Nonce", "challenge-dpop")
					w.WriteHeader(http.StatusCreated)
					x.write(w, map[string]any{"attestation_challenge": "initial"})
					return true
				case "/token":
					sends++
					proof := verifyClientAttestation(t, r, x.server.URL)
					jtis = append(jtis, proof["jti"])
					if err := r.ParseForm(); err != nil {
						t.Fatal(err)
					}
					if firstForm == "" {
						firstForm = r.PostForm.Encode()
					} else if firstForm != r.PostForm.Encode() {
						t.Fatal("retry changed request identity")
					}
					// ParseForm consumes the body; restore it for the fixture's server.
					r.Body = io.NopCloser(strings.NewReader(r.PostForm.Encode()))
					want := "fresh"
					if sends == 1 {
						want = "initial"
					}
					if proof["challenge"] != want {
						t.Fatalf("challenge=%v want=%s", proof, want)
					}
					if sends <= 1 || repeated {
						w.Header().Set(attestationChallengeHeader, "fresh")
						w.WriteHeader(400)
						x.write(w, map[string]any{"error": "use_attestation_challenge"})
						return true
					}
				}
				return false
			})
			f, err := x.receive()
			if err != nil {
				t.Fatal(err)
			}
			err = f.RequestToken(t.Context(), "")
			if (err == nil) == repeated || challenges != 1 || sends != 2+boolInt(!repeated) {
				t.Fatalf("err=%v challenges=%d sends=%d", err, challenges, sends)
			}
			for i, jti := range jtis {
				for _, other := range jtis[:i] {
					if jti == other {
						t.Fatal("retry reused PoP")
					}
				}
			}
		})
	}
}

func TestFixedWalletAttesterAndCheckpoint(t *testing.T) {
	x := newAuthorizationFixture(t)
	enableWalletAttestation(t, x.issuanceFixture)
	refs, err := x.keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
	if err != nil {
		t.Fatal(err)
	}
	token, id := walletJWT(t, refs[0].Public, x.server.URL, nil)
	fixed := FixedWalletAttester{JWT: token, ClientID: id, AuthorizationServer: x.server.URL}
	options := x.client.options
	options.WalletAttester = fixed
	options.ClientInstanceKey = &refs[0]
	options.ClientID = ""
	client, err := NewWithIssuances(x.client.issuances, options)
	if err != nil {
		t.Fatal(err)
	}
	x.client = client
	refs[0] = key.Ref{}
	x.authorization["pushed_authorization_request_endpoint"] = x.par.URL + "/par"
	sent := 0
	interceptAttestationRequests(x.issuanceFixture, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/par" || r.URL.Path == "/token" {
			verifyClientAttestation(t, r, x.server.URL)
			sent++
		}
		return false
	})
	f := x.receiveAuthorization()
	location, err := f.BeginAuthorization(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("client_id") != id || x.parForms[0].Get("client_id") != id {
		t.Fatalf("attestation client ID not used in PAR: %s %v", location, x.parForms)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := x.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.ReceiveAuthorizationResponse(t.Context(), x.callback(restored)); err != nil {
		t.Fatal(err)
	}
	if sent != 2 || x.tokenForms[0].Get("client_id") != id {
		t.Fatalf("checkpoint lost authentication: %d %v", sent, x.tokenForms)
	}
	if _, _, err := fixed.Attest(t.Context(), refs[0].Public, "https://other.example"); err == nil {
		t.Fatal("fixed JWT reused for another server")
	}
	if _, _, err := fixed.Attest(t.Context(), publicFixtureKey(t), x.server.URL); err == nil {
		t.Fatal("fixed JWT used with another key")
	}
	var rec checkpointV7
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	baseline, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.client.Restore(baseline); err != nil {
		t.Fatal("valid counterpart", err)
	}
	rec.Authorization.Issuer = "https://other.example"

	raw, err = json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.client.Restore(raw); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "wallet attestation server mismatch") {
		t.Fatalf("restored attestation for a different audience: %v", err)
	}
}

type protectedStore struct{ key.AllocatingStore }

func (s protectedStore) Allocate(ctx context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	spec.Protection = key.Protection{}
	return s.AllocatingStore.Allocate(ctx, id, spec)
}

func (s protectedStore) Generate(ctx context.Context, spec key.Spec) ([]key.Ref, error) {
	spec.Protection = key.Protection{}
	return s.AllocatingStore.Generate(ctx, spec)
}

func TestKeyAttestationAlgorithmAndExpiry(t *testing.T) {
	for _, proofType := range []string{"jwt", "attestation"} {
		for _, tc := range []struct {
			name                 string
			algorithms           []string
			missingExpiry, valid bool
		}{
			{name: "attester algorithm", algorithms: []string{"ES256", "EdDSA"}, valid: true},
			{name: "bound-key algorithm only", algorithms: []string{"ES256"}},
			{name: "missing expiry", algorithms: []string{"ES256", "EdDSA"}, missingExpiry: true},
		} {
			t.Run(proofType+"/"+tc.name, func(t *testing.T) {
				x := newIssuanceFixture(t)
				x.client.options.KeyAttester = keyAttester(t, func(_ *KeyAttestationRequest, claims map[string]any) {
					if tc.missingExpiry {
						delete(claims, "exp")
					}
				})
				fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["proof_types_supported"] = map[string]any{proofType: map[string]any{"proof_signing_alg_values_supported": tc.algorithms, "key_attestations_required": map[string]any{}}}
				f := x.authorized()
				err := f.RequestCredentials(t.Context())
				valid := tc.valid || proofType == "attestation" && tc.missingExpiry
				if (err == nil) != valid || x.credentialCalls != boolInt(valid) {
					t.Fatalf("valid=%t err=%v sends=%d", valid, err, x.credentialCalls)
				}
			})
		}
	}
}

func TestKeyAttestationNonceRetry(t *testing.T) {
	x := newIssuanceFixture(t)
	x.invalidNonces = 1
	calls := 0
	x.client.options.KeyAttester = keyAttester(t, func(r *KeyAttestationRequest, _ map[string]any) {
		calls++
		if r.Nonce != fmt.Sprintf("nonce-%d", calls) {
			t.Fatalf("nonce not renewed: %v", r)
		}
	})
	fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["proof_types_supported"] = map[string]any{"attestation": map[string]any{"proof_signing_alg_values_supported": []string{"EdDSA"}}}
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(x.keys.specs) != 1 || x.stored() != 1 {
		t.Fatalf("nonce retry changed keys or reused attestation: calls=%d keys=%d", calls, len(x.keys.specs))
	}
}

func TestAttesterErrorsKeepCause(t *testing.T) {
	cause := errors.New("attester unavailable")
	t.Run("wallet", func(t *testing.T) {
		x := newIssuanceFixture(t)
		enableWalletAttestation(t, x)
		x.client.options.WalletAttester = walletAttestFunc(func(context.Context, key.PublicKey, string) (string, string, error) { return "", "", cause })
		f, err := x.receive()
		if err != nil {
			t.Fatal(err)
		}
		if err := f.RequestToken(t.Context(), ""); !errors.Is(err, cause) || len(x.tokenForms) != 0 {
			t.Fatalf("cause lost or request sent: %v", err)
		}
		refs := x.keys.specs
		if len(refs) != 1 || refs[0].Use != key.UseClientInstance {
			t.Fatalf("wrong key use: %v", refs)
		}
	})
	t.Run("key", func(t *testing.T) {
		x := newIssuanceFixture(t)
		x.client.options.KeyAttester = keyAttestFunc(func(context.Context, KeyAttestationRequest) (string, error) { return "", cause })
		fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["proof_types_supported"] = map[string]any{"attestation": map[string]any{"proof_signing_alg_values_supported": []string{"EdDSA"}}}
		f := x.authorized()
		if err := f.RequestCredentials(t.Context()); !errors.Is(err, cause) || x.credentialCalls != 0 {
			t.Fatalf("cause lost or credential sent: %v", err)
		}
	})
}

func TestWalletAttestationRetryOrder(t *testing.T) {
	for _, sequence := range [][]string{{"use_dpop_nonce", "use_attestation_challenge"}, {"use_attestation_challenge", "use_dpop_nonce"}, {"use_dpop_nonce", "use_dpop_nonce"}, {"use_attestation_challenge", "use_attestation_challenge"}, {"unknown"}} {
		t.Run(strings.Join(sequence, "/"), func(t *testing.T) {
			x := newIssuanceFixture(t)
			enableWalletAttestation(t, x)
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"] = "DPoP"
			sends := 0
			interceptAttestationRequests(x, func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/token" {
					return false
				}
				sends++
				verifyClientAttestation(t, r, x.server.URL)
				x.verifyDPoP(r, false)
				if sends > len(sequence) {
					x.write(w, x.token)
					return true
				}
				code := sequence[sends-1]
				if code == "unknown" {
					w.WriteHeader(503)
					x.write(w, map[string]any{"error": "temporarily_unavailable"})
					return true
				}
				w.Header().Set("DPoP-Nonce", fmt.Sprintf("dpop-%d", sends))
				w.Header().Set(attestationChallengeHeader, fmt.Sprintf("challenge-%d", sends))
				w.WriteHeader(400)
				x.write(w, map[string]any{"error": code})
				return true
			})
			f, err := x.receive()
			if err != nil {
				t.Fatal(err)
			}
			err = f.RequestToken(t.Context(), "")
			valid := len(sequence) == 2 && sequence[0] != sequence[1]
			if (err == nil) != valid || sends != len(sequence)+boolInt(valid) {
				t.Fatalf("err=%v sends=%d sequence=%v", err, sends, sequence)
			}
			if !valid {
				previous := sends
				if err := f.RequestToken(t.Context(), ""); !errors.Is(err, ErrState) || sends != previous {
					t.Fatalf("ambiguous/refused token request replayed: %v", err)
				}
			}
		})
	}
}

func TestWalletAttestationExpiry(t *testing.T) {
	for _, afterToken := range []bool{false, true} {
		t.Run(fmt.Sprintf("afterToken=%t", afterToken), func(t *testing.T) {
			x := newAuthorizationFixture(t)
			enableWalletAttestation(t, x.issuanceFixture)
			x.authorization["token_endpoint_auth_methods_supported"] = []string{"none", clientAttestationMethod}
			now := fixture.Now
			x.client.options.Now = func() time.Time { return now }
			calls := 0
			renewalErr := errors.New("attester unavailable")
			x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, p key.PublicKey, as string) (string, string, error) {
				calls++
				if calls == 2 {
					return "", "", renewalErr
				}
				jwt, id := walletJWT(t, p, as, func(c map[string]any) { c["iat"] = now.Unix(); c["exp"] = now.Add(time.Hour).Unix() })
				return jwt, id, nil
			})
			f := x.receiveAuthorization()
			if _, err := f.BeginAuthorization(t.Context()); err != nil {
				t.Fatal(err)
			}
			expiredKey := f.attestation.Instance
			if afterToken {
				if err := f.ReceiveAuthorizationResponse(t.Context(), x.callback(f)); err != nil {
					t.Fatal(err)
				}
			}
			now = now.Add(2 * time.Hour)
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			options := x.client.options
			options.RequireClientAuthentication = false
			client, err := NewWithIssuances(x.client.issuances, options)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := client.Restore(raw)
			if err != nil {
				t.Fatal(err)
			}
			if afterToken {
				if err := restored.RequestCredentials(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := restored.ReceiveAuthorizationResponse(t.Context(), x.callback(restored)); !errors.Is(err, renewalErr) || len(x.tokenForms) != 0 {
					t.Fatalf("failed renewal: %v, token requests %d", err, len(x.tokenForms))
				}
				if err := restored.ReceiveAuthorizationResponse(t.Context(), x.callback(restored)); err != nil {
					t.Fatal(err)
				}
				if calls != 3 {
					t.Fatalf("expired attestation not renewed: %d", calls)
				}
				if !sameClientInstanceKey(expiredKey, restored.attestation.Instance) {
					t.Fatal("renewed attestation replaced the saved instance key")
				}
			}
		})
	}
}

func TestConfiguredWalletAttestationRenewalAcrossFlows(t *testing.T) {
	x := newAuthorizationFixture(t)
	enableWalletAttestation(t, x.issuanceFixture)
	ctx := t.Context()
	now := fixture.Now
	x.client.options.Now = func() time.Time { return now }
	store := &privateStore{AllocatingStore: x.keys.AllocatingStore}
	x.client.options.Keys = store
	refs, err := store.Generate(ctx, key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
	if err != nil {
		t.Fatal(err)
	}
	x.client.options.ClientInstanceKey = &refs[0]
	identity := "wallet-A"
	attestations := 0
	x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, p key.PublicKey, as string) (string, string, error) {
		attestations++
		jwt, _ := walletJWT(t, p, as, func(c map[string]any) {
			c["sub"], c["iat"] = identity, now.Unix()
			c["exp"] = jsontext.Value(fmt.Sprintf("%d.5", now.Add(time.Hour).Unix()))
		})
		return jwt, identity, nil
	})
	f := x.receiveAuthorization()
	if _, err := f.BeginAuthorization(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := x.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	old := *saved.attestation
	now = now.Add(time.Hour + 500*time.Millisecond)
	identity = "wallet-B"
	if err := saved.ReceiveAuthorizationResponse(ctx, x.callback(saved)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("renewal changed the saved client ID: %v", err)
	}
	peer := x.receiveAuthorization()
	if _, err := peer.BeginAuthorization(ctx); !errors.Is(err, ErrMalformed) {
		t.Fatalf("another flow adopted the rejected identity: %v", err)
	}
	if saved.attestation.JWT != old.JWT || peer.attestation != nil || attestations != 3 || len(x.tokenForms) != 0 {
		t.Fatal("failed renewal changed flow state or reached the token endpoint")
	}
	if len(store.deleted) != 0 {
		t.Fatalf("renewal retired keys: %v", store.deleted)
	}
	if _, err := x.keys.Sign(ctx, old.Instance.ID, old.Instance.Algorithm, []byte("probe")); err != nil {
		t.Fatalf("failed renewal retired the saved key: %v", err)
	}
	identity = old.ClientID
	if _, err := peer.BeginAuthorization(ctx); err != nil {
		t.Fatal(err)
	}
	if attestations != 4 || peer.attestation.JWT == old.JWT || !sameClientInstanceKey(peer.attestation.Instance, old.Instance) {
		t.Fatal("corrected renewal did not replace the expired attestation")
	}
	// The cache now holds a different, also-expired JWT from the checkpoint.
	now = now.Add(time.Hour)
	if err := saved.ReceiveAuthorizationResponse(ctx, x.callback(saved)); err != nil {
		t.Fatal(err)
	}
	if attestations != 5 || len(x.tokenForms) != 1 || x.tokenForms[0].Get("client_id") != old.ClientID {
		t.Fatalf("saved flow lost the original identity on retry: %d attestations, forms %v", attestations, x.tokenForms)
	}
}

func TestRestoredWalletAttestationKeepsItsKeyWithDifferentCachedInstance(t *testing.T) {
	x := newAuthorizationFixture(t)
	enableWalletAttestation(t, x.issuanceFixture)
	ctx := t.Context()
	now := fixture.Now
	x.client.options.Now = func() time.Time { return now }
	x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, public key.PublicKey, server string) (string, string, error) {
		id, err := public.Thumbprint()
		if err != nil {
			return "", "", err
		}
		jwt, _ := walletJWT(t, public, server, func(claims map[string]any) {
			claims["sub"] = id
			claims["iat"], claims["exp"] = now.Unix(), now.Add(time.Minute).Unix()
		})
		return jwt, id, nil
	})
	first := x.receiveAuthorization()
	if _, err := first.BeginAuthorization(ctx); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := first.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	bound := first.attestation.Instance
	now = now.Add(time.Minute)
	x.client, err = NewWithIssuances(x.client.issuances, x.client.options)
	if err != nil {
		t.Fatal(err)
	}
	peer := x.receiveAuthorization()
	if _, err := peer.BeginAuthorization(ctx); err != nil {
		t.Fatal(err)
	}
	peerKey := peer.attestation.Instance
	if peerKey.ID == bound.ID {
		t.Fatal("expected the new client to have a different cached key")
	}
	restored, err := x.client.Restore(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.ReceiveAuthorizationResponse(ctx, x.callback(restored)); err != nil {
		t.Fatal(err)
	}
	if !sameClientInstanceKey(restored.attestation.Instance, bound) {
		t.Fatal("restored flow used the other instance's cached key")
	}
	if restored.attestation.ClientID != first.attestation.ClientID || restored.attestation.ClientID == peer.attestation.ClientID {
		t.Fatal("restored flow did not preserve its own client ID")
	}
	if _, err := x.keys.Sign(ctx, peerKey.ID, peerKey.Algorithm, []byte("probe")); err != nil {
		t.Fatalf("renewal deleted the other flow's key: %v", err)
	}
}

func TestClientAttestationSigningDefersGrantKeyCleanup(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	f, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.validateClientAuthentication(ctx); err != nil {
		t.Fatal(err)
	}
	instance := f.attestation.Instance
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := x.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	record := credential.Record{
		Schema: credential.RecordSchema, Raw: []byte("key custody test"), Dataset: "key-custody",
		Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}},
	}
	version, err := x.repo.Add(ctx, []credential.Record{record}, wallet.GrantWrite{
		ID: "key-custody", ClientInstanceKeyID: instance.ID, KeyFlow: f.id, Value: []byte("opaque"),
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	signing, finish := make(chan struct{}), make(chan struct{})
	releaseFirst := sync.OnceFunc(func() { close(finish) })
	defer releaseFirst()
	var calls atomic.Int32
	rawKeys := x.keys.AllocatingStore
	x.keys.AllocatingStore = storeBeforeClientSignature{AllocatingStore: rawKeys, hook: func(ctx context.Context) error {
		if calls.Add(1) == 1 {
			close(signing)
			select {
			case <-finish:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if err := x.repo.DeleteGrant(ctx, record.Dataset, version); err != nil {
			return err
		}
		if err := keycleanup.Reconcile(ctx, x.repo, nil, x.keys); err == nil {
			return errors.New("cleanup during signature did not observe a busy reservation")
		} else if !errors.Is(err, wallet.ErrConflict) {
			return fmt.Errorf("cleanup during signature: %w", err)
		}
		return nil
	}}
	sign := func(flow *Flow) error {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, flow.authorization.TokenEndpoint, nil)
		if err != nil {
			return err
		}
		if err := flow.signClientAttestation(ctx, request); err != nil {
			return err
		}
		if request.Header.Get("OAuth-Client-Attestation-PoP") == "" {
			return errors.New("missing client attestation proof")
		}
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- sign(f) }()
	select {
	case <-signing:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := sign(peer); err != nil {
		t.Fatalf("concurrent signature failed: %v", err)
	}
	if err := keycleanup.Reconcile(ctx, x.repo, nil, x.keys); !errors.Is(err, wallet.ErrConflict) {
		t.Fatalf("first signature did not retain the reservation: %v", err)
	}
	releaseFirst()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := keycleanup.Reconcile(ctx, x.repo, nil, x.keys); err != nil {
		t.Fatal(err)
	}
	if _, err := rawKeys.Sign(ctx, instance.ID, instance.Algorithm, []byte("retirement probe")); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("key remains usable after cleanup: %v", err)
	}
}

func TestClientAttestationSigningDoesNotReserveHostKey(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	ctx := t.Context()
	refs, err := x.keys.Generate(ctx, key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
	if err != nil {
		t.Fatal(err)
	}
	x.client.options.ClientInstanceKey = &refs[0]
	f, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.validateClientAuthentication(ctx); err != nil {
		t.Fatal(err)
	}
	release, err := x.repo.ReserveKeyCleanup(ctx, refs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.authorization.TokenEndpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.signClientAttestation(ctx, request); err != nil || request.Header.Get("OAuth-Client-Attestation-PoP") == "" {
		t.Fatalf("signing with the host key: %v", err)
	}
}

func TestRestoreWalletAttestationPorts(t *testing.T) {
	x := newAuthorizationFixture(t)
	enableWalletAttestation(t, x.issuanceFixture)
	x.authorization["token_endpoint_auth_methods_supported"] = []string{"none", clientAttestationMethod}
	f := x.receiveAuthorization()
	if _, err := f.BeginAuthorization(t.Context()); err != nil {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	options := x.client.options
	options.RequireClientAuthentication = false
	options.Keys = nil
	options.WalletAttester = nil
	client, err := NewWithIssuances(grantKeyStoreOverride{x.client.issuances, nil}, options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Restore(raw); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("restore without a signing store: %v", err)
	}

	now := fixture.Now
	options.Now = func() time.Time { return now }
	options.Keys = x.keys
	options.RequireClientAuthentication = true
	client, err = NewWithIssuances(x.client.issuances, options)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	interceptAttestationRequests(x.issuanceFixture, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/token" {
			verifyClientAttestation(t, r, x.server.URL)
		}
		return false
	})
	if err := restored.ReceiveAuthorizationResponse(t.Context(), x.callback(restored)); err != nil {
		t.Fatalf("sign with the valid saved attestation: %v", err)
	}
	expired, err := client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, clock := range []time.Time{fixture.Now.Add(2 * time.Hour), fixture.Now} {
		now = clock
		if err := expired.ReceiveAuthorizationResponse(t.Context(), x.callback(expired)); !errors.Is(err, wallet.ErrConfig) || len(x.tokenForms) != 1 {
			t.Fatalf("expired attestation without a wallet attester: %v, token requests %d", err, len(x.tokenForms))
		}
	}
}

func TestAttestationRequirementsBeforeToken(t *testing.T) {
	x := newIssuanceFixture(t)
	fixture.As[map[string]any](fixture.As[map[string]any](fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["proof_types_supported"])["jwt"])["key_attestations_required"] = map[string]any{}
	f, err := x.receive()
	if err == nil {
		err = f.RequestToken(t.Context(), "")
	}
	if err == nil || len(x.tokenForms) != 0 {
		t.Fatalf("missing attester spent grant: err=%v tokens=%d", err, len(x.tokenForms))
	}
}

func TestAttestationChallengeRefusal(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	x.authorization["challenge_endpoint"] = x.server.URL + "/challenge"
	interceptAttestationRequests(x, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/challenge" {
			return false
		}
		w.WriteHeader(400)
		x.write(w, map[string]any{"error": "invalid_client"})
		return true
	})
	f, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	err = f.RequestToken(t.Context(), "")
	if !errors.Is(err, ErrRefused) || f.stage != ended || len(x.tokenForms) != 0 {
		t.Fatalf("err=%v stage=%d tokens=%d", err, f.stage, len(x.tokenForms))
	}
}

func TestWalletAttestationServersDoNotBlockEachOther(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	f, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	other, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	other.authorization.Issuer = x.server.URL + "/other"
	entered := make(chan struct{})
	release := make(chan struct{})
	var group sync.WaitGroup
	group.Add(2)
	defer func() { close(release); group.Wait() }()
	x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, p key.PublicKey, as string) (string, string, error) {
		if as == x.server.URL {
			close(entered)
			<-release
		}
		jwt, id := walletJWT(t, p, as, nil)
		return jwt, id, nil
	})
	done := make(chan error, 2)
	go func() { defer group.Done(); done <- f.validateClientAuthentication(t.Context()) }()
	<-entered
	go func() { defer group.Done(); done <- other.validateClientAuthentication(t.Context()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("one AS held the global cache mutex during its attester call")
	}
}

func TestClientAttestationFractionalTimesThroughTokenRequest(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, public key.PublicKey, server string) (string, string, error) {
		jwt, id := walletJWT(t, public, server, func(claims map[string]any) {
			claims["iat"] = jsontext.Value(fmt.Sprintf("%d.5", fixture.Now.Unix()-1))
			claims["exp"] = jsontext.Value(fmt.Sprintf("%d.5", fixture.Now.Unix()+60))
		})
		return jwt, id, nil
	})
	sent := 0
	interceptAttestationRequests(x, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/token" && r.Header.Get("OAuth-Client-Attestation") != "" {
			sent++
		}
		return false
	})
	flow, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	if err := flow.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if sent != 1 {
		t.Fatalf("token requests with client attestation = %d, want 1", sent)
	}
}

func TestAttestationTimeClaims(t *testing.T) {
	const client = "oauth-client-attestation+jwt"
	const keyType = "key-attestation+jwt"
	second := fixture.Now.Unix()
	half := jsontext.Value(fmt.Sprintf("%d.5", second))
	after := jsontext.Value(fmt.Sprintf("%d.5000000001", second))
	before := jsontext.Value(fmt.Sprintf("%d.4999999999", second))
	at := fixture.Now.Add(500 * time.Millisecond)
	for _, tc := range []struct {
		name      string
		typ       string
		issued    any
		expires   any
		notBefore any
		want      error
	}{
		{name: "client dates on inclusive boundary", typ: client, issued: half, expires: after, notBefore: half},
		{name: "client expired at boundary", typ: client, issued: before, expires: half, want: wire.ErrAttestationExpired},
		{name: "client issued after boundary", typ: client, issued: after, expires: second + 1, want: ErrMalformed},
		{name: "client not yet valid", typ: client, issued: before, expires: second + 1, notBefore: after, want: ErrMalformed},
		{name: "expired client with malformed not-before", typ: client, issued: before, expires: half, notBefore: jsontext.Value("null"), want: ErrMalformed},
		{name: "missing client expiry", typ: client, issued: half, want: ErrMalformed},
		{name: "explicit null client expiry", typ: client, issued: half, expires: jsontext.Value("null"), want: ErrMalformed},
		{name: "key attestation optional expiry", typ: keyType, issued: second},
		{name: "key attestation fractional issued time", typ: keyType, issued: half, want: ErrMalformed},
		{name: "key attestation fractional expiry", typ: keyType, issued: second, expires: after, want: ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{"iat": tc.issued}
			if tc.expires != nil {
				claims["exp"] = tc.expires
			}
			if tc.notBefore != nil {
				claims["nbf"] = tc.notBefore
			}
			_, _, err := wire.ParseAttestation(signedAttestation(t, tc.typ, claims), tc.typ, at)
			if !errors.Is(err, tc.want) || (errors.Is(tc.want, ErrMalformed) && errors.Is(err, wire.ErrAttestationExpired)) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestAttestationExpiryProperty(t *testing.T) {
	rapid.Check(t, func(check *rapid.T) {
		const typ = "oauth-client-attestation+jwt"
		fraction := time.Duration(rapid.IntRange(0, int(time.Second)-1).Draw(check, "expiry nanoseconds"))
		offset := time.Duration(rapid.IntRange(-2, 2).Draw(check, "check offset from expiry"))
		expiry := fixture.Now.Add(fraction)
		claims := map[string]any{
			"iat": fixture.Now.Add(-time.Minute).Unix(),
			"exp": jsontext.Value(fmt.Sprintf("%d.%09d", expiry.Unix(), expiry.Nanosecond())),
		}
		_, _, err := wire.ParseAttestation(signedAttestation(t, typ, claims), typ, expiry.Add(offset))
		if offset < 0 && err != nil || offset >= 0 && !errors.Is(err, wire.ErrAttestationExpired) {
			check.Fatalf("error at %v relative to expiry: %v", offset, err)
		}
	})
}

func TestPendingAuthorizationSurvivesRetirementOfAnotherGrant(t *testing.T) {
	x := newAuthorizationFixture(t)
	enableWalletAttestation(t, x.issuanceFixture)
	x.authorization["grant_types_supported"] = []string{authorizationCode}
	ctx := t.Context()
	x.client.options.Keys = nil
	first := x.receiveAuthorization()
	if _, err := first.BeginAuthorization(ctx); err != nil {
		t.Fatal(err)
	}
	instance := first.attestation.Instance
	record := credential.Record{
		Schema: credential.RecordSchema, Raw: []byte("first-flow-credential"), Dataset: "first-flow",
		Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}},
	}
	version, err := x.repo.Add(ctx, []credential.Record{record}, wallet.GrantWrite{
		ID: "first-flow", ClientInstanceKeyID: instance.ID, KeyFlow: first.id, Value: []byte("opaque"),
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	next := x.receiveAuthorization()
	if _, err := next.BeginAuthorization(ctx); err != nil {
		t.Fatal(err)
	}
	saved, err := next.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewWithIssuances(x.client.issuances, x.client.options)
	if err != nil {
		t.Fatal(err)
	}
	next, err = restarted.Restore(saved)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.repo.DeleteGrant(ctx, record.Dataset, version); err != nil {
		t.Fatal(err)
	}
	if err := keycleanup.Reconcile(ctx, x.repo, nil, x.keys); err != nil {
		t.Fatal(err)
	}
	if err := next.ReceiveAuthorizationResponse(ctx, x.callback(next)); err != nil {
		t.Fatalf("retirement of a different grant broke the pending authorization: %v", err)
	}
}

func TestUnusedClientInstanceDeletionRetriesAfterRestore(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		t.Run(fmt.Sprintf("refuse=%t", refuse), func(t *testing.T) {
			x := newIssuanceFixture(t)
			enableWalletAttestation(t, x)
			f := x.authorized()
			instance := f.attestation.Instance
			x.useGrantKeyStore(grantKeyDeletionFailure{AllocatingStore: x.keys.AllocatingStore})
			if refuse {
				x.refusal = "invalid_credential_request"
			}
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
				t.Fatalf("expected a key deletion failure, got %v", err)
			}
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			x.useGrantKeyStore(x.keys)
			f, err = x.client.Restore(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := x.keys.Sign(t.Context(), instance.ID, instance.Algorithm, []byte("probe")); !errors.Is(err, key.ErrInvalidated) {
				t.Fatalf("unused client instance key remains available: %v", err)
			}
		})
	}
}

func TestRestoredLegacyGeneratedClientInstanceUsesOriginalStore(t *testing.T) {
	x := newAuthorizationFixture(t)
	enableWalletAttestation(t, x.issuanceFixture)
	f := x.receiveAuthorization()
	if _, err := f.BeginAuthorization(t.Context()); err != nil {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	var saved checkpointV6
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	saved.Version = 5
	saved.Attestation.WalletManaged = false
	raw, err = json.Marshal(saved.checkpointV5, json.FormatNilSliceAsNull(true), json.FormatNilMapAsNull(true))
	if err != nil {
		t.Fatal(err)
	}
	x.client.options.Keys = x.keys
	x.useGrantKeyStore(struct{ key.SigningStore }{&soft.Store{}})
	f, err = x.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.ReceiveAuthorizationResponse(t.Context(), x.callback(f)); err != nil {
		t.Fatalf("legacy checkpoint lost access to its original signer: %v", err)
	}
}

func TestRefreshRetainsAttestedInstanceKeyAcrossExpiry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		host, dpop bool
	}{{name: "managed"}, {name: "managed with DPoP", dpop: true}, {name: "host key with DPoP", host: true, dpop: true}} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			enableWalletAttestation(t, x)
			x.authorization["grant_types_supported"] = []string{preAuthorizedCode, refreshToken}
			x.token["refresh_token"] = "instance-bound-refresh"
			if tc.host {
				host := &soft.Store{}
				x.client.options.Keys = host
				refs, err := host.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
				if err != nil {
					t.Fatal(err)
				}
				x.client.options.ClientInstanceKey = &refs[0]
			}
			if tc.dpop {
				x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
				x.token["token_type"] = "DPoP"
			}
			now := fixture.Now
			x.client.options.Now = func() time.Time { return now }
			x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, public key.PublicKey, server string) (string, string, error) {
				jwt, id := walletJWT(t, public, server, func(c map[string]any) {
					c["iat"], c["exp"] = now.Unix(), now.Add(time.Minute).Unix()
				})
				return jwt, id, nil
			})
			var boundThumbprint string
			var bindingRejected bool
			interceptAttestationRequests(x, func(w http.ResponseWriter, request *http.Request) bool {
				if request.URL.Path != "/token" {
					return false
				}
				message, _, err := wire.ParseAttestation(request.Header.Get("OAuth-Client-Attestation"), "oauth-client-attestation+jwt", now)
				if err != nil {
					t.Fatal(err)
				}
				payload, err := message.Verify(fixture.Key(t, jose.EdDSA).Public())
				if err != nil {
					t.Fatal(err)
				}
				var claims wire.AttestationClaims
				if err := json.Unmarshal(payload, &claims); err != nil {
					t.Fatal(err)
				}
				public, err := key.ParsePublicKey(claims.Confirmation.JWK)
				if err != nil {
					t.Fatal(err)
				}
				signer, err := public.CryptoKey()
				if err != nil {
					t.Fatal(err)
				}
				proof, err := jws.Parse(request.Header.Get("OAuth-Client-Attestation-PoP"), jws.Algorithms())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := proof.Verify(signer); err != nil {
					t.Fatalf("client instance proof does not use the attested key: %v", err)
				}
				thumbprint, err := public.Thumbprint()
				if err != nil {
					t.Fatal(err)
				}
				if boundThumbprint == "" {
					boundThumbprint = thumbprint
					return false
				}
				if thumbprint != boundThumbprint {
					bindingRejected = true
					w.WriteHeader(http.StatusBadRequest)
					if _, err := io.WriteString(w, `{"error":"invalid_grant"}`); err != nil {
						t.Fatal(err)
					}
					return true
				}
				return false
			})
			first := x.authorized()
			if err := first.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			dataset := first.issuance.Dataset(first.targets[0].Identifier)
			original, ok, err := x.repo.LookupGrant(t.Context(), dataset)
			if err != nil || !ok {
				t.Fatalf("saved grant: %v", err)
			}
			instance := first.attestation.Instance
			if tc.host && original.ClientInstanceKeyID != "" || !tc.host && original.ClientInstanceKeyID != instance.ID {
				t.Fatal("saved grant has wrong client key ownership")
			}
			if tc.dpop && (original.KeyID == "" || original.KeyID == instance.ID) {
				t.Fatal("saved grant lost its independent DPoP key")
			}
			now = now.Add(time.Minute)
			restarted, err := NewWithIssuances(x.client.issuances, x.client.options)
			if err != nil {
				t.Fatal(err)
			}
			refreshed, err := restarted.BeginRefresh(t.Context(), dataset)
			if err != nil || bindingRejected {
				_, exists, lookupErr := x.repo.LookupGrant(t.Context(), dataset)
				t.Fatalf("refresh failed after attestation expiry: %v; binding rejected = %v, saved grant present = %v, lookup error = %v", err, bindingRejected, exists, lookupErr)
			}

			checkpoint, err := refreshed.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			refreshed, err = restarted.Restore(checkpoint)
			if err != nil {
				t.Fatal(err)
			}
			if err := refreshed.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			current, ok, err := x.repo.LookupGrant(t.Context(), dataset)
			if err != nil || !ok || current.ClientInstanceKeyID != original.ClientInstanceKeyID || current.KeyID != original.KeyID {
				t.Fatalf("refresh changed the grant references: %v", err)
			}
			if err := x.repo.DeleteGrant(t.Context(), dataset, current.Version); err != nil {
				t.Fatal(err)
			}
			if err := keycleanup.Reconcile(t.Context(), x.repo, nil, x.keys); err != nil {
				t.Fatal(err)
			}
			signer := x.client.attestationKeys(first.attestation)
			_, err = signer.Sign(t.Context(), instance.ID, instance.Algorithm, []byte("ownership probe"))
			if tc.host && err != nil || !tc.host && !errors.Is(err, key.ErrInvalidated) {
				t.Fatalf("last-grant deletion handled the client instance key incorrectly: %v", err)
			}
		})
	}
}

func TestRefreshWithUnknownOriginalInstanceDoesNotSendToken(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	refs, err := x.keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
	if err != nil {
		t.Fatal(err)
	}
	x.client.options.ClientInstanceKey = &refs[0]
	x.authorization["grant_types_supported"] = []string{preAuthorizedCode, refreshToken}
	x.token["refresh_token"] = "legacy-refresh"
	first := x.authorized()
	if err := first.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	dataset := first.issuance.Dataset(first.targets[0].Identifier)
	original, ok, err := x.repo.LookupGrant(t.Context(), dataset)
	if err != nil || !ok {
		t.Fatalf("load grant: %v", err)
	}
	legacy, err := decodeRefreshGrant(original.Value)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Version, legacy.ClientInstance = refreshGrantVersion, nil
	raw, err := json.Marshal(legacy, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	version, err := x.repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: original.ID, Expect: original.Version, ExpectDatasets: original.Datasets, Value: raw})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.client.BeginRefresh(t.Context(), dataset); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("expected a missing original client key error: %v", err)
	}
	current, ok, err := x.repo.LookupGrant(t.Context(), dataset)
	if err != nil || !ok || current.Version != version || len(x.tokenForms) != 1 {
		t.Fatalf("unbound refresh changed or used the saved grant: %#v, %v", current, err)
	}
}

func TestAttestedRefreshGrantKeyOwnershipProperty(t *testing.T) {
	store := &soft.Store{}
	refs, err := store.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseClientInstance})
	if err != nil {
		t.Fatal(err)
	}
	rapid.Check(t, func(check *rapid.T) {
		instance, dpop := refs[0], refs[1]
		instance.ID = "instance:" + rapid.String().Draw(check, "instance handle")
		dpop.ID = "dpop:" + rapid.String().Draw(check, "DPoP handle")
		managed := rapid.Bool().Draw(check, "Wallet-managed instance")
		withDPoP := rapid.Bool().Draw(check, "independent DPoP proof")
		payload := refreshGrant{
			Version: boundRefreshGrantVersion, AuthorizationServer: "https://issuer.example",
			Token: "refresh", RequestContext: &tokenRequestContext{Known: true},
			Targets:        []credentialTarget{{ConfigurationID: "degree"}},
			Client:         &refreshClient{Method: clientAttestationMethod, ClientID: "wallet"},
			ClientInstance: &refreshInstance{Key: instance, WalletManaged: managed},
		}
		var stored wallet.Grant
		if managed {
			stored.ClientInstanceKeyID = instance.ID
		}
		if withDPoP {
			payload.DPoP, payload.DPoPAlgorithms = &dpop, []string{"ES256"}
			stored.KeyID = dpop.ID
		}
		raw, err := json.Marshal(payload, json.Deterministic(true))
		if err != nil {
			check.Fatal(err)
		}
		decoded, err := decodeRefreshGrant(raw)
		if err != nil || !decoded.matchesRepositoryKeys(stored) || !sameClientInstanceKey(decoded.ClientInstance.Key, instance) {
			check.Fatalf("round trip lost key binding: %v", err)
		}
		decoded.ClientInstance.WalletManaged = !managed
		if decoded.matchesRepositoryKeys(stored) {
			check.Fatal("changing key ownership left the grant valid")
		}
		decoded.ClientInstance.WalletManaged = managed
		stored.KeyID = "wrong:" + dpop.ID
		if decoded.matchesRepositoryKeys(stored) {
			check.Fatal("changing DPoP evidence left the grant valid")
		}
	})
}

func TestClientInstanceKeySurvivesPartialBatchAfterLostAddReply(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	x.client.options.BatchSize = 2
	x.token["refresh_token"] = "refresh"
	repo := &terminalReplyRepository{Repository: x.repo, loseAdd: true, cause: errors.New("lost")}
	x.walletOptions.Repository = repo
	w, err := wallet.New(x.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	replaceIssuances(x.client, w.Issuances())
	f := x.authorized()
	instance := f.attestation.Instance
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, repo.cause) {
		t.Fatal("loss", err)
	}
	prior := f.issuance.Record()
	if len(prior.Issued) != 2 {
		t.Fatal("unexpected batch size", len(prior.Issued))
	}
	row, err := x.repo.Get(t.Context(), prior.Issued[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	ds := row.Dataset
	if err := x.repo.Delete(t.Context(), prior.Issued[0].ID, row.AddedVersion); err != nil {
		t.Fatal(err)
	}
	f = restoreTerminalFlow(t, f)
	retried := f.RequestCredentials(t.Context())
	if !errors.Is(retried, wallet.ErrConflict) {
		t.Fatalf("expected the partial batch retry to conflict: %v", retried)
	}
	g, ok, err := x.repo.LookupGrant(t.Context(), ds)
	if err != nil || !ok || g.ClientInstanceKeyID != instance.ID {
		t.Fatal("remaining grant", ok, err)
	}
	if _, err = x.keys.Sign(t.Context(), instance.ID, instance.Algorithm, []byte("probe")); err != nil {
		t.Fatalf("live grant points to unusable client key after retry, retry=%v sign=%v", retried, err)
	}
}

func TestRefreshChallengeRefusalKeepsGrant(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	x.authorization["grant_types_supported"] = []string{preAuthorizedCode, refreshToken}
	x.token["refresh_token"] = "refresh"
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	ds := f.issuance.Dataset(f.targets[0].Identifier)
	instance := f.attestation.Instance
	x.authorization["challenge_endpoint"] = x.server.URL + "/challenge"
	interceptAttestationRequests(x, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/challenge" {
			return false
		}
		w.WriteHeader(http.StatusBadRequest)
		x.write(w, map[string]any{"error": "invalid_grant"})
		return true
	})
	restart, err := NewWithIssuances(x.client.issuances, x.client.options)
	if err != nil {
		t.Fatal(err)
	}
	_, err = restart.BeginRefresh(t.Context(), ds)
	if !errors.Is(err, ErrRefused) || len(x.tokenForms) != 1 {
		t.Fatalf("challenge should stop before refresh POST: forms=%d, err=%v", len(x.tokenForms), err)
	}
	_, ok, readErr := x.repo.LookupGrant(t.Context(), ds)
	_, signErr := x.keys.Sign(t.Context(), instance.ID, instance.Algorithm, []byte("probe"))
	if !ok || readErr != nil || signErr != nil {
		t.Fatalf("challenge destroyed live authority, token requests total=%d grant=%v lookup=%v sign=%v refresh=%v", len(x.tokenForms), ok, readErr, signErr, err)
	}
}

func TestClientInstanceKeySurvivesFailedJoinWithOtherGrant(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	x.client.options.BatchSize = 2
	x.token["refresh_token"] = "refresh"
	repo := &terminalReplyRepository{Repository: x.repo, loseAdd: true, cause: errors.New("lost")}
	x.walletOptions.Repository = repo
	w, err := wallet.New(x.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	replaceIssuances(x.client, w.Issuances())
	f := x.authorized()
	instance := f.attestation.Instance
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, repo.cause) {
		t.Fatal("loss", err)
	}
	prior := f.issuance.Record()
	if len(prior.Issued) != 2 {
		t.Fatal("unexpected batch size", len(prior.Issued))
	}
	row, err := x.repo.Get(t.Context(), prior.Issued[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	other := row
	other.Version, other.AddedVersion = 0, 0
	other.Raw = []byte("other issuance")
	other.Dataset, other.BoundKey = "sibling-dataset", "sibling-holder"
	orig, _, err := x.repo.LookupGrant(t.Context(), row.Dataset)
	if err != nil {
		t.Fatal(err)
	}
	_, err = x.repo.Add(t.Context(), []credential.Record{other}, wallet.GrantWrite{ID: "sibling-grant", Value: orig.Value, ClientInstanceKeyID: instance.ID}, "")
	if err != nil {
		t.Fatal("join", err)
	}
	ds := other.Dataset
	if err := x.repo.DeleteGrant(t.Context(), row.Dataset, orig.Version); err != nil {
		t.Fatal("detach", err)
	}
	if err := x.repo.Delete(t.Context(), prior.Issued[0].ID, row.AddedVersion); err != nil {
		t.Fatal(err)
	}
	f = restoreTerminalFlow(t, f)
	retried := f.RequestCredentials(t.Context())
	g, ok, err := x.repo.LookupGrant(t.Context(), ds)
	if err != nil || !ok || g.ClientInstanceKeyID != instance.ID {
		t.Fatal("remaining grant", ok, err)
	}
	if _, err = x.keys.Sign(t.Context(), instance.ID, instance.Algorithm, []byte("probe")); err != nil {
		t.Fatalf("live grant points to unusable client key after retry, retry=%v sign=%v", retried, err)
	}
}

func TestWalletAttesterSameIssuerReentryReturns(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured bool
		reject     bool
	}{
		{name: "distinct generated instances"},
		{name: "rejected generated instance is deleted", reject: true},
		{name: "identical statement preserves challenge", configured: true},
		{name: "configured instance keeps winning identity", configured: true, reject: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			enableWalletAttestation(t, x)
			store := &privateStore{AllocatingStore: x.keys.AllocatingStore}
			x.keys.AllocatingStore = store
			if tc.configured {
				refs, err := x.keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
				if err != nil {
					t.Fatal(err)
				}
				x.client.options.ClientInstanceKey = &refs[0]
			}
			x.authorization["challenge_endpoint"] = x.server.URL + "/challenge"
			challenges := 0
			interceptAttestationRequests(x, func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/challenge" {
					return false
				}
				challenges++
				x.write(w, map[string]any{"attestation_challenge": "nested"})
				return true
			})
			first, err := x.receive()
			if err != nil {
				t.Fatal(err)
			}
			second, err := x.receive()
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			x.client.options.WalletAttester = walletAttestFunc(func(ctx context.Context, public key.PublicKey, server string) (string, string, error) {
				calls++
				if calls == 1 {
					if err := second.RequestToken(ctx, ""); err != nil {
						return "", "", err
					}
					if tc.reject {
						id := "other-client"
						jwt, _ := walletJWT(t, public, server, func(claims map[string]any) {
							claims["sub"] = id
							if !tc.configured {
								claims["aud"] = "https://other.example"
							}
						})
						return jwt, id, nil
					}
					if tc.configured {
						return second.attestation.JWT, second.attestation.ClientID, nil
					}
				}
				jwt, id := walletJWT(t, public, server, nil)
				return jwt, id, nil
			})
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- first.RequestToken(ctx, "") }()
			select {
			case err := <-result:
				if tc.reject && !errors.Is(err, ErrMalformed) || !tc.reject && err != nil {
					t.Fatalf("outer token request: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("same-server Flow blocked synchronous WalletAttester reentry")
			}
			if calls != 2 || second.attestation == nil || second.clientID != "wallet:"+x.server.URL {
				t.Fatalf("nested Flow did not complete with its own identity, calls=%d", calls)
			}
			wantRequests := 1
			if !tc.reject {
				wantRequests++
				if sameClientInstanceKey(first.attestation.Instance, second.attestation.Instance) != tc.configured {
					t.Fatal("unexpected instance key assignment")
				}
			}
			wantChallenges := 1
			if !tc.configured && !tc.reject {
				wantChallenges++
			}
			if challenges != wantChallenges || len(x.tokenForms) != wantRequests {
				t.Fatalf("challenges=%d, token requests=%d", challenges, len(x.tokenForms))
			}
			if tc.reject && first.attestation != nil {
				t.Fatal("rejected response changed the outer Flow")
			}
			// A rejected attestation keeps its generated key allocated for the
			// Flow's retry; the Flow's end releases it.
			if len(store.deleted) != 0 {
				t.Fatalf("deleted a key before the Flow ended: %v", store.deleted)
			}
			if requested := slices.Contains(first.requestedKeys, key.UseClientInstance); requested != (tc.reject && !tc.configured) {
				t.Fatalf("requested client instance key = %t", requested)
			}
			if tc.reject && !tc.configured {
				if err := first.abandonRequestedKeys(t.Context()); err != nil || len(store.deleted) != 1 || len(first.requestedKeys) != 0 {
					t.Fatalf("abandon rejected key: %v, deleted %v", err, store.deleted)
				}
			}
			live := second.attestation.Instance
			if _, err := x.keys.Sign(ctx, live.ID, live.Algorithm, []byte("probe")); err != nil {
				t.Fatalf("nested Flow's key is unusable: %v", err)
			}
		})
	}
}

func TestReplacedWalletAttestationRemainsBoundToItsServer(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	refs, err := x.keys.Generate(ctx, key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
	if err != nil {
		t.Fatal(err)
	}
	x.client.options.ClientInstanceKey = &refs[0]
	outer, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	inner, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	otherServer := x.server.URL + "/other"
	x.metadata["authorization_servers"] = []string{otherServer}
	interceptAttestationRequests(x, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/.well-known/oauth-authorization-server/other" {
			return false
		}
		x.write(w, map[string]any{
			"issuer":                                otherServer,
			"token_endpoint":                        otherServer + "/token",
			"grant_types_supported":                 []string{preAuthorizedCode},
			"token_endpoint_auth_methods_supported": []string{clientAttestationMethod},
		})
		return true
	})
	other, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	entered := false
	x.client.options.WalletAttester = walletAttestFunc(func(ctx context.Context, public key.PublicKey, server string) (string, string, error) {
		if server == otherServer {
			return inner.attestation.JWT, inner.attestation.ClientID, nil
		}
		if !entered {
			entered = true
			if err := inner.RequestToken(ctx, ""); err != nil {
				return "", "", err
			}
			jwt, id := walletJWT(t, public, server, func(claims map[string]any) { claims["jti"] = "outer" })
			return jwt, id, nil
		}
		jwt, id := walletJWT(t, public, server, nil)
		return jwt, id, nil
	})
	done := make(chan error, 1)
	go func() { done <- outer.RequestToken(ctx, "") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("nested token request did not return")
	}
	if outer.attestation.JWT == inner.attestation.JWT {
		t.Fatal("expected two distinct live statements")
	}
	if err := other.RequestToken(ctx, ""); !errors.Is(err, ErrMalformed) || other.attestation != nil {
		t.Fatalf("another server adopted the replaced statement: %v", err)
	}
}

func TestConfiguredIdentitySurvivesRestoredAttestationRenewal(t *testing.T) {
	x := newAuthorizationFixture(t)
	enableWalletAttestation(t, x.issuanceFixture)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	now := fixture.Now
	x.client.options.Now = func() time.Time { return now }
	saved := x.receiveAuthorization()
	if _, err := saved.BeginAuthorization(ctx); err != nil {
		t.Fatal(err)
	}
	cp, err := saved.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	opts := x.client.options
	opts.ClientInstanceKey = &saved.attestation.Instance
	opts.WalletAttester = nil
	x.client, err = NewWithIssuances(x.client.issuances, opts)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := x.client.Restore(cp)
	if err != nil {
		t.Fatal(err)
	}
	outer, inner := x.receiveAuthorization(), x.receiveAuthorization()
	calls := 0
	x.client.options.WalletAttester = walletAttestFunc(func(ctx context.Context, public key.PublicKey, server string) (string, string, error) {
		calls++
		id := "first-configured-client"
		switch calls {
		case 1:
			if _, err := inner.BeginAuthorization(ctx); err != nil {
				return "", "", err
			}
			if err := restored.ReceiveAuthorizationResponse(ctx, x.callback(restored)); err != nil {
				return "", "", err
			}
			id = "second-configured-client"
		case 3:
			id = saved.attestation.ClientID
		}
		jwt, _ := walletJWT(t, public, server, func(claims map[string]any) {
			claims["sub"], claims["iat"], claims["exp"] = id, now.Unix(), now.Add(time.Hour).Unix()
		})
		return jwt, id, nil
	})
	done := make(chan error, 1)
	go func() {
		_, err := outer.BeginAuthorization(ctx)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("outer response changed the configured client ID: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("nested authorization did not return")
	}
	if calls != 3 || inner.attestation == nil || inner.attestation.ClientID != "first-configured-client" ||
		restored.attestation.ClientID != saved.attestation.ClientID || restored.attestation.JWT == saved.attestation.JWT {
		t.Fatal("configured and restored Flows did not retain their own client identities")
	}
}

func TestRestoredWalletAttestationClaimsServerBeforeTokenRequest(t *testing.T) {
	for _, restoreFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("restore-first=%t", restoreFirst), func(t *testing.T) {
			x := newAuthorizationFixture(t)
			enableWalletAttestation(t, x.issuanceFixture)
			ctx := t.Context()
			refs, err := x.keys.Generate(ctx, key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
			if err != nil {
				t.Fatal(err)
			}
			x.client.options.ClientInstanceKey = &refs[0]
			x.authorization["pushed_authorization_request_endpoint"] = x.par.URL + "/par"
			x.authorization["challenge_endpoint"] = x.server.URL + "/challenge"
			otherServer := x.server.URL + "/other"
			challenges := 0
			var sentChallenges []any
			interceptAttestationRequests(x.issuanceFixture, func(w http.ResponseWriter, r *http.Request) bool {
				switch r.URL.Path {
				case "/challenge":
					challenges++
					x.write(w, map[string]any{"attestation_challenge": "saved"})
					return true
				case "/.well-known/oauth-authorization-server/other":
					x.write(w, map[string]any{
						"issuer":                                otherServer,
						"token_endpoint":                        x.server.URL + "/token",
						"challenge_endpoint":                    x.server.URL + "/challenge",
						"grant_types_supported":                 []string{preAuthorizedCode},
						"token_endpoint_auth_methods_supported": []string{clientAttestationMethod},
					})
					return true
				case "/token":
					if err := r.ParseForm(); err != nil {
						t.Fatal(err)
					}
					server := otherServer
					if r.Form.Get("grant_type") == authorizationCode {
						server = x.server.URL
					}
					claims := verifyClientAttestation(t, r, server)
					sentChallenges = append(sentChallenges, claims["challenge"])
					w.Header().Set(attestationChallengeHeader, "registered")
					x.write(w, x.token)
					return true
				}
				return false
			})
			saved := x.receiveAuthorization()
			if _, err := saved.BeginAuthorization(ctx); err != nil {
				t.Fatal(err)
			}
			checkpoint, err := saved.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			if saved.attestation.Challenge != "saved" || challenges != 1 {
				t.Fatal("checkpoint fixture did not obtain the original challenge")
			}
			opts := x.client.options
			opts.WalletAttester = walletAttestFunc(func(context.Context, key.PublicKey, string) (string, string, error) {
				return saved.attestation.JWT, saved.attestation.ClientID, nil
			})
			x.client, err = NewWithIssuances(x.client.issuances, opts)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := x.client.Restore(checkpoint)
			if err != nil {
				t.Fatal(err)
			}
			x.metadata["authorization_servers"] = []string{otherServer}
			other, err := x.receive()
			if err != nil {
				t.Fatal(err)
			}
			useRestored := func(f *Flow) error { return f.ReceiveAuthorizationResponse(ctx, x.callback(f)) }
			if restoreFirst {
				if err := useRestored(restored); err != nil {
					t.Fatal(err)
				}
				if err := other.RequestToken(ctx, ""); !errors.Is(err, ErrMalformed) {
					t.Fatalf("fresh Flow reused the restored statement: %v", err)
				}
				if challenges != 1 || !reflect.DeepEqual(sentChallenges, []any{"saved"}) {
					t.Fatalf("unexpected network requests, challenges=%d proofs=%v", challenges, sentChallenges)
				}
				peer, err := x.client.Restore(checkpoint)
				if err != nil {
					t.Fatal(err)
				}
				if err := useRestored(peer); err != nil {
					t.Fatal(err)
				}
				if challenges != 1 || !reflect.DeepEqual(sentChallenges, []any{"saved", "registered"}) {
					t.Fatalf("restored Flow did not use the registered challenge: %v", sentChallenges)
				}
			} else {
				if err := other.RequestToken(ctx, ""); err != nil {
					t.Fatal(err)
				}
				if err := useRestored(restored); !errors.Is(err, ErrMalformed) {
					t.Fatalf("restored Flow reused the freshly acquired statement: %v", err)
				}
				if challenges != 2 || !reflect.DeepEqual(sentChallenges, []any{"saved"}) {
					t.Fatalf("unexpected network requests, challenges=%d proofs=%v", challenges, sentChallenges)
				}
			}
		})
	}
}

func TestClockRollbackNeverSendsExpiredCachedJWT(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	ctx := t.Context()
	refs, err := x.keys.Generate(ctx, key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
	if err != nil {
		t.Fatal(err)
	}
	x.client.options.ClientInstanceKey = &refs[0]
	now := fixture.Now
	x.client.options.Now = func() time.Time { return now }
	calls := 0
	x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, public key.PublicKey, server string) (string, string, error) {
		calls++
		jwt, id := walletJWT(t, public, server, func(claims map[string]any) {
			claims["iat"] = now.Unix()
			claims["exp"] = now.Add(time.Hour).Unix()
			if calls == 3 {
				claims["exp"] = now.Add(3 * time.Hour).Unix()
			}
		})
		return jwt, id, nil
	})
	otherServer := x.server.URL + "/other"
	var sent []string
	interceptAttestationRequests(x, func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server/other":
			x.write(w, map[string]any{
				"issuer":                                otherServer,
				"token_endpoint":                        x.server.URL + "/token",
				"grant_types_supported":                 []string{preAuthorizedCode},
				"token_endpoint_auth_methods_supported": []string{clientAttestationMethod},
			})
			return true
		case "/token":
			sent = append(sent, r.Header.Get("OAuth-Client-Attestation"))
		}
		return false
	})

	first := x.authorized()
	x.metadata["authorization_servers"] = []string{otherServer}
	now = fixture.Now.Add(2 * time.Hour)
	x.authorized()
	delete(x.metadata, "authorization_servers")
	now = fixture.Now
	next := x.authorized()
	if len(sent) != 3 || sent[2] == sent[0] || calls != 3 {
		t.Fatalf("after rollback the stale statement was not replaced, sends=%d attester calls=%d", len(sent), calls)
	}
	if next.clientID != first.clientID || !sameClientInstanceKey(next.attestation.Instance, first.attestation.Instance) {
		t.Fatal("renewal changed the configured instance or client ID")
	}
}

func TestFailedRenewalStillObservesAttestationExpiry(t *testing.T) {
	x := newIssuanceFixture(t)
	enableWalletAttestation(t, x)
	ctx := t.Context()
	refs, err := x.keys.Generate(ctx, key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
	if err != nil {
		t.Fatal(err)
	}
	x.client.options.ClientInstanceKey = &refs[0]
	now := fixture.Now
	x.client.options.Now = func() time.Time { return now }
	calls := 0
	unavailable := errors.New("attester unavailable")
	x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, public key.PublicKey, server string) (string, string, error) {
		calls++
		if calls == 2 {
			return "", "", unavailable
		}
		jwt, id := walletJWT(t, public, server, func(claims map[string]any) {
			if calls == 3 {
				claims["exp"] = now.Add(3 * time.Hour).Unix()
			}
		})
		return jwt, id, nil
	})
	var sent []string
	interceptAttestationRequests(x, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/token" {
			sent = append(sent, r.Header.Get("OAuth-Client-Attestation"))
		}
		return false
	})
	first := x.authorized()
	now = fixture.Now.Add(2 * time.Hour)
	failed, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	if err := failed.RequestToken(ctx, ""); !errors.Is(err, unavailable) {
		t.Fatalf("expected failed attestation renewal, got %v", err)
	}
	now = fixture.Now
	next := x.authorized()
	if len(sent) != 2 || sent[1] == sent[0] || calls != 3 {
		t.Fatalf("failed renewal allowed stale JWT reuse, sends=%d attester calls=%d", len(sent), calls)
	}
	if next.clientID != first.clientID || !sameClientInstanceKey(next.attestation.Instance, first.attestation.Instance) {
		t.Fatal("renewal changed the configured instance or client ID")
	}
}

func TestWalletAttestationExpiringDuringSigningIsNotSent(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(fmt.Sprintf("rollback=%t", rollback), func(t *testing.T) {
			x := newIssuanceFixture(t)
			enableWalletAttestation(t, x)
			now := fixture.Now
			x.client.options.Now = func() time.Time { return now }
			x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, public key.PublicKey, server string) (string, string, error) {
				jwt, id := walletJWT(t, public, server, func(claims map[string]any) {
					claims["iat"], claims["exp"] = now.Unix(), now.Add(time.Hour).Unix()
				})
				return jwt, id, nil
			})
			expiredAt := fixture.Now.Add(2 * time.Hour)
			onFirstSignature := sync.OnceFunc(func() {
				now = expiredAt
				if rollback {
					now = fixture.Now
				}
			})
			x.keys.AllocatingStore = storeBeforeClientSignature{AllocatingStore: x.keys.AllocatingStore, hook: func(context.Context) error {
				onFirstSignature()
				return nil
			}}
			ctx := t.Context()
			f, err := x.receive()
			if err != nil {
				t.Fatal(err)
			}
			if rollback {
				newToken := x.client.options.NewToken
				advance := sync.OnceFunc(func() { now = expiredAt })
				x.client.options.NewToken = func() string {
					advance()
					return newToken()
				}
			}
			var sent []string
			interceptAttestationRequests(x, func(_ http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path == "/token" {
					sent = append(sent, r.Header.Get("OAuth-Client-Attestation"))
				}
				return false
			})
			if err := f.RequestToken(ctx, ""); !errors.Is(err, wire.ErrAttestationExpired) || len(sent) != 0 {
				t.Fatalf("expected pre-dispatch expiry, got %v with %d HTTP requests", err, len(sent))
			}
			expired := *f.attestation
			now = expiredAt
			if err := f.RequestToken(ctx, ""); err != nil {
				t.Fatalf("unsent token request could not be retried: %v", err)
			}
			if len(sent) != 1 || sent[0] == expired.JWT || !sameClientInstanceKey(f.attestation.Instance, expired.Instance) {
				t.Fatal("retry did not send a renewed attestation on the original key")
			}
		})
	}
}
