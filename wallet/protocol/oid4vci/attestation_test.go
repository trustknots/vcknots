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
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
)

type keyAttestFunc func(context.Context, KeyAttestationRequest) (string, error)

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
	signer := fixture.KeyAttester{Key: fixture.As[ed25519.PrivateKey](fixture.Key(t, jose.EdDSA))}
	return keyAttestFunc(func(_ context.Context, r KeyAttestationRequest) (string, error) {
		claims := map[string]any{"iat": fixture.Now.Unix(), "exp": fixture.Now.Add(time.Hour).Unix(), "nonce": r.Nonce, "aud": r.Audience, "key_storage": r.Required.Storage, "user_authentication": r.Required.UserAuthentication}
		if mutate != nil {
			mutate(&r, claims)
		}
		return signer.Sign(r.Keys, claims)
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
	base := x.client.http.Transport
	x.client.http.Transport = attestationRoundTripFunc(func(r *http.Request) (*http.Response, error) {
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
	var claims attestationClaims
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
	x.keys.Store = protectedStore{x.keys.Store}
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
			x.keys.Store = protectedStore{x.keys.Store}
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
	var claims attestationClaims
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
	client, err := NewWithIssuances(x.client.issuances, x.client.http, options)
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
	var rec checkpointV4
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

type protectedStore struct{ key.Store }

func (s protectedStore) Generate(ctx context.Context, spec key.Spec) ([]key.Ref, error) {
	spec.Protection = key.Protection{}
	return s.Store.Generate(ctx, spec)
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
			now := fixture.Now
			x.client.options.Now = func() time.Time { return now }
			calls := 0
			x.client.options.WalletAttester = walletAttestFunc(func(_ context.Context, p key.PublicKey, as string) (string, string, error) {
				calls++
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
			restored, err := x.client.Restore(raw)
			if err != nil {
				t.Fatal(err)
			}
			if afterToken {
				if err := restored.RequestCredentials(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := restored.ReceiveAuthorizationResponse(t.Context(), x.callback(restored)); err != nil {
					t.Fatal(err)
				}
				if calls != 2 {
					t.Fatalf("expired attestation not renewed: %d", calls)
				}
				if _, err := x.keys.Sign(t.Context(), expiredKey.ID, expiredKey.Algorithm, []byte("deleted-key probe")); !errors.Is(err, key.ErrInvalidated) {
					t.Fatalf("expired instance key retained: %v", err)
				}
			}
		})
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
