package oid4vci

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"
	"github.com/trustknots/vcknots/wallet/trust/resolve/jwtvcissuer"
)

type verifierBridge struct {
	mu     sync.Mutex
	input  *jsonv1.Encoder
	output *jsonv1.Decoder
}

func startVerifierBridge(t *testing.T, required bool) *verifierBridge {
	t.Helper()
	if testing.Short() {
		t.Skip("short mode skips the external Node/TypeScript bridge")
	}
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, artifact := range []string{"issuer+verifier/lib/index.js", "server/core/lib/routes/authz.js", "server/core/lib/routes/issue.js"} {
		if _, err := os.Stat(filepath.Join(root, artifact)); err != nil {
			if required {
				t.Fatal("actual issuer acceptance requires this checkout's TS build:", err)
			}
			t.Skip("actual TS bridge requires pnpm install --frozen-lockfile and pnpm --filter @trustknots/server-core... build")
		}
	}
	if _, err := exec.LookPath("node"); err != nil {
		if required {
			t.Fatal("actual issuer acceptance requires Node:", err)
		}
		t.Skip("actual TS bridge requires Node")
	}
	cmd := exec.Command("node", "--import", "tsx", "wallet/protocol/oid4vci/testdata/server_verifier_bridge.mts")
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Logf("actual bridge pid=%d argv=%q cwd=%s", cmd.Process.Pid, cmd.Args, cmd.Dir)
	t.Cleanup(func() {
		if err := in.Close(); err != nil {
			t.Error(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Errorf("TS bridge exit: %v, stderr: %s", err, stderr.String())
		}
	})
	return &verifierBridge{input: jsonv1.NewEncoder(in), output: jsonv1.NewDecoder(out)}
}

func (b *verifierBridge) invoke(t *testing.T, request any) map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.input.Encode(request); err != nil {
		t.Fatal(err)
	}
	var reply map[string]any
	if err := b.output.Decode(&reply); err != nil {
		t.Fatal("TS bridge JSONL", err)
	}
	if err, ok := reply["bridgeError"]; ok {
		t.Fatal("TS bridge error", err)
	}
	return reply
}

func (b *verifierBridge) request(t *testing.T, r *http.Request) *http.Response {
	t.Helper()
	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
	}
	headers := map[string]string{}
	for name := range r.Header {
		headers[name] = r.Header.Get(name)
	}
	reply := b.invoke(t, map[string]any{"op": "request", "url": r.URL.String(), "method": r.Method, "headers": headers, "body": string(body)})
	h := http.Header{}
	for k, v := range fixture.As[map[string]any](reply["headers"]) {
		h.Set(k, fixture.As[string](v))
	}
	return &http.Response{StatusCode: int(fixture.As[float64](reply["status"])), Header: h, Body: io.NopCloser(strings.NewReader(fixture.As[string](reply["body"]))), Request: r}
}

// The TS router proves registered token authentication; the local issuer uses real sdjwtvc admission.
// Refresh, authorization code and PAR have separate Go protocol fixtures because this TS server lacks those routes.
func TestPrivateKeyJWTActualServerAndSDJWTVCAdmission(t *testing.T) {
	x := newIssuanceFixture(t)
	bridge := startVerifierBridge(t, false)
	initialized := bridge.invoke(t, map[string]any{"op": "init", "baseURL": x.server.URL})
	if initialized["distinctStores"] != true {
		t.Fatal("nonce and JTI stores were aliased")
	}
	t.Log("actual router package:", initialized["resolution"])
	bridge.invoke(t, map[string]any{"op": "seed", "code": "one-use"})
	raw, err := os.ReadFile("../../examples/config/client-private.sample.jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	var jwks struct{ Keys []jsonv1.RawMessage }
	if err := jsonv1.Unmarshal(raw, &jwks); err != nil || len(jwks.Keys) != 1 {
		t.Fatal("sample key fixture", err)
	}
	store := &soft.Store{}
	ref, err := store.Import(jwks.Keys[0])
	if err != nil {
		t.Fatal(err)
	}
	cfg := PrivateKeyJWTConfig{AuthorizationServer: x.server.URL, Key: ref, KeyID: "client-key-1", Audience: "https://authz.example.com"}
	config := fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])
	config["format"] = "dc+sd-jwt"
	opts := x.walletOptions
	opts.Keys = store
	metadataFetcher, err := sdjwtvc.NewHTTPTypeMetadata(x.client.options.HTTPClient)
	if err != nil {
		t.Fatal(err)
	}
	format, err := sdjwtvc.New(sdjwtvc.Options{TypeMetadata: metadataFetcher, Policy: sdjwtvc.MetadataPolicyRequired})
	if err != nil {
		t.Fatal(err)
	}
	opts.Formats = []wallet.Format{format}
	opts.CredentialPolicy.Formats = []string{"dc+sd-jwt"}
	w, err := wallet.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	var tokenForms []url.Values
	var dpopClaims []map[string]any
	base := x.client.options.HTTPClient.Transport
	hc := *x.client.options.HTTPClient
	hc.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/.well-known/oauth-authorization-server" || r.URL.Path == "/token" {
			if r.URL.Path == "/token" {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					return nil, err
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				form, err := url.ParseQuery(string(body))
				if err != nil {
					return nil, err
				}
				tokenForms = append(tokenForms, form)
				proof, err := jws.Parse(r.Header.Get("DPoP"), []jose.SignatureAlgorithm{jose.ES256})
				if err != nil {
					return nil, err
				}
				var claims map[string]any
				if err := json.Unmarshal(proof.UnverifiedPayload(), &claims); err != nil {
					return nil, err
				}
				dpopClaims = append(dpopClaims, claims)
			}
			return bridge.request(t, r), nil
		}
		return base.RoundTrip(r)
	})
	x.client, err = New(w, Options{HTTPClient: &hc, Keys: store, ClientID: "test-client-id", PrivateKeyJWT: &cfg, RequireClientAuthentication: true, DPoP: DPoPPolicyRequired, DPoPAlgorithm: key.AlgorithmES256, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	corruptCredential := false
	baseHandler := x.server.Config.Handler
	x.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/type" {
			w.Header().Set("Content-Type", "application/json")
			x.write(w, map[string]any{"vct": x.server.URL + "/type"})
			return
		}
		if r.URL.Path != "/credential" {
			baseHandler.ServeHTTP(w, r)
			return
		}
		var request struct {
			Proofs struct {
				JWT []string `json:"jwt"`
			} `json:"proofs"`
		}
		if err := json.UnmarshalRead(r.Body, &request); err != nil || len(request.Proofs.JWT) != 1 {
			t.Error("holder proof missing", err)
			return
		}
		public, _, claims := x.verifyProof(request.Proofs.JWT[0])
		if claims["iss"] != "test-client-id" {
			t.Error("proof client identity changed")
		}
		payload := map[string]any{"iss": "https://issuer.example", "vct": x.server.URL + "/type", "name": "Alice", "cnf": map[string]any{"jwk": jsontext.Value(public.JWK())}}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Error(err)
			return
		}
		compact, err := jws.Sign(jose.EdDSA, map[string]any{"kid": "issuer", "typ": "dc+sd-jwt"}, raw, func(message []byte) ([]byte, error) {
			return ed25519.Sign(fixture.As[ed25519.PrivateKey](fixture.Key(t, jose.EdDSA)), message), nil
		})
		if err != nil {
			t.Error(err)
			return
		}
		if corruptCredential {
			parts := strings.Split(compact, ".")
			signature, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Error(err)
				return
			}
			signature[0] ^= 1
			parts[2] = base64.RawURLEncoding.EncodeToString(signature)
			compact = strings.Join(parts, ".")
		}
		w.Header().Set("Content-Type", "application/json")
		x.write(w, map[string]any{"credentials": []any{map[string]any{"credential": compact + "~"}}})
	})
	f, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	f = privateRoundtrip(t, x.client, f)
	if err := f.RequestToken(t.Context(), ""); err != nil {
		t.Fatal("real registered token exchange", err)
	}
	if f.token.Type != "DPoP" || len(tokenForms) != 2 || len(dpopClaims) != 2 || tokenForms[0].Get("client_assertion") == tokenForms[1].Get("client_assertion") || dpopClaims[0]["jti"] == dpopClaims[1]["jti"] {
		t.Fatal("real nonce retry did not refresh both proofs")
	}
	stats := bridge.invoke(t, map[string]any{"op": "stats"})
	if stats["codeAttempts"] != float64(1) || stats["redeemed"] != float64(1) {
		t.Fatal("code redeemed on challenged attempt")
	}
	redemption := fixture.As[[]any](stats["redemptionAtResponse"])
	if redemption[len(redemption)-2] != float64(0) {
		t.Fatal("first attempt redeemed code")
	}
	assertions := fixture.As[[]any](stats["assertionJtis"])
	if len(assertions) != 2 || assertions[0] == assertions[1] || assertions[0] == dpopClaims[0]["jti"] || assertions[1] == dpopClaims[1]["jti"] {
		t.Fatal("assertion and DPoP JTIs not independent")
	}
	f = privateRoundtrip(t, x.client, f)
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal("real SD-JWT VC admission", err)
	}
	records, err := x.repo.List(t.Context())
	if err != nil || len(records) != 1 || records[0].Format != "dc+sd-jwt" {
		t.Fatal("verified credential not persisted", err)
	}
	for _, name := range []string{"audience", "kid", "algorithm", "signature", "registration", "replay", "missing assertion", "missing DPoP"} {
		t.Run(name, func(t *testing.T) {
			assertion := tokenForms[0].Get("client_assertion")
			form := url.Values{"grant_type": {preAuthorizedCode}, "pre-authorized_code": {"one-use"}, "client_id": {"test-client-id"}, "client_assertion_type": {clientAssertionType}}
			if name != "replay" && name != "missing assertion" {
				claims := map[string]any{"iss": "test-client-id", "sub": "test-client-id", "aud": cfg.Audience, "iat": time.Now().Unix(), "exp": time.Now().Unix() + 60, "jti": fmt.Sprintf("negative-%s", name)}
				header := map[string]any{"kid": cfg.KeyID, "typ": "JWT"}
				signing := ref
				switch name {
				case "audience":
					claims["aud"] = "https://wrong.example"
				case "kid":
					header["kid"] = "unknown-key"
				case "algorithm", "signature":
					alg := key.AlgorithmES256
					if name == "algorithm" {
						alg = key.AlgorithmES384
					}
					keys, err := store.Generate(t.Context(), key.Spec{Algorithm: alg, Use: key.UseClientInstance, Count: 1})
					if err != nil {
						t.Fatal(err)
					}
					signing = keys[0]
				case "registration":
					form.Set("client_id", "unregistered")
					claims["iss"] = "unregistered"
					claims["sub"] = "unregistered"
				}
				assertion, err = x.client.signJWT(t.Context(), signing, header, claims)
				if err != nil {
					t.Fatal(err)
				}
			}
			if name != "missing assertion" {
				form.Set("client_assertion", assertion)
			}
			req, err := http.NewRequestWithContext(t.Context(), "POST", x.server.URL+"/token", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response := bridge.request(t, req)
			defer func() {
				if err := response.Body.Close(); err != nil {
					t.Error(err)
				}
			}()
			var body struct {
				Error       string `json:"error"`
				Description string `json:"error_description"`
			}
			if err := json.UnmarshalRead(response.Body, &body); err != nil {
				t.Fatal(err)
			}
			wantError := "invalid_client"
			if name == "missing DPoP" {
				wantError = "invalid_request"
			}
			expected := map[string]string{"audience": "registered client_assertion_audience", "kid": "public key was not found", "algorithm": "alg is not supported", "signature": "verification failed", "registration": "client was not found", "replay": "jti has already been used", "missing assertion": "client_assertion is required", "missing DPoP": "DPoP proof JWT is required"}
			if response.StatusCode != 400 || body.Error != wantError || !strings.Contains(body.Description, expected[name]) {
				t.Fatalf("actual verifier accepted %s: status=%d error=%s", name, response.StatusCode, body.Error)
			}
			current := bridge.invoke(t, map[string]any{"op": "stats"})
			if current["codeAttempts"] != float64(1) {
				t.Fatal("invalid client reached code redemption")
			}
		})
	}
	bridge.invoke(t, map[string]any{"op": "seed", "code": "one-use"})
	corruptCredential = true
	refused, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	if err := refused.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if err := refused.RequestCredentials(t.Context()); !errors.Is(err, jws.ErrSignature) {
		t.Fatal("invalid SD-JWT VC signature was not refused", err)
	}
	after, err := x.repo.List(t.Context())
	if err != nil || len(after) != 1 || !bytes.Equal(after[0].Raw, records[0].Raw) {
		t.Fatal("invalid credential reached persistence", err)
	}
}

// Every row has fresh real authz, nonce and issuer state; rejected proofs cannot hide behind spent codes.
func TestDIDKeyActualIssuerBoundStorage(t *testing.T) {
	for _, mode := range []string{"success", "signature", "wrong key", "audience", "nonce", "alternate holder"} {
		t.Run(mode, func(t *testing.T) {
			bridge := startVerifierBridge(t, true)
			store := &soft.Store{}
			repository := mem.New()
			var flow *Flow
			var issued []byte
			var proofID, proofThumb string
			var issuerMetadataFetches, credentialRequests, credentialSuccesses int
			var lastCode string
			var client *Client
			server, httpClient := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.URL.Scheme, r.URL.Host = "https", r.Host
				if r.URL.Path == "/.well-known/jwt-vc-issuer" {
					issuerMetadataFetches++
				}
				if r.URL.Path == "/credentials" {
					credentialRequests++
					var body map[string]any
					if err := jsonv1.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
						w.WriteHeader(500)
						return
					}
					proofs := fixture.As[[]any](fixture.As[map[string]any](body["proofs"])["jwt"])
					if len(proofs) != 1 {
						t.Error("expected one holder proof")
						w.WriteHeader(500)
						return
					}
					compact := fixture.As[string](proofs[0])
					message, err := jws.Parse(compact, []jose.SignatureAlgorithm{jose.ES256})
					if err != nil {
						t.Error(err)
						w.WriteHeader(500)
						return
					}
					proofID = message.Header.KeyID
					if !strings.HasPrefix(proofID, "did:key:") || message.Header.JSONWebKey != nil || len(message.X5C()) != 0 {
						t.Error("observed proof wire is not an exclusive did:key reference")
					}
					ref := flow.issuance.BoundKeys()[0]
					proofThumb, err = ref.Public.Thumbprint()
					if err != nil {
						t.Error(err)
						w.WriteHeader(500)
						return
					}
					switch mode {
					case "signature":
						parts := strings.Split(compact, ".")
						sig, err := base64.RawURLEncoding.DecodeString(parts[2])
						if err != nil {
							t.Error(err)
							return
						}
						sig[0] ^= 1
						parts[2] = base64.RawURLEncoding.EncodeToString(sig)
						compact = strings.Join(parts, ".")
					case "wrong key", "audience", "nonce":
						var claims map[string]any
						if err := jsonv1.Unmarshal(message.UnverifiedPayload(), &claims); err != nil {
							t.Error(err)
							return
						}
						header := map[string]any{"typ": "openid4vci-proof+jwt", "kid": proofID}
						if mode == "audience" {
							claims["aud"] = "https://wrong-issuer.example"
						}
						if mode == "nonce" {
							claims["nonce"] = "never-issued"
						}
						if mode == "wrong key" {
							other, err := (&soft.Store{}).Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding})
							if err != nil {
								t.Error(err)
								return
							}
							header["kid"], err = didKeyID(other[0])
							if err != nil {
								t.Error(err)
								return
							}
						}
						compact, err = client.signJWT(t.Context(), ref, header, claims)
						if err != nil {
							t.Error(err)
							return
						}
					}
					proofs[0] = compact
					raw, err := jsonv1.Marshal(body)
					if err != nil {
						t.Error(err)
						return
					}
					r.Body = io.NopCloser(bytes.NewReader(raw))
				}
				response := bridge.request(t, r)
				defer func() {
					if err := response.Body.Close(); err != nil {
						t.Error(err)
					}
				}()
				body, err := io.ReadAll(response.Body)
				if err != nil {
					t.Error(err)
					return
				}
				if r.URL.Path == "/credentials" {
					if response.StatusCode == http.StatusOK {
						credentialSuccesses++
						var result struct {
							Credentials []struct {
								Credential string `json:"credential"`
							} `json:"credentials"`
						}
						if err := jsonv1.Unmarshal(body, &result); err != nil || len(result.Credentials) != 1 {
							t.Error("actual credential response missing", err)
							return
						}
						issued = []byte(result.Credentials[0].Credential)
						if mode == "alternate holder" {
							other, err := (&soft.Store{}).Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding})
							if err != nil {
								t.Error(err)
								return
							}
							id, err := didKeyID(other[0])
							if err != nil {
								t.Error(err)
								return
							}
							alternate := bridge.invoke(t, map[string]any{"op": "alternateCredential", "holder": id})
							result.Credentials[0].Credential = fixture.As[string](alternate["credential"])
							body, err = jsonv1.Marshal(result)
							if err != nil {
								t.Error(err)
								return
							}
						}
					} else {
						var failure struct {
							Error string `json:"error"`
						}
						if err := jsonv1.Unmarshal(body, &failure); err != nil {
							t.Error(err)
							return
						}
						lastCode = failure.Error
					}
				}
				for name, values := range response.Header {
					for _, value := range values {
						w.Header().Add(name, value)
					}
				}
				w.WriteHeader(response.StatusCode)
				if _, err := w.Write(body); err != nil {
					t.Error(err)
				}
			}))
			httpClient.Timeout = 10 * time.Second
			initialized := bridge.invoke(t, map[string]any{"op": "init", "baseURL": server.URL, "actualIssuer": true})
			if initialized["distinctStores"] != true || initialized["resolution"] != initialized["issuerResolution"] {
				t.Fatal("actual router initialization identity mismatch")
			}
			t.Logf("actual issuer router library=%s configuration=UniversityDegreeCredential transport=%s", initialized["issuerResolution"], server.URL)
			issuerResolver, err := jwtvcissuer.New(jwtvcissuer.Options{Client: httpClient})
			if err != nil {
				t.Fatal(err)
			}
			holderResolver, err := did.New(did.Options{Methods: []string{"key"}})
			if err != nil {
				t.Fatal(err)
			}
			w, err := wallet.New(wallet.Options{Repository: repository, Keys: store, Formats: []wallet.Format{jwtvc.Format{}}, KeyResolvers: []trust.KeyResolver{issuerResolver, holderResolver}, CredentialPolicy: credential.Policy{Formats: []string{"jwt_vc_json"}, SigningAlgorithms: []string{"ES256"}, RequireKeyBinding: true, DIDMethods: []string{"key"}, Issuers: []credential.IssuerRule{{CredentialIssuer: server.URL, KeyResolution: credential.KeyResolutionJWTVCIssuer, Binding: credential.BindingMapping, Mapped: []string{server.URL}}}}, PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}, Now: time.Now})
			if err != nil {
				t.Fatal(err)
			}
			private, err := os.ReadFile("../../examples/config/client-private.sample.jwks.json")
			if err != nil {
				t.Fatal(err)
			}
			var jwks struct{ Keys []jsonv1.RawMessage }
			if err := jsonv1.Unmarshal(private, &jwks); err != nil || len(jwks.Keys) != 1 {
				t.Fatal("registered client fixture", err)
			}
			registered, err := store.Import(jwks.Keys[0])
			if err != nil {
				t.Fatal(err)
			}
			client, err = New(w, Options{HTTPClient: httpClient, Keys: store, ClientID: "test-client-id", PrivateKeyJWT: &PrivateKeyJWTConfig{AuthorizationServer: server.URL, Key: registered, KeyID: "client-key-1", Audience: "https://authz.example.com"}, RequireClientAuthentication: true, DPoP: DPoPPolicyRequired, DPoPAlgorithm: key.AlgorithmES256})
			if err != nil {
				t.Fatal(err)
			}
			response, err := httpClient.Post(server.URL+"/configurations/UniversityDegreeCredential/offer", "application/json", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			offer, err := io.ReadAll(response.Body)
			if closeErr := response.Body.Close(); closeErr != nil {
				t.Error(closeErr)
			}
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatal("real offer route", response.StatusCode, err)
			}
			flow, err = client.ReceiveOffer(t.Context(), string(offer))
			if err != nil {
				t.Fatal(err)
			}
			if err := flow.RequestToken(t.Context(), ""); err != nil {
				t.Fatal(err)
			}
			err = flow.RequestCredentials(t.Context())
			records, listErr := repository.List(t.Context())
			if listErr != nil {
				t.Fatal(listErr)
			}
			if mode != "success" {
				if err == nil || len(records) != 0 {
					t.Fatalf("negative=%s error=%v stored=%d", mode, err, len(records))
				}
				if mode == "alternate holder" {
					if !errors.Is(err, credential.ErrKeyBinding) || credentialSuccesses != 1 || issuerMetadataFetches == 0 {
						t.Fatalf("alternate holder did not reach public key match: %v", err)
					}
				} else {
					want := "invalid_proof"
					if mode == "nonce" {
						want = "invalid_nonce"
					}
					if !errors.Is(err, ErrRefused) || lastCode != want || credentialSuccesses != 0 {
						t.Fatalf("real server negative=%s code=%s error=%v", mode, lastCode, err)
					}
				}
				t.Logf("real refusal mode=%s code=%s credential_requests=%d stored=0 cause=%v", mode, lastCode, credentialRequests, err)
				return
			}
			if err != nil || len(records) != 1 {
				t.Fatalf("actual issuer bound admission: error=%v stored=%d server_code=%s", err, len(records), lastCode)
			}
			parsed, err := (jwtvc.Format{}).Parse(t.Context(), records[0].Raw)
			if err != nil {
				t.Fatal(err)
			}
			stored, err := w.Credentials().Get(t.Context(), credential.ID(parsed.Digest()))
			if err != nil {
				t.Fatal(err)
			}
			refs := flow.issuance.BoundKeys()
			if len(refs) != 1 || refs[0].ID == registered.ID || stored.BoundKey() != refs[0].ID || !bytes.Equal(stored.ParsedCredential().Raw(), issued) || stored.Record().Verification.Issuer.Value != server.URL || issuerMetadataFetches == 0 {
				t.Fatal("actual issuer/key/raw storage invariant failed")
			}
			message, err := jws.Parse(string(issued), []jose.SignatureAlgorithm{jose.ES256})
			if err != nil {
				t.Fatal(err)
			}
			var claims struct {
				Subject string `json:"sub"`
				VC      struct {
					Subject struct {
						ID string `json:"id"`
					} `json:"credentialSubject"`
				} `json:"vc"`
			}
			if err := jsonv1.Unmarshal(message.UnverifiedPayload(), &claims); err != nil || claims.Subject != proofID || claims.VC.Subject.ID != proofID {
				t.Fatal("actual issuer must sign the exact proof reference in both subject claims", err)
			}
			resolved, err := holderResolver.Resolve(t.Context(), credential.ResolveRequest{Subject: credential.KeySubjectHolder, Locator: credential.KeyLocator{KeyID: proofID, ProofPurpose: "authentication"}})
			if err != nil || len(resolved.Candidates) != 1 {
				t.Fatal("independent holder resolution", err)
			}
			thumb, err := resolved.Candidates[0].Thumbprint()
			if err != nil || thumb != proofThumb {
				t.Fatal("did:key does not encode the actual holder ref", err)
			}
			t.Logf("actual issuer bound storage holder_thumbprint=%s credential_sha256=%x metadata_fetches=%d credential_requests=%d", proofThumb, sha256.Sum256(issued), issuerMetadataFetches, credentialRequests)
		})
	}
}
