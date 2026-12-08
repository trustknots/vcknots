package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
)

type tlsFixture struct {
	server   *httptest.Server
	key      *ecdsa.PrivateKey
	cert     []byte
	certPath string
	rootCert []byte
	rootKey  *ecdsa.PrivateKey
}

func newTLSFixture(t *testing.T, handler http.Handler) tlsFixture {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "example verifier"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, root, &private.PublicKey, rootKey)
	require.NoError(t, err)
	path := filepath.Join(privateTempDir(t), "roots.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), 0o600))
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der, rootDER}, PrivateKey: private}}}
	server.StartTLS()
	server.URL = strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	t.Cleanup(server.Close)
	return tlsFixture{server: server, key: private, cert: der, certPath: path, rootCert: rootDER, rootKey: rootKey}
}

func signJWT(t *testing.T, private crypto.Signer, cert []byte, typ string, payload map[string]any, extraCertificates ...[]byte) string {
	t.Helper()
	chain := []string{base64.StdEncoding.EncodeToString(cert)}
	for _, extra := range extraCertificates {
		chain = append(chain, base64.StdEncoding.EncodeToString(extra))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: private}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("x5c", chain))
	require.NoError(t, err)
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	signed, err := signer.Sign(raw)
	require.NoError(t, err)
	compact, err := signed.CompactSerialize()
	require.NoError(t, err)
	return compact
}

func newTestWallet(t *testing.T, f tlsFixture, directory string) *exampleWallet {
	return newProfileWallet(t, f, directory, "standard")
}

func newProfileWallet(t *testing.T, f tlsFixture, directory, profile string) *exampleWallet {
	t.Helper()
	r, err := newRuntime(runtimeConfig{Profile: profile, Directory: directory, TLSRoots: f.certPath, IssuerRoots: f.certPath, VerifierRoots: f.certPath}, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	// Local boundary tests retain TLS verification but explicitly permit loopback dialing.
	transport, ok := r.http.Transport.(*http.Transport)
	require.True(t, ok, "expected an *http.Transport")
	transport.DialContext = (&net.Dialer{}).DialContext
	return r
}

func boundCredential(t *testing.T, f tlsFixture, public map[string]any) []byte {
	disclosure := base64.RawURLEncoding.EncodeToString([]byte(`["salt","given_name","Alice"]`))
	digest := sha256.Sum256([]byte(disclosure))
	hidden := base64.RawURLEncoding.EncodeToString([]byte(`["other-salt","family_name","DoNotDisclose"]`))
	hiddenDigest := sha256.Sum256([]byte(hidden))
	payload := map[string]any{"vct": "urn:example:degree", "_sd_alg": "sha-256", "_sd": []string{base64.RawURLEncoding.EncodeToString(digest[:]), base64.RawURLEncoding.EncodeToString(hiddenDigest[:])}, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	if public != nil {
		payload["cnf"] = map[string]any{"jwk": public}
	}
	return []byte(signJWT(t, f.key, f.cert, "dc+sd-jwt", payload) + "~" + disclosure + "~" + hidden + "~")
}

func writeJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0o600))
}

func configureClient(t *testing.T, as, audience string) *ecdsa.PrivateKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwk := jose.JSONWebKey{Key: private, KeyID: "registered-kid", Algorithm: "ES256", Use: "sig"}
	directory := privateTempDir(t)
	registrationPath, privatePath := filepath.Join(directory, "clients.json"), filepath.Join(directory, "private.json")
	writeJSON(t, registrationPath, map[string]any{"clients": []any{map[string]any{"client_id": "registered-client", "token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_signing_alg": "ES256", "client_assertion_audience": audience, "jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk.Public()}}}}})
	writeJSON(t, privatePath, jwk)
	t.Setenv("OID4VCI_CLIENT_CONFIG", registrationPath)
	t.Setenv("OID4VCI_CLIENT_PRIVATE_JWK", privatePath)
	t.Setenv("OID4VCI_CLIENT_ID", "registered-client")
	t.Setenv("OID4VCI_AUTHORIZATION_SERVER", as)
	return private
}

func publicMap(t *testing.T, key jose.JSONWebKey) map[string]any {
	t.Helper()
	raw, err := key.MarshalJSON()
	require.NoError(t, err)
	var public map[string]any
	require.NoError(t, json.Unmarshal(raw, &public))
	return public
}

func TestOfferFlowRegisteredAuthenticationAndPersistence(t *testing.T) {
	cleanEnvironment(t)
	for _, mode := range []string{"value", "reference", "haip", "no dpop", "AS mismatch", "empty audience", "missing AS", "bad credential", "untrusted credential", "bad issuer signature", "malformed offer", "missing tx code"} {
		t.Run(mode, func(t *testing.T) {
			var f tlsFixture
			untrusted := newTLSFixture(t, http.NotFoundHandler())
			var registered *ecdsa.PrivateKey
			var tokenSends, credentialSends atomic.Int32
			var dpopThumb string
			var offer map[string]any
			f = newTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/offer":
					require.NoError(t, json.NewEncoder(w).Encode(offer))
				case "/.well-known/openid-credential-issuer":
					require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"credential_issuer": f.server.URL, "credential_endpoint": f.server.URL + "/credential", "credential_configurations_supported": map[string]any{"degree": map[string]any{"format": "dc+sd-jwt", "vct": "urn:example:degree", "cryptographic_binding_methods_supported": []string{"jwk"}, "proof_types_supported": map[string]any{"jwt": map[string]any{"proof_signing_alg_values_supported": []string{"ES256"}}}}}}))
				case "/.well-known/oauth-authorization-server":
					require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"grant_types_supported": []string{"urn:ietf:params:oauth:grant-type:pre-authorized_code"}, "issuer": f.server.URL, "token_endpoint": f.server.URL + "/token", "token_endpoint_auth_methods_supported": []string{"private_key_jwt"}, "token_endpoint_auth_signing_alg_values_supported": []string{"ES256"}, "dpop_signing_alg_values_supported": []string{"ES256"}}))
				case "/token":
					tokenSends.Add(1)
					require.NoError(t, r.ParseForm())
					require.Equal(t, "1234", r.Form.Get("tx_code"))
					require.Equal(t, "registered-client", r.Form.Get("client_id"))
					assertion, err := jose.ParseSignedCompact(r.Form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
					require.NoError(t, err)
					payload, err := assertion.Verify(&registered.PublicKey)
					require.NoError(t, err)
					var claims map[string]any
					require.NoError(t, json.Unmarshal(payload, &claims))
					require.Equal(t, "https://independent.example/audience", claims["aud"])
					require.Equal(t, "registered-client", claims["iss"])
					require.Equal(t, "registered-client", claims["sub"])
					require.Equal(t, "registered-kid", assertion.Signatures[0].Header.KeyID)
					if mode == "no dpop" {
						require.Empty(t, r.Header.Get("DPoP"), "disabled DPoP must not send a proof despite AS support")
						require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "expires_in": 300}))
						return
					}
					proof, err := jose.ParseSignedCompact(r.Header.Get("DPoP"), []jose.SignatureAlgorithm{jose.ES256})
					require.NoError(t, err)
					public := proof.Signatures[0].Header.JSONWebKey
					proofPayload, err := proof.Verify(public.Key)
					require.NoError(t, err)
					var dpopClaims map[string]any
					require.NoError(t, json.Unmarshal(proofPayload, &dpopClaims))
					require.Equal(t, "POST", dpopClaims["htm"])
					require.Equal(t, f.server.URL+"/token", dpopClaims["htu"])
					require.NotEmpty(t, dpopClaims["jti"])
					require.NotContains(t, dpopClaims, "ath")
					thumb, err := public.Thumbprint(crypto.SHA256)
					require.NoError(t, err)
					dpopThumb = base64.RawURLEncoding.EncodeToString(thumb)
					registeredJWK := jose.JSONWebKey{Key: &registered.PublicKey}
					registeredThumb, err := registeredJWK.Thumbprint(crypto.SHA256)
					require.NoError(t, err)
					require.NotEqual(t, registeredThumb, thumb)
					require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "DPoP", "expires_in": 300}))
				case "/credential":
					credentialSends.Add(1)
					if mode == "no dpop" {
						require.Equal(t, "Bearer access", r.Header.Get("Authorization"))
						require.Empty(t, r.Header.Get("DPoP"))
					} else {
						checkSenderProof(t, r, f.server.URL+"/credential", dpopThumb)
					}
					var body struct {
						Proofs struct {
							JWT []string `json:"jwt"`
						} `json:"proofs"`
					}
					require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
					require.Len(t, body.Proofs.JWT, 1)
					proof, err := jose.ParseSignedCompact(body.Proofs.JWT[0], []jose.SignatureAlgorithm{jose.ES256})
					require.NoError(t, err)
					holder := proof.Signatures[0].Header.JSONWebKey
					_, err = proof.Verify(holder.Key)
					require.NoError(t, err)
					holderThumb, err := holder.Thumbprint(crypto.SHA256)
					require.NoError(t, err)
					require.NotEqual(t, dpopThumb, base64.RawURLEncoding.EncodeToString(holderThumb))
					raw := boundCredential(t, f, publicMap(t, *holder))
					if mode == "untrusted credential" {
						raw = boundCredential(t, untrusted, publicMap(t, *holder))
					}
					if mode == "bad issuer signature" {
						parts := strings.SplitN(string(raw), "~", 2)
						jwt := strings.Split(parts[0], ".")
						jwt[2] = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
						raw = []byte(strings.Join(jwt, ".") + "~" + parts[1])
					}
					if mode == "bad credential" {
						raw = []byte("invalid~")
					}
					require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"credentials": []any{map[string]any{"credential": string(raw)}}}))
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			offer = map[string]any{"credential_issuer": f.server.URL, "credential_configuration_ids": []string{"degree"}, "grants": map[string]any{"urn:ietf:params:oauth:grant-type:pre-authorized_code": map[string]any{"pre-authorized_code": "code", "tx_code": map[string]any{"input_mode": "numeric", "length": 4, "description": "enter <1234>"}}}}
			if mode == "missing tx code" {
				offer["grants"].(map[string]any)["urn:ietf:params:oauth:grant-type:pre-authorized_code"].(map[string]any)["tx_code"] = map[string]any{"input_mode": "numeric", "length": 4} //nolint:errcheck // This fixture contains a pre-authorized grant object.
			}
			registered = configureClient(t, f.server.URL, "https://independent.example/audience")
			t.Setenv("OID4VCI_DPOP", "true")
			if mode == "no dpop" {
				t.Setenv("OID4VCI_DPOP", "0")
			}
			if mode == "AS mismatch" {
				t.Setenv("OID4VCI_AUTHORIZATION_SERVER", "https://other.example")
			}
			if mode == "empty audience" {
				t.Setenv("OID4VCI_CLIENT_ASSERTION_AUDIENCE", "")
			}
			if mode == "missing AS" {
				t.Setenv("OID4VCI_AUTHORIZATION_SERVER", "")
			}
			directory := privateTempDir(t)
			if mode == "empty audience" || mode == "missing AS" {
				_, err := newRuntime(runtimeConfig{Profile: "standard", Directory: directory, TLSRoots: f.certPath, IssuerRoots: f.certPath, VerifierRoots: f.certPath}, slog.New(slog.DiscardHandler))
				require.ErrorIs(t, err, wallet.ErrConfig)
				require.Zero(t, tokenSends.Load())
				return
			}
			profile := "standard"
			if mode == "haip" {
				profile = "haip"
			}
			r := newProfileWallet(t, f, directory, profile)
			raw, err := json.Marshal(offer)
			require.NoError(t, err)
			uri := "openid-credential-offer://?" + url.Values{"credential_offer": {string(raw)}}.Encode()
			if mode == "reference" {
				uri = "openid-credential-offer://?" + url.Values{"credential_offer_uri": {f.server.URL + "/offer"}}.Encode()
			}
			if mode == "malformed offer" {
				uri = "openid-credential-offer://?credential_offer=invalid"
			}
			err = r.receive(t.Context(), uri, "")
			rows, listErr := r.wallet.Credentials().List(t.Context())
			require.NoError(t, listErr)
			if mode == "AS mismatch" || mode == "bad credential" || mode == "untrusted credential" || mode == "bad issuer signature" || mode == "malformed offer" || mode == "missing tx code" {
				require.Error(t, err)
				require.Empty(t, rows)
				if mode == "AS mismatch" || mode == "malformed offer" || mode == "missing tx code" {
					require.Zero(t, tokenSends.Load())
					require.Zero(t, credentialSends.Load())
				}
				require.NoError(t, r.Close())
				return
			}
			require.NoError(t, err)
			require.Len(t, rows, 1)
			ref := rows[0].Record().BoundKey
			require.NotEmpty(t, ref)
			require.EqualValues(t, 1, tokenSends.Load())
			require.NoError(t, r.Close())
			r = newProfileWallet(t, f, directory, profile)
			defer func() {
				if err := r.Close(); err != nil {
					t.Error(err)
				}
			}()
			rows, err = r.wallet.Credentials().List(t.Context())
			require.NoError(t, err)
			require.Len(t, rows, 1)
			signature, err := r.keys.Sign(t.Context(), ref, "ES256", []byte("reopened store input"))
			require.NoError(t, err)
			require.Len(t, signature, 64)
		})
	}
}

func TestImportAndAuthenticatedPresentationAfterReopen(t *testing.T) {
	cleanEnvironment(t)
	for _, mode := range []string{"success", "haip", "denied", "unsatisfied", "unknown type", "malformed query", "untrusted", "bad signature"} {
		t.Run(mode, func(t *testing.T) {
			var sends atomic.Int32
			var f tlsFixture
			clientID := "x509_san_dns:localhost"
			responseKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			f = newTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				require.Equal(t, "/callback", request.URL.Path)
				sends.Add(1)
				require.NoError(t, request.ParseForm())
				if mode == "denied" || mode == "unsatisfied" || mode == "unknown type" || mode == "malformed query" {
					require.Empty(t, request.Form.Get("vp_token"))
					expected := "access_denied"
					if mode == "malformed query" {
						expected = "invalid_request"
					}
					require.Equal(t, expected, request.Form.Get("error"))
				} else {
					var tokens map[string][]string
					if mode == "haip" {
						require.Empty(t, request.Form.Get("vp_token"))
						encrypted, err := jose.ParseEncryptedCompact(request.Form.Get("response"), []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A128GCM})
						require.NoError(t, err)
						plaintext, err := encrypted.Decrypt(responseKey)
						require.NoError(t, err)
						var response struct {
							VPToken map[string][]string `json:"vp_token"`
						}
						require.NoError(t, json.Unmarshal(plaintext, &response))
						tokens = response.VPToken
					} else {
						require.NoError(t, json.Unmarshal([]byte(request.Form.Get("vp_token")), &tokens))
					}
					require.Len(t, tokens["identity"], 1)
					parts := strings.Split(tokens["identity"][0], "~")
					require.Len(t, parts, 3)
					disclosure, err := base64.RawURLEncoding.DecodeString(parts[1])
					require.NoError(t, err)
					require.JSONEq(t, `["salt","given_name","Alice"]`, string(disclosure))
					proof, err := jose.ParseSignedCompact(parts[2], []jose.SignatureAlgorithm{jose.ES256})
					require.NoError(t, err)
					payload, err := proof.Verify(&holder.PublicKey)
					require.NoError(t, err)
					var claims map[string]any
					require.NoError(t, json.Unmarshal(payload, &claims))
					require.Equal(t, "example-nonce", claims["nonce"])
					require.Equal(t, clientID, claims["aud"])
					digest := sha256.Sum256([]byte(strings.Join(parts[:2], "~") + "~"))
					require.Equal(t, base64.RawURLEncoding.EncodeToString(digest[:]), claims["sd_hash"])
				}
				w.Header().Set("Content-Type", "application/json")
				body := `{}`
				if mode == "success" || mode == "haip" {
					body = `{"redirect_uri":"` + f.server.URL + `/done"}`
				}
				_, err := w.Write([]byte(body))
				require.NoError(t, err)
			}))
			directory := privateTempDir(t)
			profile, responseMode := "standard", "direct_post"
			if mode == "haip" {
				profile, responseMode = "haip", "direct_post.jwt"
				hash := sha256.Sum256(f.cert)
				clientID = "x509_hash:" + base64.RawURLEncoding.EncodeToString(hash[:])
			}
			r := newProfileWallet(t, f, directory, profile)
			fileDirectory := privateTempDir(t)
			holderPath, credentialPath := filepath.Join(fileDirectory, "holder.json"), filepath.Join(fileDirectory, "credential.txt")
			holderJWK := jose.JSONWebKey{Key: holder, Algorithm: "ES256"}
			writeJSON(t, holderPath, holderJWK)
			raw := boundCredential(t, f, publicMap(t, holderJWK.Public()))
			require.NoError(t, os.WriteFile(credentialPath, raw, 0o600))
			require.NoError(t, r.importFile(t.Context(), credentialPath, holderPath))
			rows, err := r.wallet.Credentials().List(t.Context())
			require.NoError(t, err)
			require.Len(t, rows, 1)
			firstID, firstKey := rows[0].ID(), rows[0].Record().BoundKey
			require.NoError(t, r.Close())
			r = newProfileWallet(t, f, directory, profile)
			defer func() {
				if err := r.Close(); err != nil {
					t.Error(err)
				}
			}()
			rows, err = r.wallet.Credentials().List(t.Context())
			require.NoError(t, err)
			require.Len(t, rows, 1)
			require.Equal(t, firstID, rows[0].ID())
			require.Equal(t, firstKey, rows[0].Record().BoundKey)
			var logs bytes.Buffer
			r.logger = slog.New(slog.NewTextHandler(&logs, nil))
			queryID, claim, vct := "identity", "given_name", "urn:example:degree"
			if mode == "unknown type" {
				vct = "urn:example:other"
			}
			if mode == "unsatisfied" {
				claim = "unavailable"
			}
			if mode == "malformed query" {
				queryID = ""
			}
			private := f.key
			cert := f.cert
			if mode == "bad signature" {
				private, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
			}
			if mode == "untrusted" {
				other := newTLSFixture(t, http.NotFoundHandler())
				private, cert = other.key, other.cert
			}
			request := signJWT(t, private, cert, "oauth-authz-req+jwt", map[string]any{
				"client_metadata": map[string]any{"jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &responseKey.PublicKey, KeyID: "response", Algorithm: "ECDH-ES", Use: "enc"}}}},
				"aud":             "https://self-issued.me/v2", "client_id": clientID, "response_type": "vp_token", "response_mode": responseMode, "response_uri": f.server.URL + "/callback", "nonce": "example-nonce",
				"dcql_query": map[string]any{"credentials": []any{map[string]any{"id": queryID, "format": "dc+sd-jwt", "require_cryptographic_holder_binding": false, "meta": map[string]any{"vct_values": []string{vct}}, "claims": []any{map[string]any{"path": []string{claim}}}}}},
			})
			uri := "openid4vp://?" + url.Values{"client_id": {clientID}, "request": {request}}.Encode()
			if mode == "denied" {
				_, err = r.present(t.Context(), uri, false)
			} else {
				err = r.presentAndReport(t.Context(), uri)
			}
			switch mode {
			case "success", "haip":
				require.NoError(t, err)
				require.EqualValues(t, 1, sends.Load())
				require.Contains(t, logs.String(), "redirect_uri="+f.server.URL+"/done")
			case "denied":
				require.ErrorIs(t, err, presentation.ErrUnsatisfied)
				require.EqualValues(t, 1, sends.Load())
			case "unsatisfied", "unknown type":
				require.ErrorIs(t, err, presentation.ErrUnsatisfied)
				require.EqualValues(t, 1, sends.Load())
				require.Contains(t, logs.String(), "Stored credential does not satisfy the request")
				require.Contains(t, logs.String(), "stored=1")
				for _, secret := range []string{"Alice", "DoNotDisclose", string(raw[:40])} {
					require.NotContains(t, logs.String(), secret)
				}
			case "malformed query":
				require.ErrorIs(t, err, presentation.ErrMalformed)
				require.EqualValues(t, 1, sends.Load())
				require.Contains(t, logs.String(), "The presentation request is malformed")
			default:
				require.ErrorIs(t, err, presentation.ErrRefused)
				require.Zero(t, sends.Load())
				require.Contains(t, logs.String(), "Presentation refused")
				if mode == "bad signature" {
					require.Contains(t, logs.String(), "Verifier signature verification failed")
				}
				require.NotContains(t, logs.String(), request)
				require.NotContains(t, logs.String(), "example-nonce")
			}
		})
	}
}

func TestImportRefusalLeavesCredentialsUnchanged(t *testing.T) {
	cleanEnvironment(t)
	f := newTLSFixture(t, http.NotFoundHandler())
	r := newTestWallet(t, f, privateTempDir(t))
	defer func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	}()
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwk := jose.JSONWebKey{Key: holder, Algorithm: "ES256"}
	directory := privateTempDir(t)
	holderPath, path := filepath.Join(directory, "holder.json"), filepath.Join(directory, "credential.txt")
	writeJSON(t, holderPath, jwk)
	good := boundCredential(t, f, publicMap(t, jwk.Public()))
	require.NoError(t, os.WriteFile(path, good, 0o600))
	require.NoError(t, r.importFile(t.Context(), path, holderPath))
	before, err := r.wallet.Credentials().List(t.Context())
	require.NoError(t, err)
	for _, mode := range []string{"malformed", "untrusted", "wrong holder", "missing holder", "new wrong holder", "invalid historical proof"} {
		t.Run(mode, func(t *testing.T) {
			raw, privatePath := good, holderPath
			switch mode {
			case "malformed":
				raw = []byte("malformed~")
			case "untrusted":
				other := newTLSFixture(t, http.NotFoundHandler())
				raw = boundCredential(t, other, publicMap(t, jwk.Public()))
			case "wrong holder":
				other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				raw = boundCredential(t, f, publicMap(t, jose.JSONWebKey{Key: &other.PublicKey}))
			case "new wrong holder":
				other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				privatePath = filepath.Join(privateTempDir(t), "wrong-holder.json")
				writeJSON(t, privatePath, jose.JSONWebKey{Key: other, Algorithm: "ES256"})
			case "missing holder":
				privatePath = ""
			case "invalid historical proof":
				raw = append(append([]byte{}, good...), []byte("not-a-proof")...)
			}
			require.NoError(t, os.WriteFile(path, raw, 0o600))
			snapshot := map[string]string{}
			require.NoError(t, r.keys.db.View(func(tx *bbolt.Tx) error {
				return tx.Bucket([]byte("keys")).ForEach(func(id, raw []byte) error { snapshot[string(id)] = string(raw); return nil })
			}))
			require.Error(t, r.importFile(t.Context(), path, privatePath))
			after, err := r.wallet.Credentials().List(t.Context())
			require.NoError(t, err)
			require.Len(t, after, len(before))
			require.Equal(t, before[0].ID(), after[0].ID())
			current := map[string]string{}
			require.NoError(t, r.keys.db.View(func(tx *bbolt.Tx) error {
				return tx.Bucket([]byte("keys")).ForEach(func(id, raw []byte) error { current[string(id)] = string(raw); return nil })
			}))
			require.True(t, reflect.DeepEqual(snapshot, current), "refusal changed private key storage")
		})
	}
}

func TestCLIImportsArbitraryFile(t *testing.T) {
	cleanEnvironment(t)
	f := newTLSFixture(t, http.NotFoundHandler())
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwk := jose.JSONWebKey{Key: holder, Algorithm: "ES256"}
	directory := privateTempDir(t)
	file := filepath.Join(directory, "arbitrary-name.txt")
	holderPath := filepath.Join(directory, "holder.json")
	writeJSON(t, holderPath, jwk)
	require.NoError(t, os.WriteFile(file, boundCredential(t, f, publicMap(t, jwk.Public())), 0o600))
	store := privateTempDir(t)
	for name, value := range map[string]string{"OID4VC_PROFILE": "standard", "OID4VC_STORE": store, "OID4VC_TLS_ROOTS": f.certPath, "OID4VC_ISSUER_ROOTS": f.certPath, "OID4VC_VERIFIER_ROOTS": f.certPath, "OID4VC_HOLDER_PRIVATE_JWK": holderPath} {
		t.Setenv(name, value)
	}
	require.NoError(t, run(t.Context(), []string{file}, slog.New(slog.DiscardHandler)))
	r := newTestWallet(t, f, store)
	defer func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	}()
	rows, err := r.wallet.Credentials().List(t.Context())
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.ErrorIs(t, run(t.Context(), nil, slog.New(slog.DiscardHandler)), wallet.ErrConfig)
	require.ErrorIs(t, run(t.Context(), []string{"a", "b", "c"}, slog.New(slog.DiscardHandler)), wallet.ErrConfig)
}

func TestCommittedSampleHolderIdentity(t *testing.T) {
	raw, err := os.ReadFile("../server_integration_sdjwt/example_sd_jwt.txt")
	require.NoError(t, err)
	parts := strings.SplitN(string(raw), ".", 3)
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims struct {
		Confirmation struct {
			JWK jose.JSONWebKey `json:"jwk"`
		} `json:"cnf"`
	}
	require.NoError(t, json.Unmarshal(payload, &claims))
	registration, err := os.ReadFile("../config/wallet-clients.json")
	require.NoError(t, err)
	var document struct {
		Clients []struct {
			JWKS jose.JSONWebKeySet `json:"jwks"`
		} `json:"clients"`
	}
	require.NoError(t, json.Unmarshal(registration, &document))
	require.Len(t, document.Clients, 1)
	require.Len(t, document.Clients[0].JWKS.Keys, 1)
	expected, err := document.Clients[0].JWKS.Keys[0].Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	actual, err := claims.Confirmation.JWK.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	// This compares public identities only; it grants no trust or historical validity to the sample.
	require.Equal(t, expected, actual)
}

func checkSenderProof(t *testing.T, r *http.Request, htu, dpopThumb string) {
	t.Helper()
	require.Equal(t, "DPoP access", r.Header.Get("Authorization"))
	senderProof, err := jose.ParseSignedCompact(r.Header.Get("DPoP"), []jose.SignatureAlgorithm{jose.ES256})
	require.NoError(t, err)
	senderKey := senderProof.Signatures[0].Header.JSONWebKey
	senderPayload, err := senderProof.Verify(senderKey.Key)
	require.NoError(t, err)
	senderThumb, err := senderKey.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, dpopThumb, base64.RawURLEncoding.EncodeToString(senderThumb))
	var senderClaims map[string]any
	require.NoError(t, json.Unmarshal(senderPayload, &senderClaims))
	require.Equal(t, "POST", senderClaims["htm"])
	require.Equal(t, htu, senderClaims["htu"])
	accessDigest := sha256.Sum256([]byte("access"))
	require.Equal(t, base64.RawURLEncoding.EncodeToString(accessDigest[:]), senderClaims["ath"])
}

func TestStoredObservationSecrets(t *testing.T) {
	cleanEnvironment(t)
	f := newTLSFixture(t, http.NotFoundHandler())
	r := newProfileWallet(t, f, privateTempDir(t), "standard")
	defer func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	}()
	const marker = "stored-vct-private-marker"
	raw := []byte(signJWT(t, f.key, f.cert, "dc+sd-jwt", map[string]any{"vct": "urn:example:" + marker, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}) + "~")
	_, err := r.wallet.Credentials().Import(t.Context(), raw, "dc+sd-jwt")
	require.NoError(t, err)
	var logs bytes.Buffer
	r.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	r.logStored(t.Context())
	require.NotContains(t, logs.String(), marker)
	require.Contains(t, logs.String(), "Stored credential does not satisfy the request")
	require.Contains(t, logs.String(), `"stored":1`)
	rows, err := r.wallet.Credentials().List(t.Context())
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, []string{"urn:example:" + marker}, rows[0].ParsedCredential().Types)
}

type observationListRepository struct {
	wallet.Repository
	cause error
	calls int
}

func (r *observationListRepository) List(context.Context) ([]credential.Record, error) {
	r.calls++
	return nil, r.cause
}

func TestStoredFailureObservationSecrets(t *testing.T) {
	const marker = "repository-private-marker"
	cause := errors.New(marker)
	repo := &observationListRepository{cause: cause}
	w, err := wallet.New(wallet.Options{Repository: repo, PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}})
	require.NoError(t, err)
	var logs bytes.Buffer
	r := &exampleWallet{wallet: w, logger: slog.New(slog.NewJSONHandler(&logs, nil))}
	r.logStored(t.Context())
	require.Equal(t, 1, repo.calls)
	require.NotContains(t, logs.String(), marker)
	require.Contains(t, logs.String(), `"level":"WARN"`)
	require.Contains(t, logs.String(), "Cannot list stored credentials")
	_, err = w.Credentials().List(t.Context())
	require.ErrorIs(t, err, cause)
}
