package serverexample

import (
	"bytes"
	"compress/zlib"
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
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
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
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "example verifier"}, DNSNames: []string{"localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, root, &private.PublicKey, rootKey)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "roots.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), 0o600))
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der, rootDER}, PrivateKey: private}}}
	server.StartTLS()
	server.URL = strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	t.Cleanup(server.Close)
	return tlsFixture{server: server, key: private, cert: der, certPath: path, rootCert: rootDER, rootKey: rootKey}
}

func sampleSigningKey(t *testing.T) (crypto.Signer, []byte) {
	t.Helper()
	pair, err := tls.LoadX509KeyPair("../../../server/samples/certificate-openid-test/certificate_openid.pem", "../../../server/samples/certificate-openid-test/private_key_openid.pem")
	require.NoError(t, err)
	return pair.PrivateKey.(crypto.Signer), pair.Certificate[0] //nolint:errcheck // The generated TLS key implements crypto.Signer.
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

func sampleCredential(t *testing.T, statusURL string) []byte {
	t.Helper()
	private, cert := sampleSigningKey(t)
	disclosure := base64.RawURLEncoding.EncodeToString([]byte(`["salt","given_name","Alice"]`))
	digest := sha256.Sum256([]byte(disclosure))
	payload := map[string]any{"vct": "urn:example:degree", "_sd_alg": "sha-256", "_sd": []string{base64.RawURLEncoding.EncodeToString(digest[:])}}
	if statusURL != "" {
		payload["status"] = map[string]any{"status_list": map[string]any{"uri": statusURL, "idx": 0}}
	}
	return []byte(signJWT(t, private, cert, "dc+sd-jwt", payload) + "~" + disclosure + "~")
}

func TestRuntimeVerifiedAdmission(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	runtime, err := NewRuntime(RuntimeOptions{ServerURL: "https://localhost:8443"}, logger)
	require.NoError(t, err)
	raw := sampleCredential(t, "")
	// An issuance keeps the policy captured at Begin, including its independently selected x5c rule.
	is, err := runtime.Wallet.Issuances().Begin("https://sample-issuer.example", nil)
	require.NoError(t, err)
	digest, err := is.Policy().Digest()
	require.NoError(t, err)
	result, err := runtime.Wallet.Issuances().ReceiveIssuedBatch(t.Context(), is, wallet.Batch{Format: "dc+sd-jwt", Credentials: [][]byte{raw}})
	require.NoError(t, err)
	require.Len(t, result.Events, 1)
	saved, err := runtime.Wallet.Credentials().Get(t.Context(), result.Events[0].ID)
	require.NoError(t, err)
	assert.Equal(t, raw, saved.ParsedCredential().Raw())
	assert.Empty(t, saved.ParsedCredential().ClaimedIssuer)
	assert.Equal(t, "CN=OIDF Test,C=GB", saved.Verification().Issuer.Value)
	assert.Equal(t, digest, saved.Record().PolicyDigest)
	withKB, err := os.ReadFile("../server_integration_sdjwt/example_sd_jwt.txt")
	require.NoError(t, err)
	_, err = runtime.Wallet.Credentials().Import(t.Context(), bytes.TrimSpace(withKB), "dc+sd-jwt", runtime.SampleHolder)
	require.ErrorIs(t, err, credential.ErrRefused)
	require.ErrorContains(t, err, "stored credential must not include a key binding JWT")

	for _, failure := range []string{"signature", "untrusted chain"} {
		t.Run(failure, func(t *testing.T) {
			_, cert := sampleSigningKey(t)
			other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			private := other
			if failure == "untrusted chain" {
				fixture := newTLSFixture(t, http.NotFoundHandler())
				private, cert = fixture.key, fixture.cert
			}
			raw := []byte(signJWT(t, private, cert, "dc+sd-jwt", map[string]any{"vct": "urn:example:degree"}) + "~")
			_, err = runtime.Wallet.Credentials().Import(t.Context(), raw, "dc+sd-jwt")
			require.ErrorIs(t, err, credential.ErrRefused)
			rows, err := runtime.Wallet.Credentials().List(t.Context())
			require.NoError(t, err)
			require.Len(t, rows, 1, "refused credential must not be stored")
		})
	}
}

func TestRuntimeRevokedNotStored(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		t.Run(map[bool]string{false: "valid", true: "revoked"}[revoked], func(t *testing.T) {
			private, cert := sampleSigningKey(t)
			var compact string
			fixture := newTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !assert.Equal(t, "/status", r.URL.Path) {
					http.Error(w, "unexpected status path", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/statuslist+jwt")
				_, err := w.Write([]byte(compact))
				assert.NoError(t, err)
			}))
			statusURL := fixture.server.URL + "/status"
			var compressed bytes.Buffer
			compressor := zlib.NewWriter(&compressed)
			value := byte(0)
			if revoked {
				value = 1
			}
			_, err := compressor.Write([]byte{value})
			require.NoError(t, err)
			require.NoError(t, compressor.Close())
			compact = signJWT(t, private, cert, "statuslist+jwt", map[string]any{"sub": statusURL, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "status_list": map[string]any{"bits": 1, "lst": base64.RawURLEncoding.EncodeToString(compressed.Bytes())}})
			runtime, err := NewRuntime(RuntimeOptions{ServerURL: fixture.server.URL, TLSCAPath: fixture.certPath}, slog.New(slog.DiscardHandler))
			require.NoError(t, err)
			_, err = runtime.Wallet.Credentials().Import(t.Context(), sampleCredential(t, statusURL), "dc+sd-jwt")
			if revoked {
				require.ErrorIs(t, err, credential.ErrRevoked)
			} else {
				require.NoError(t, err)
			}
			rows, err := runtime.Wallet.Credentials().List(t.Context())
			require.NoError(t, err)
			if revoked {
				assert.Empty(t, rows)
			} else {
				assert.Len(t, rows, 1)
			}
		})
	}
}

func TestRuntimeVerifierTrust(t *testing.T) {
	for _, name := range []string{"trusted", "wrong root", "wrong SAN", "bad signature", "expired leaf", "root in x5c", "unsatisfied", "malformed query"} {
		t.Run(name, func(t *testing.T) {
			var sent atomic.Int32
			fixture := newTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !assert.Equal(t, "/callback", r.URL.Path) {
					http.Error(w, "unexpected callback path", http.StatusBadRequest)
					return
				}
				if !assert.NoError(t, r.ParseForm()) {
					http.Error(w, "invalid callback form", http.StatusBadRequest)
					return
				}
				if name == "unsatisfied" || name == "malformed query" {
					want := "access_denied"
					if name == "malformed query" {
						want = "invalid_request"
					}
					assert.Equal(t, want, r.Form.Get("error"))
					assert.Empty(t, r.Form.Get("vp_token"))
					assert.Empty(t, r.Form.Get("error_description"))
					sent.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_, err := w.Write([]byte(`{}`))
					assert.NoError(t, err)
					return
				}
				var tokens map[string][]string
				if !assert.NoError(t, json.Unmarshal([]byte(r.Form.Get("vp_token")), &tokens)) {
					http.Error(w, "invalid presentation JSON", http.StatusBadRequest)
					return
				}
				if !assert.Len(t, tokens["identity"], 1) {
					http.Error(w, "unexpected presentation count", http.StatusBadRequest)
					return
				}
				assert.Contains(t, tokens["identity"][0], base64.RawURLEncoding.EncodeToString([]byte(`["salt","given_name","Alice"]`)))
				sent.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, err := w.Write([]byte(`{}`))
				assert.NoError(t, err)
			}))
			verifierPath := fixture.certPath
			if name == "wrong root" {
				verifierPath = DefaultRootsPath
			}
			runtime, err := NewRuntime(RuntimeOptions{ServerURL: fixture.server.URL, VerifierCertPath: verifierPath, TLSCAPath: fixture.certPath}, slog.New(slog.DiscardHandler))
			require.NoError(t, err)
			_, err = runtime.Wallet.Credentials().Import(t.Context(), sampleCredential(t, ""), "dc+sd-jwt")
			require.NoError(t, err)
			clientID, responseURI := "x509_san_dns:localhost", fixture.server.URL+"/callback"
			if name == "wrong SAN" {
				clientID, responseURI = "x509_san_dns:other.example", "https://other.example/callback"
			}
			private := fixture.key
			if name == "bad signature" {
				private, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
			}
			cert := fixture.cert
			var extra [][]byte
			if name == "root in x5c" {
				extra = append(extra, fixture.rootCert)
			}
			if name == "expired leaf" {
				leaf, err := x509.ParseCertificate(fixture.cert)
				require.NoError(t, err)
				root, err := x509.ParseCertificate(fixture.rootCert)
				require.NoError(t, err)
				leaf.NotAfter = time.Now().Add(-time.Minute)
				cert, err = x509.CreateCertificate(rand.Reader, leaf, root, &fixture.key.PublicKey, fixture.rootKey)
				require.NoError(t, err)
			}
			queryID, claim := "identity", "given_name"
			if name == "unsatisfied" {
				claim = "unavailable_claim"
			}
			if name == "malformed query" {
				queryID = ""
			}
			compact := signJWT(t, private, cert, "oauth-authz-req+jwt", map[string]any{
				"aud":       "https://self-issued.me/v2",
				"client_id": clientID, "response_type": "vp_token", "response_mode": "direct_post", "response_uri": responseURI, "nonce": "example-nonce",
				"dcql_query": map[string]any{"credentials": []map[string]any{{"id": queryID, "format": "dc+sd-jwt", "require_cryptographic_holder_binding": false, "claims": []map[string]any{{"path": []string{claim}}}}}},
			}, extra...)
			_, err = Present(t.Context(), runtime.Verifier, "openid4vp://?"+url.Values{"client_id": {clientID}, "request": {compact}}.Encode(), slog.New(slog.DiscardHandler))
			if name == "trusted" {
				require.NoError(t, err)
				assert.EqualValues(t, 1, sent.Load())
			} else if name == "unsatisfied" || name == "malformed query" {
				want := presentation.ErrUnsatisfied
				if name == "malformed query" {
					want = presentation.ErrMalformed
				}
				require.ErrorIs(t, err, want)
				assert.EqualValues(t, 1, sent.Load())
			} else {
				require.ErrorIs(t, err, presentation.ErrRefused)
				cause := map[string]string{"wrong root": "unknown authority", "wrong SAN": "does not match a DNS SAN", "bad signature": "signature", "expired leaf": "expired", "root in x5c": "trust anchor"}[name]
				require.ErrorContains(t, err, cause)
				assert.Zero(t, sent.Load())
			}
		})
	}
}

func TestCertificateBundleAndTransportTrust(t *testing.T) {
	for _, data := range []string{"", "not PEM", "-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----", "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----"} {
		p := filepath.Join(t.TempDir(), "bad.pem")
		require.NoError(t, os.WriteFile(p, []byte(data), 0o600))
		_, err := LoadCertificates(p)
		require.ErrorIs(t, err, wallet.ErrConfig)
	}
	fixture := newTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	trusted, err := NewHTTPClient(fixture.certPath)
	require.NoError(t, err)
	response, err := trusted.Get(fixture.server.URL)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	untrusted, err := NewHTTPClient("")
	require.NoError(t, err)
	response, err = untrusted.Get(fixture.server.URL)
	if err == nil {
		require.NoError(t, response.Body.Close())
	}
	require.Error(t, err, "signed verifier roots must not implicitly change transport trust")
}
