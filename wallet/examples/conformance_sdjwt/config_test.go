package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
	"github.com/trustknots/vcknots/wallet"
)

func TestRegistrationPolicies(t *testing.T) {
	cleanEnvironment(t)
	for _, mode := range []string{"file audience", "explicit override", "client alias", "none", "missing audience", "empty override", "wrong client", "wrong private key", "algorithm mismatch", "private public registration", "bad key_ops", "insecure file", "insecure override", "malformed boolean", "unsupported method"} {
		t.Run(mode, func(t *testing.T) {
			configureClient(t, "https://registered-as.example", "https://file-audience.example")
			keys, err := openKeys(filepath.Join(privateTempDir(t), "keys.db"))
			require.NoError(t, err)
			defer func() {
				if err := keys.Close(); err != nil {
					t.Error(err)
				}
			}()
			registrationPath := os.Getenv("OID4VCI_CLIENT_CONFIG")
			raw, err := os.ReadFile(registrationPath)
			require.NoError(t, err)
			var document map[string]any
			require.NoError(t, json.Unmarshal(raw, &document))
			client := document["clients"].([]any)[0].(map[string]any) //nolint:errcheck // The registration fixture contains a client object and its JWKS.
			switch mode {
			case "explicit override":
				t.Setenv("OID4VCI_CLIENT_ASSERTION_AUDIENCE", "https://explicit.example")
			case "client alias":
				document["client"], document["clients"] = document["clients"], nil
			case "none":
				client["token_endpoint_auth_method"] = "none"
				delete(client, "token_endpoint_auth_signing_alg")
				delete(client, "client_assertion_audience")
				t.Setenv("OID4VCI_CLIENT_PRIVATE_JWK", "")
				t.Setenv("OID4VCI_AUTHORIZATION_SERVER", "")
			case "missing audience":
				delete(client, "client_assertion_audience")
			case "empty override":
				t.Setenv("OID4VCI_CLIENT_ASSERTION_AUDIENCE", "")
			case "wrong client":
				t.Setenv("OID4VCI_CLIENT_ID", "other-client")
			case "algorithm mismatch":
				client["token_endpoint_auth_signing_alg"] = "ES384"
			case "wrong private key", "private public registration":
				private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				jwk := jose.JSONWebKey{Key: private, KeyID: "registered-kid", Algorithm: "ES256"}
				if mode == "wrong private key" {
					writeJSON(t, os.Getenv("OID4VCI_CLIENT_PRIVATE_JWK"), jwk)
				} else {
					client["jwks"] = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}}
				}
			case "bad key_ops":
				client["jwks"].(map[string]any)["keys"].([]any)[0].(map[string]any)["key_ops"] = []string{"encrypt"} //nolint:errcheck // The registration fixture contains a client object and its JWKS.
			case "insecure file":
				require.NoError(t, os.Chmod(os.Getenv("OID4VCI_CLIENT_PRIVATE_JWK"), 0o644))
			case "insecure override":
				t.Setenv("OID4VCI_ALLOW_INSECURE_KEY_PERMS", "true")
			case "malformed boolean":
				t.Setenv("OID4VCI_ALLOW_INSECURE_KEY_PERMS", "typo")
			case "unsupported method":
				client["token_endpoint_auth_method"] = "client_attestation"
			}
			writeJSON(t, registrationPath, document)
			options, err := clientAuthentication(keys)
			if mode != "file audience" && mode != "explicit override" && mode != "client alias" && mode != "none" {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, "registered-client", options.ClientID)
			if mode == "none" {
				require.Nil(t, options.PrivateKeyJWT)
				return
			}
			require.NotNil(t, options.PrivateKeyJWT)
			expected := "https://file-audience.example"
			if mode == "explicit override" {
				expected = "https://explicit.example"
			}
			require.Equal(t, expected, options.PrivateKeyJWT.Audience)
			require.Equal(t, "https://registered-as.example", options.PrivateKeyJWT.AuthorizationServer)
			require.Equal(t, "registered-kid", options.PrivateKeyJWT.KeyID)
			require.NotEqual(t, options.ClientID, options.PrivateKeyJWT.Key.ID)
		})
	}
}

func TestIndependentTLSAndDocumentTrust(t *testing.T) {
	cleanEnvironment(t)
	fixture := newTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	unrelated := newTLSFixture(t, http.NotFoundHandler())
	client, err := httpClient(unrelated.certPath)
	require.NoError(t, err)
	defer client.CloseIdleConnections()
	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok, "expected an *http.Transport")
	transport.DialContext = nil
	response, err := client.Get(fixture.server.URL)
	if err == nil {
		require.NoError(t, response.Body.Close())
	}
	require.Error(t, err, "another signing root must not authorize TLS")
	for _, content := range []string{"", "not PEM", "-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----", "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----"} {
		path := filepath.Join(privateTempDir(t), "roots.pem")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		_, err := certificates(path)
		require.Error(t, err)
	}
}

func TestHAIPRefusesDPoPDowngrade(t *testing.T) {
	cleanEnvironment(t)
	fixture := newTLSFixture(t, http.NotFoundHandler())
	t.Setenv("OID4VCI_DPOP", "false")
	_, err := newRuntime(runtimeConfig{Profile: "haip", Directory: privateTempDir(t), TLSRoots: fixture.certPath, IssuerRoots: fixture.certPath, VerifierRoots: fixture.certPath}, slog.New(slog.DiscardHandler))
	require.ErrorIs(t, err, wallet.ErrConfig)
}

func cleanEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{"OID4VCI_CLIENT_CONFIG", "OID4VCI_CLIENT_PRIVATE_JWK", "OID4VCI_CLIENT_ID", "OID4VCI_AUTHORIZATION_SERVER", "OID4VCI_CLIENT_ASSERTION_AUDIENCE", "OID4VCI_ALLOW_INSECURE_KEY_PERMS", "OID4VCI_DPOP"} {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
}
