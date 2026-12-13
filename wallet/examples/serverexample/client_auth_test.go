package serverexample

import (
	"crypto"
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
)

const serverClientsPath = "../../../server/samples/oauth-clients.json"

func TestLoadClientAuth_ReadsCommittedSampleConfiguration(t *testing.T) {
	keys := &soft.Store{}
	o, err := LoadClientAuth(keys, "https://localhost:8443")
	require.NoError(t, err)
	assert.Equal(t, DefaultClientID, o.ClientID)
	require.NotNil(t, o.PrivateKeyJWT)
	assert.Equal(t, "https://authz.example.com", o.PrivateKeyJWT.Audience)
	assert.Equal(t, "https://localhost:8443", o.PrivateKeyJWT.AuthorizationServer)
	assert.Equal(t, "client-key-1", o.PrivateKeyJWT.KeyID)
	assert.Equal(t, key.AlgorithmES256, o.PrivateKeyJWT.Key.Algorithm)
	assert.Equal(t, oid4vci.DPoPPolicyRequired, o.DPoP)
	assert.Equal(t, key.AlgorithmES256, o.DPoPAlgorithm)

	signature, err := keys.Sign(t.Context(), o.PrivateKeyJWT.Key.ID, key.AlgorithmES256, []byte("registered signing key"))
	require.NoError(t, err)
	assert.Len(t, signature, 64)
}

func TestSampleClientConfig_MatchesServerRegistration(t *testing.T) {
	o, err := LoadClientAuth(&soft.Store{}, "https://localhost:8443")
	require.NoError(t, err)
	data, err := os.ReadFile(serverClientsPath)
	require.NoError(t, err)
	var document struct {
		Clients []struct {
			ClientID  string             `json:"client_id"`
			Method    string             `json:"token_endpoint_auth_method"`
			Algorithm string             `json:"token_endpoint_auth_signing_alg"`
			Audience  string             `json:"client_assertion_audience"`
			JWKS      jose.JSONWebKeySet `json:"jwks"`
		} `json:"clients"`
	}
	require.NoError(t, json.Unmarshal(data, &document))
	for _, client := range document.Clients {
		if client.ClientID != o.ClientID {
			continue
		}
		assert.Equal(t, "private_key_jwt", client.Method)
		assert.Equal(t, "ES256", client.Algorithm)
		assert.Equal(t, o.PrivateKeyJWT.Audience, client.Audience)
		for _, public := range client.JWKS.Keys {
			if public.KeyID != o.PrivateKeyJWT.KeyID {
				continue
			}
			require.True(t, public.IsPublic())
			thumb, err := public.Thumbprint(crypto.SHA256)
			require.NoError(t, err)
			var imported jose.JSONWebKey
			require.NoError(t, imported.UnmarshalJSON(o.PrivateKeyJWT.Key.Public.JWK()))
			actual, err := imported.Thumbprint(crypto.SHA256)
			require.NoError(t, err)
			assert.Equal(t, thumb, actual, "registered key in %s", serverClientsPath)
			return
		}
	}
	t.Fatalf("sample client/key not registered in %s", serverClientsPath)
}

func TestLoadClientAuth_RefusesChangedRegistration(t *testing.T) {
	registration, err := os.ReadFile(DefaultClientConfigPath)
	require.NoError(t, err)
	private, err := os.ReadFile(DefaultClientPrivateJWKPath)
	require.NoError(t, err)
	for _, field := range []string{"client_id", "token_endpoint_auth_method", "token_endpoint_auth_signing_alg", "client_assertion_audience", "private_public_mismatch", "key_ops"} {
		t.Run(field, func(t *testing.T) {
			var document map[string]any
			require.NoError(t, json.Unmarshal(registration, &document))
			client := document["clients"].([]any)[0].(map[string]any) //nolint:errcheck // The fixture contains an array of client objects.
			switch field {
			case "private_public_mismatch":
				other, err := (&soft.Store{}).Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
				require.NoError(t, err)
				var fields map[string]any
				require.NoError(t, json.Unmarshal(other[0].Public.JWK(), &fields))
				registered := client["jwks"].(map[string]any)["keys"].([]any)[0].(map[string]any) //nolint:errcheck // The client fixture contains a JWKS object with a key object.
				registered["x"], registered["y"] = fields["x"], fields["y"]
			case "key_ops":
				client["jwks"].(map[string]any)["keys"].([]any)[0].(map[string]any)["key_ops"] = []string{"encrypt"} //nolint:errcheck // The client fixture contains a JWKS object with a key object.
			default:
				client[field] = ""
			}
			changed, err := json.Marshal(document)
			require.NoError(t, err)
			_, err = loadClientAuth(changed, private, &soft.Store{}, "https://localhost:8443")
			require.ErrorIs(t, err, wallet.ErrConfig)
		})
	}
}

func TestNewHTTPClientRefusesUnsupportedDefaultTransport(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = nil

	client, err := NewHTTPClient("")
	require.ErrorIs(t, err, wallet.ErrConfig)
	require.Nil(t, client)
}
