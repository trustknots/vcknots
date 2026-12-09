package serverexample

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"os"
	"slices"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
)

type sampleRegistration struct {
	ClientID  string `json:"client_id"`
	Method    string `json:"token_endpoint_auth_method"`
	Algorithm string `json:"token_endpoint_auth_signing_alg"`
	Audience  string `json:"client_assertion_audience"`
	JWKS      struct {
		Keys []jsontext.Value `json:"keys"`
	} `json:"jwks"`
}

type sampleJWK struct {
	KeyID      string   `json:"kid"`
	Use        string   `json:"use"`
	Algorithm  string   `json:"alg"`
	Operations []string `json:"key_ops"`
}

// LoadClientAuth uses the public example key, which is intended only for samples.
func LoadClientAuth(keys *soft.Store, authorizationServer string) (oid4vci.Options, error) {
	registration, err := os.ReadFile(DefaultClientConfigPath)
	if err != nil {
		return oid4vci.Options{}, err
	}
	private, err := os.ReadFile(DefaultClientPrivateJWKPath)
	if err != nil {
		return oid4vci.Options{}, err
	}
	return loadClientAuth(registration, private, keys, authorizationServer)
}

func loadClientAuth(registration, private []byte, keys *soft.Store, authorizationServer string) (oid4vci.Options, error) {
	fail := func(err error) (oid4vci.Options, error) {
		return oid4vci.Options{}, fmt.Errorf("%w: sample client registration: %w", wallet.ErrConfig, err)
	}
	var document struct {
		Clients []sampleRegistration `json:"clients"`
	}
	if err := json.Unmarshal(registration, &document, json.RejectUnknownMembers(true)); err != nil {
		return fail(err)
	}
	if len(document.Clients) != 1 {
		return fail(fmt.Errorf("expected one registered sample client"))
	}
	client := document.Clients[0]
	if client.ClientID != DefaultClientID || client.Method != "private_key_jwt" || client.Algorithm != "ES256" || client.Audience == "" || len(client.JWKS.Keys) != 1 {
		return fail(fmt.Errorf("expected the registered ES256 private_key_jwt sample client and audience"))
	}
	public, err := key.ParsePublicKey(client.JWKS.Keys[0])
	if err != nil {
		return fail(err)
	}
	var publicFields sampleJWK
	if err := json.Unmarshal(client.JWKS.Keys[0], &publicFields); err != nil {
		return fail(err)
	}
	if publicFields.KeyID == "" || publicFields.Algorithm != client.Algorithm || publicFields.Use != "" && publicFields.Use != "sig" || publicFields.Operations != nil && !slices.Contains(publicFields.Operations, "verify") {
		return fail(fmt.Errorf("registered JWK is not an ES256 verification key"))
	}
	var privateSet struct {
		Keys []jsontext.Value `json:"keys"`
	}
	if err := json.Unmarshal(private, &privateSet, json.RejectUnknownMembers(true)); err != nil {
		return fail(err)
	}
	if len(privateSet.Keys) != 1 {
		return fail(fmt.Errorf("expected one private sample key"))
	}
	var privateFields sampleJWK
	if err := json.Unmarshal(privateSet.Keys[0], &privateFields); err != nil {
		return fail(err)
	}
	if privateFields.KeyID != publicFields.KeyID || privateFields.Algorithm != client.Algorithm || privateFields.Use != "" && privateFields.Use != "sig" || privateFields.Operations != nil && !slices.Contains(privateFields.Operations, "sign") {
		return fail(fmt.Errorf("private JWK does not name the registered signing key"))
	}
	imported, err := keys.Import(privateSet.Keys[0])
	if err != nil {
		return fail(err)
	}
	registeredThumbprint, err := public.Thumbprint()
	if err != nil {
		return fail(err)
	}
	importedThumbprint, err := imported.Public.Thumbprint()
	if err != nil {
		return fail(err)
	}
	if importedThumbprint != registeredThumbprint || imported.Algorithm != key.AlgorithmES256 {
		return fail(fmt.Errorf("private key does not match the public registration"))
	}
	return oid4vci.Options{
		Keys: keys, ClientID: client.ClientID, RequireClientAuthentication: true, DPoP: oid4vci.DPoPPolicyRequired,
		// The sample server omits its DPoP advertisement; this explicit pin never overrides an advertised contradiction.
		DPoPAlgorithm: key.AlgorithmES256,
		PrivateKeyJWT: &oid4vci.PrivateKeyJWTConfig{AuthorizationServer: authorizationServer, Audience: client.Audience, KeyID: publicFields.KeyID, Key: imported},
	}, nil
}
