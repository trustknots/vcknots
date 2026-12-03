package federation

import (
	json "encoding/json/v2"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
)

func FuzzFederationIssuerJWKS(f *testing.F) {
	f.Add([]byte(`{"jwks":{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"key","use":"sig","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}}`), "key")
	f.Add([]byte(`{"jwks_uri":"https://issuer.example/jwks"}`), "")
	f.Add([]byte(`null`), "")
	f.Fuzz(func(t *testing.T, raw []byte, kid string) {
		var metadata map[string]any
		if err := json.Unmarshal(raw, &metadata); err != nil {
			return
		}
		keys, err := signingKeys(metadata, kid)
		if err != nil {
			if !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("unclassified federation JWKS error: %v", err)
			}
			return
		}
		if len(keys) == 0 {
			t.Fatal("empty federation signing keys accepted")
		}
		for _, key := range keys {
			if _, err := key.Thumbprint(); err != nil {
				t.Fatalf("invalid federation signing key accepted: %v", err)
			}
		}
	})
}
