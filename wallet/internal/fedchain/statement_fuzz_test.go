package fedchain

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

func FuzzEntityStatement(f *testing.F) {
	f.Add([]byte(`{"iss":"https://entity.example","sub":"https://entity.example","iat":1767323045,"exp":1767326645,"jwks":{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}}`))
	f.Add([]byte(`{"iss":"https://entity.example","sub":"https://entity.example","iat":1,"exp":1,"jwks":{"keys":[{}]}}`))
	f.Add([]byte(`null`))
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"entity-statement+jwt"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, compact := range []string{string(raw), header + "." + base64.RawURLEncoding.EncodeToString(raw) + ".AA"} {
			statement, err := parseStatement(compact)
			if err != nil {
				if !errors.Is(err, ErrInvalidChain) {
					t.Fatalf("unclassified entity statement error: %v", err)
				}
			} else if statement.Issuer == "" || statement.Subject == "" || statement.iat.Sign() <= 0 || statement.exp.Cmp(statement.iat) <= 0 {
				t.Fatal("invalid entity statement claims accepted")
			}
			configuration, err := parseConfiguration(compact, "https://entity.example")
			if err != nil {
				if !errors.Is(err, ErrUnresolved) {
					t.Fatalf("unclassified entity configuration error: %v", err)
				}
			} else if configuration.raw != compact {
				t.Fatal("configuration JWT changed")
			}
		}
	})
}

func FuzzFederationTrustAnchor(f *testing.F) {
	f.Add([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"key","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`))
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		anchor, err := NewTrustAnchor("https://anchor.example", raw)
		if err != nil {
			if !errors.Is(err, errconfig.ErrConfig) {
				t.Fatalf("unclassified trust anchor error: %v", err)
			}
			return
		}
		if anchor.entityID != "https://anchor.example" || len(anchor.keys.Keys) == 0 {
			t.Fatal("incomplete trust anchor accepted")
		}
		kids := map[string]bool{}
		for _, key := range anchor.keys.Keys {
			if key.KeyID == "" || kids[key.KeyID] || !key.IsPublic() {
				t.Fatal("invalid trust anchor key accepted")
			}
			kids[key.KeyID] = true
		}
	})
}
