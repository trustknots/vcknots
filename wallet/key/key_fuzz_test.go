package key

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

func FuzzPublicKey(f *testing.F) {
	f.Add([]byte(`{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`))
	f.Add([]byte(`{"kty":"oct","k":"AA"}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := ParsePublicKey(raw)
		if err != nil {
			return
		}
		if !bytes.Equal(p.JWK(), raw) {
			t.Fatal("accepted JWK changed")
		}
		var jwk jose.JSONWebKey
		if err := jwk.UnmarshalJSON(raw); err != nil || !jwk.IsPublic() {
			t.Fatalf("accepted a non-public JWK: %v", err)
		}
		sum, err := jwk.Thumbprint(crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		thumb, err := p.Thumbprint()
		if err != nil || thumb != base64.RawURLEncoding.EncodeToString(sum) {
			t.Fatalf("thumbprint differs: %v", err)
		}
		encoded, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var restored PublicKey
		if err := json.Unmarshal(encoded, &restored); err != nil || !bytes.Equal(p.JWK(), restored.JWK()) {
			t.Fatalf("stored public key round trip: %v", err)
		}
		var members map[string]json.RawMessage
		if err := json.Unmarshal(raw, &members); err != nil {
			t.Fatal(err)
		}
		members["d"] = json.RawMessage(`"AA"`)
		private, err := json.Marshal(members)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePublicKey(private); err == nil {
			t.Fatal("private member accepted")
		}
	})
}

func FuzzStoredPublicKey(f *testing.F) {
	f.Add([]byte(`{"JWK":{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}`))
	f.Add([]byte(`{"JWK":{"kty":"oct","k":"AA"}}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var public PublicKey
		if err := json.Unmarshal(raw, &public); err != nil {
			return
		}
		encoded, err := json.Marshal(public)
		if err != nil {
			t.Fatalf("accepted stored public key cannot encode: %v", err)
		}
		var again PublicKey
		if err := json.Unmarshal(encoded, &again); err != nil || !bytes.Equal(public.JWK(), again.JWK()) {
			t.Fatalf("stored public key round trip differs: %v", err)
		}
	})
}
