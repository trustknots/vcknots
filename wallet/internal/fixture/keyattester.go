package fixture

import (
	"crypto/ed25519"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"maps"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
)

// KeyAttester signs D.1 attestations with an Ed25519 test key.
type KeyAttester struct{ Key ed25519.PrivateKey }

// Sign binds every public key to claims and returns a key-attestation+jwt.
func (a KeyAttester) Sign(public []key.PublicKey, claims map[string]any) (string, error) {
	payload := maps.Clone(claims)
	keys := make([]jsontext.Value, len(public))
	for i, p := range public {
		keys[i] = jsontext.Value(p.JWK())
	}
	payload["attested_keys"] = keys
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return jws.Sign(jose.EdDSA, map[string]any{"typ": "key-attestation+jwt"}, raw, func(message []byte) ([]byte, error) { return ed25519.Sign(a.Key, message), nil })
}
