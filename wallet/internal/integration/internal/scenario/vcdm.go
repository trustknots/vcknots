package scenario

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/testkit"
)

// VCWithStatus signs a VCDM credential with the supplied status entries.
func VCWithStatus(t *testing.T, format string, entries any) []byte {
	t.Helper()
	doc := map[string]any{"@context": []any{"https://www.w3.org/ns/credentials/v2", "https://w3id.org/security/data-integrity/v2"}, "type": []any{"VerifiableCredential"}, "issuer": "https://issuer.example", "credentialSubject": map[string]any{"name": "Ada"}, "credentialStatus": entries}
	private := testkit.RequireType[ed25519.PrivateKey](t, fixture.Key(t, jose.EdDSA))
	sign := func(message []byte) ([]byte, error) { return ed25519.Sign(private, message), nil }
	if format == "jwt_vc_json" {
		payload, err := json.Marshal(map[string]any{"vc": doc})
		if err != nil {
			t.Fatal(err)
		}
		compact, err := jws.Sign(jose.EdDSA, map[string]any{"kid": "https://issuer.example/key"}, payload, sign)
		if err != nil {
			t.Fatal(err)
		}
		return []byte(compact)
	}
	document, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := dataintegrity.SignEdDSARDFC2022(document, dataintegrity.ProofOptions{VerificationMethod: "https://issuer.example/key", ProofPurpose: dataintegrity.ProofPurposeAssertionMethod, Created: fixture.Now.Add(-time.Minute)}, dataintegrity.Contexts(), sign)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
