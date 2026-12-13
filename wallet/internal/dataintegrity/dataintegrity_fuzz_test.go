package dataintegrity

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
)

func FuzzJSONLD(f *testing.F) {
	f.Add([]byte(`{"@context":"https://www.w3.org/ns/credentials/v2","type":["VerifiableCredential"],"issuer":"did:example:issuer","credentialSubject":{"id":"did:example:holder"}}`))
	f.Add([]byte(`{"@context":"https://untrusted.example/context","type":"Example"}`))
	f.Add([]byte(`{"n":9007199254740993}`))
	f.Add([]byte(`null`))
	contexts := Contexts()
	f.Fuzz(func(t *testing.T, raw []byte) {
		expanded, err := Expand(raw, contexts)
		if err != nil {
			if !errors.Is(err, ErrInvalidDocument) && !errors.Is(err, ErrContextNotPinned) {
				t.Fatalf("unclassified JSON-LD error: %v", err)
			}
			return
		}
		object, _, err := parseObject(raw)
		if err != nil {
			t.Fatalf("accepted invalid I-JSON object: %v", err)
		}
		encoded, err := json.Marshal(object)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Expand(encoded, contexts)
		if err != nil || !reflect.DeepEqual(expanded, again) {
			t.Fatalf("JSON-LD re-encoding changed expansion: %v", err)
		}
	})
}

func FuzzDataIntegrityProof(f *testing.F) {
	private := fixture.As[ed25519.PrivateKey](fixture.Key(f, jose.EdDSA))
	contexts := Contexts()
	seed, err := SignEdDSARDFC2022([]byte(`{"@context":["https://www.w3.org/ns/credentials/v2","https://w3id.org/security/data-integrity/v2"],"type":"VerifiableCredential","issuer":"did:example:issuer","credentialSubject":{"id":"did:example:holder"}}`), ProofOptions{VerificationMethod: "did:example:issuer#key", ProofPurpose: ProofPurposeAssertionMethod, Created: fixture.Now}, contexts, func(input []byte) ([]byte, error) { return ed25519.Sign(private, input), nil })
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{"proof":{"type":"DataIntegrityProof","proofValue":"zAA"}}`))
	f.Add([]byte(`null`))
	options := VerifyOptions{ProofPurpose: ProofPurposeAssertionMethod, VerificationMethod: "did:example:issuer#key", Now: fixture.Now}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if err := VerifyEdDSARDFC2022(raw, contexts, []ed25519.PublicKey{fixture.As[ed25519.PublicKey](private.Public())}, options); err != nil {
			return
		}
		if err := VerifyEdDSARDFC2022(raw, contexts, nil, options); err == nil {
			t.Fatal("proof verified without a key")
		}
		object, _, err := parseObject(raw)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(object)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyEdDSARDFC2022(encoded, contexts, []ed25519.PublicKey{fixture.As[ed25519.PublicKey](private.Public())}, options); err != nil {
			t.Fatalf("proof changed after JSON re-encoding: %v", err)
		}
	})
}
