package ldpvc_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/fixture"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
)

func FuzzLDPVC(f *testing.F) {
	raw, err := json.Marshal(document())
	if err != nil {
		f.Fatal(err)
	}
	private, ok := fixture.Key(f, jose.EdDSA).(ed25519.PrivateKey)
	if !ok {
		f.Fatal("EdDSA fixture did not supply an ed25519.PrivateKey")
	}
	signed, err := dataintegrity.SignEdDSARDFC2022(raw, dataintegrity.ProofOptions{VerificationMethod: issuerMethod, ProofPurpose: dataintegrity.ProofPurposeAssertionMethod, Created: fixture.Now}, dataintegrity.Contexts(), func(input []byte) ([]byte, error) { return ed25519.Sign(private, input), nil })
	if err != nil {
		f.Fatal(err)
	}
	f.Add(signed)
	f.Add(raw)
	f.Add([]byte(`{"@context":"https://untrusted.example/context"}`))
	f.Add([]byte(`null`))
	format, err := ldpvc.New(ldpvc.Options{})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		parsed, err := format.Parse(t.Context(), raw)
		if err != nil {
			if !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("unclassified LDP VC error: %v", err)
			}
			return
		}
		if !bytes.Equal(parsed.Raw(), raw) || parsed.Format != "ldp_vc" || len(parsed.Types) == 0 {
			t.Fatal("accepted LDP VC lost raw, format or types")
		}
		if _, err := credential.NewParsedCredential(raw, parsed); err != nil {
			t.Fatalf("accepted invalid parsed credential: %v", err)
		}
	})
}
