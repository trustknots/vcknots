package jwtvc

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
)

func FuzzJWTVC(f *testing.F) {
	f.Add([]byte(`{"iss":"https://issuer.example","vc":{"type":["VerifiableCredential"],"issuer":"https://issuer.example","credentialSubject":{"id":"did:example:holder"}}}`))
	f.Add([]byte(`{"vc":null}`))
	f.Add([]byte(""))
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, input := range [][]byte{raw, []byte(header + "." + base64.RawURLEncoding.EncodeToString(raw) + ".AA")} {
			parsed, err := (Format{}).Parse(t.Context(), input)
			if err != nil {
				if !errors.Is(err, credential.ErrMalformed) {
					t.Fatalf("unclassified JWT VC error: %v", err)
				}
				continue
			}
			if !bytes.Equal(parsed.Raw(), input) || parsed.Format != "jwt_vc_json" || len(parsed.Types) == 0 {
				t.Fatal("accepted JWT VC lost raw, format or types")
			}
			if _, err := credential.NewParsedCredential(input, parsed); err != nil {
				t.Fatalf("accepted invalid parsed credential: %v", err)
			}
		}
	})
}
