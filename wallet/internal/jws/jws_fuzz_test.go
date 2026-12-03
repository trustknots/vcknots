package jws

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/key"
)

func FuzzCompactJWS(f *testing.F) {
	for _, header := range []string{`{"alg":"EdDSA"}`, `{"alg":"ES256","typ":"kb+jwt"}`, `{"alg":"none"}`, `{"alg":"EdDSA","crit":["x"]}`, `{"alg":"EdDSA","b64":false}`} {
		f.Add(base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30.AA")
	}
	f.Add("")
	f.Fuzz(func(t *testing.T, compact string) {
		m, err := Parse(compact, Algorithms())
		if err != nil {
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrAlgorithm) {
				t.Fatalf("unclassified parse error: %v", err)
			}
			return
		}
		parts := strings.Split(compact, ".")
		if len(parts) != 3 || !slices.Contains(Algorithms(), jose.SignatureAlgorithm(m.Header.Algorithm)) {
			t.Fatal("accepted compact shape or algorithm")
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil || !bytes.Equal(payload, m.UnverifiedPayload()) {
			t.Fatalf("payload differs: %v", err)
		}
		if _, err := m.Verify(nil); !errors.Is(err, ErrKey) {
			t.Fatalf("nil verification key: %v", err)
		}
	})
}

func FuzzDERSignature(f *testing.F) {
	seed, err := asn1.Marshal(struct{ R, S *big.Int }{big.NewInt(1), big.NewInt(2)})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed, uint8(0))
	f.Add([]byte(""), uint8(1))
	f.Fuzz(func(t *testing.T, der []byte, index uint8) {
		alg := []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.ES512, jose.EdDSA}[index%4]
		raw, err := P1363FromDER(alg, der)
		if err != nil {
			return
		}
		if alg == jose.EdDSA || len(raw) != int(key.Algorithm(alg).SignatureSize()) {
			t.Fatal("invalid DER signature shape accepted")
		}
		half := len(raw) / 2
		value := struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:half]), new(big.Int).SetBytes(raw[half:])}
		encoded, err := asn1.Marshal(value)
		if err != nil || !bytes.Equal(encoded, der) || value.R.Sign() <= 0 || value.S.Sign() <= 0 {
			t.Fatalf("DER signature round trip differs: %v", err)
		}
	})
}
