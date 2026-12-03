package keytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/key"
)

func TestES512VerifierRefusesOtherEncodings(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jose.JSONWebKey{Key: priv.Public()}.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum512(message)
	der, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	// r needs a leading zero byte so that dropping it gives the 131 bytes a minimal-length encoding emits.
	var p1363 []byte
	for p1363 == nil || p1363[0] != 0 {
		r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		p1363 = make([]byte, 132)
		r.FillBytes(p1363[:66])
		s.FillBytes(p1363[66:])
	}
	if err := verify(key.AlgorithmES512, public, p1363); err != nil {
		t.Fatalf("132-byte P1363 signature: %v", err)
	}
	for name, sig := range map[string][]byte{"131-byte": p1363[1:], "DER": der} {
		if err := verify(key.AlgorithmES512, public, sig); err == nil || !strings.Contains(err.Error(), "IEEE P1363") {
			t.Errorf("%s signature: %v, want the P1363 length refusal", name, err)
		}
	}
}
