package jws_test

import (
	"bytes"
	"encoding/asn1"
	"math/big"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/internal/jws"
)

func der(t *testing.T, ints ...*big.Int) []byte {
	t.Helper()
	var out []byte
	var err error
	switch len(ints) {
	case 2:
		out, err = asn1.Marshal(struct{ R, S *big.Int }{ints[0], ints[1]})
	case 3:
		out, err = asn1.Marshal(struct{ R, S, X *big.Int }{ints[0], ints[1], ints[2]})
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestP1363FromDER(t *testing.T) {
	n := func(b []byte) *big.Int { return new(big.Int).SetBytes(b) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	full := bytes.Repeat([]byte{0x11}, 32)
	high := append([]byte{0x80}, bytes.Repeat([]byte{0x22}, 31)...)
	short := bytes.Repeat([]byte{0x33}, 31)
	shorter := bytes.Repeat([]byte{0x44}, 30)
	p521 := append([]byte{0x01}, bytes.Repeat([]byte{0x55}, 65)...)

	converted := []struct {
		name string
		alg  jose.SignatureAlgorithm
		der  []byte
		want []byte
	}{
		{"short r and s are left-padded", jose.ES256, der(t, n(short), n(shorter)), cat([]byte{0}, short, []byte{0, 0}, shorter)},
		{"high-bit r loses its DER sign byte", jose.ES256, der(t, n(high), n(full)), cat(high, full)},
		{"ES384", jose.ES384, der(t, n(short), n(full)), cat(make([]byte, 17), short, make([]byte, 16), full)},
		{"ES512 with 521-bit integers", jose.ES512, der(t, n(p521), n(short)), cat(p521, make([]byte, 35), short)},
	}
	for _, tt := range converted {
		if got, err := jws.P1363FromDER(tt.alg, tt.der); err != nil || !bytes.Equal(got, tt.want) {
			t.Errorf("%s: P1363FromDER = %x, %v; want %x", tt.name, got, err, tt.want)
		}
	}

	good := der(t, n(full), n(full))
	refused := []struct {
		name string
		alg  jose.SignatureAlgorithm
		der  []byte
	}{
		{"r wider than the curve", jose.ES256, der(t, n(append([]byte{1}, full...)), n(full))},
		{"negative s", jose.ES256, der(t, n(full), big.NewInt(-1))},
		{"zero r", jose.ES256, der(t, big.NewInt(0), n(full))},
		{"non-canonical DER (trailing byte)", jose.ES256, append(bytes.Clone(good), 0)},
		{"non-minimal length", jose.ES256, append([]byte{0x30, 0x81, good[1]}, good[2:]...)},
		{"third INTEGER", jose.ES256, der(t, n(full), n(full), big.NewInt(1))},
		{"not DER", jose.ES256, []byte{1, 2, 3}},
		{"EdDSA", jose.EdDSA, good},
		{"RS256", jose.RS256, good},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			_, err := jws.P1363FromDER(tt.alg, tt.der)
			assertArgumentError(t, err)
		})
	}

	rawRefused := []struct {
		name string
		alg  jose.SignatureAlgorithm
		size int
	}{
		{"ES256 63 bytes", jose.ES256, 63},
		{"ES256 65 bytes", jose.ES256, 65},
		{"ES384 of ES256 length", jose.ES384, 64},
		{"EdDSA 63 bytes", jose.EdDSA, 63},
	}
	for _, tt := range rawRefused {
		t.Run(tt.name, func(t *testing.T) {
			_, err := jws.P1363(tt.alg, make([]byte, tt.size))
			assertArgumentError(t, err)
		})
	}

	// A signer may reuse its buffer once the call returns, so the result never aliases the input.
	for _, alg := range []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA} {
		raw := bytes.Repeat([]byte{1}, 64)
		got, err := jws.P1363(alg, raw)
		if err != nil {
			t.Fatal(err)
		}
		raw[0] = 2
		if got[0] != 1 {
			t.Errorf("raw %s: the result aliases the input", alg)
		}
	}
}
