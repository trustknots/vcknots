package key

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
)

const (
	ecX = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
	ecY = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
	// edX is the RFC 8037 Appendix A.2 Ed25519 public key.
	edX = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
)

const ecPublic = `{"kty":"EC","crv":"P-256","x":"` + ecX + `","y":"` + ecY + `"`

func TestParsePublicRefusals(t *testing.T) {
	shortEd := base64.RawURLEncoding.EncodeToString(decode(t, edX)[:31])
	for _, tt := range []struct {
		name, jwk   string
		unsupported bool
	}{
		{"EC with d", ecPublic + `,"d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}`, false},
		{"RSA with p", rfc7638 + `,"p":"AQ"}`, false},
		{"RSA with q", rfc7638 + `,"q":"AQ"}`, false},
		{"RSA with dp", rfc7638 + `,"dp":"AQ"}`, false},
		{"RSA with dq", rfc7638 + `,"dq":"AQ"}`, false},
		{"RSA with qi", rfc7638 + `,"qi":"AQ"}`, false},
		{"RSA with oth", rfc7638 + `,"oth":[{"r":"AQ","d":"AQ","t":"AQ"}]}`, false},
		{"EC with k", ecPublic + `,"k":"AQ"}`, false},
		{"EC curve without a point", `{"kty":"EC","crv":"P-256"}`, false},
		{"EC without y", `{"kty":"EC","crv":"P-256","x":"` + ecX + `"}`, false},
		{"EC point off the curve", `{"kty":"EC","crv":"P-256","x":"` + ecY + `","y":"` + ecX + `"}`, false},
		{"Ed25519 key of 31 bytes", `{"kty":"OKP","crv":"Ed25519","x":"` + shortEd + `"}`, false},
		{"no kty", `{"crv":"P-256","x":"` + ecX + `","y":"` + ecY + `"}`, false},
		{"kty null", `{"kty":null,"crv":"P-256","x":"` + ecX + `","y":"` + ecY + `"}`, false},
		{"kty not a string", `{"kty":1,"crv":"P-256","x":"` + ecX + `","y":"` + ecY + `"}`, false},
		{"EC without crv", `{"kty":"EC","x":"` + ecX + `","y":"` + ecY + `"}`, false},
		{"OKP crv not a string", `{"kty":"OKP","crv":["Ed25519"],"x":"` + edX + `"}`, false},
		{"kty oct", `{"kty":"oct","k":"GawgguFyGrWKav7AX4VKUg"}`, true},
		{"OKP X25519", `{"kty":"OKP","crv":"X25519","x":"` + edX + `"}`, true},
		{"EC secp256k1", `{"kty":"EC","crv":"secp256k1","x":"` + ecX + `","y":"` + ecY + `"}`, true},
		{"EC with the Ed25519 crv", `{"kty":"EC","crv":"Ed25519","x":"` + edX + `"}`, true},
	} {
		p, err := ParsePublicKey([]byte(tt.jwk))
		if err == nil || errors.Is(err, ErrKeyType) != tt.unsupported || errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: ParsePublicKey error %v; want a refusal, ErrKeyType %v", tt.name, err, tt.unsupported)
		}
		if tp, err := p.Thumbprint(); err == nil {
			t.Errorf("%s: refused JWK reached Thumbprint = %q", tt.name, tp)
		}
		if pub, err := p.CryptoKey(); err == nil {
			t.Errorf("%s: refused JWK reached CryptoKey = %T", tt.name, pub)
		}
		if jwk := p.JWK(); jwk != nil {
			t.Errorf("%s: refused JWK reached JWK = %s", tt.name, jwk)
		}
		var stored PublicKey
		if err := json.Unmarshal([]byte(`{"JWK":`+tt.jwk+`}`), &stored); err == nil || errors.Is(err, ErrKeyType) != tt.unsupported || errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: json.Unmarshal error %v; want a refusal, ErrKeyType %v", tt.name, err, tt.unsupported)
		}
		if _, err := stored.Thumbprint(); err == nil {
			t.Errorf("%s: refused stored JWK reached Thumbprint", tt.name)
		}
	}
}

func TestMarshalJSONRefusesZeroPublic(t *testing.T) {
	if b, err := json.Marshal(struct{ PublicKey PublicKey }{}); err == nil {
		t.Fatalf("json.Marshal(zero PublicKey) = %s; want a refusal, since UnmarshalJSON cannot read it back", b)
	}
}

func TestPublicOwnsItsJWK(t *testing.T) {
	in := []byte(ecPublic + `,"kid":"k1"}`)
	p, err := ParsePublicKey(in)
	if err != nil {
		t.Fatal(err)
	}
	want, err := p.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	in[2] = 'X'
	p.JWK()[2] = 'X'
	if got := string(p.JWK()); got != ecPublic+`,"kid":"k1"}` {
		t.Errorf("JWK = %s after writes to ParsePublicKey's input and to an earlier JWK result", got)
	}
	if got, err := p.Thumbprint(); err != nil || got != want {
		t.Errorf("Thumbprint = %q, %v; want %q", got, err, want)
	}
}

func TestCryptoKey(t *testing.T) {
	point := append([]byte{4}, append(decode(t, ecX), decode(t, ecY)...)...)
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey := &rsa.PublicKey{N: new(big.Int).SetBytes(decode(t, strings.Split(rfc7638, `"`)[7])), E: 65537}
	for _, tt := range []struct {
		name, jwk string
		want      interface{ Equal(crypto.PublicKey) bool }
	}{
		{"EC P-256", ecPublic + `}`, ec},
		{"OKP Ed25519", `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `"}`, ed25519.PublicKey(decode(t, edX))},
		{"RSA", rfc7638 + `}`, rsaKey},
	} {
		p, err := ParsePublicKey([]byte(tt.jwk))
		if err != nil {
			t.Fatalf("%s: ParsePublicKey: %v", tt.name, err)
		}
		got, err := p.CryptoKey()
		if err != nil || !tt.want.Equal(got) {
			t.Errorf("%s: CryptoKey = %v, %v; want %v", tt.name, got, err, tt.want)
		}
	}
}

func decode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSpecValidate(t *testing.T) {
	for _, use := range []Use{UseCredentialBinding, UseDPoP, UseClientInstance} {
		if err := (Spec{Algorithm: AlgorithmES256, Count: 1, Use: use}).Validate(); err != nil {
			t.Errorf("control: Use %d, Count 1: %v", use, err)
		}
	}
	for name, s := range map[string]Spec{
		"Count 0":            {Algorithm: AlgorithmES256, Count: 0, Use: UseCredentialBinding},
		"Count -1":           {Algorithm: AlgorithmES256, Count: -1, Use: UseCredentialBinding},
		"Use 0":              {Algorithm: AlgorithmES256, Count: 1},
		"Use after the last": {Algorithm: AlgorithmES256, Count: 1, Use: UseClientInstance + 1},
	} {
		err := s.Validate()
		if err == nil || errors.Is(err, ErrUnsupported) || errors.Is(err, ErrKeyType) || errors.Is(err, ErrCancelled) || errors.Is(err, ErrInvalidated) {
			t.Errorf("%s: Validate = %v; want a refusal that is not ErrUnsupported", name, err)
		}
	}
}

func TestSpecValidateUsesNameTable(t *testing.T) {
	name := useNames[UseDPoP]
	delete(useNames, UseDPoP)
	t.Cleanup(func() { useNames[UseDPoP] = name })

	if err := (Spec{Count: 1, Use: UseDPoP}).Validate(); err == nil {
		t.Error("Validate accepted a Use absent from the name table")
	}
	if data, err := UseDPoP.MarshalText(); err == nil {
		t.Errorf("MarshalText = %q; want refusal for a Use absent from the name table", data)
	}
}

// rfc7638 is the RFC 7638 section 3.1 key without its closing brace.
var rfc7638 = strings.Join([]string{
	`{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"`,
	`"e":"AQAB","alg":"RS256","kid":"2011-04-29"`,
}, ",")

func TestThumbprintRFC7638(t *testing.T) {
	p, err := ParsePublicKey([]byte(rfc7638 + `}`))
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.Thumbprint()
	if want := "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"; err != nil || got != want {
		t.Fatalf("Thumbprint = %q, %v; want %q", got, err, want)
	}
}

func TestParsePublicRSAFloor(t *testing.T) {
	for _, bits := range []int{1024, 2047, 2048} {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		raw := []byte(`{"kty":"RSA","n":"` + base64.RawURLEncoding.EncodeToString(n.Bytes()) + `","e":"AQAB"}`)
		_, err := ParsePublicKey(raw)
		if bits < 2048 {
			if !errors.Is(err, ErrKeyType) || errors.Is(err, ErrUnsupported) {
				t.Errorf("%d-bit key: %v, want ErrKeyType only", bits, err)
			}
		} else if err != nil {
			t.Errorf("%d-bit key: %v", bits, err)
		}
	}
}

func TestAlgorithmOf(t *testing.T) {
	for _, algorithm := range Algorithms() {
		t.Run(string(algorithm), func(t *testing.T) {
			var public crypto.PublicKey
			if algorithm == AlgorithmEdDSA {
				var err error
				public, _, err = ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				private, err := ecdsa.GenerateKey(algorithm.Curve(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				public = private.Public()
			}
			got, err := AlgorithmOf(public)
			if err != nil || got != algorithm {
				t.Fatalf("AlgorithmOf = %q, %v; want %q", got, err, algorithm)
			}
		})
	}
	for name, public := range map[string]crypto.PublicKey{"RSA": &rsa.PublicKey{}, "P224": &ecdsa.PublicKey{Curve: elliptic.P224()}, "nil": nil, "typed nil": (*ecdsa.PublicKey)(nil)} {
		t.Run(name, func(t *testing.T) {
			if got, err := AlgorithmOf(public); got != "" || !errors.Is(err, ErrUnsupported) {
				t.Fatalf("unsupported public key = %q, %v", got, err)
			}
		})
	}
}
