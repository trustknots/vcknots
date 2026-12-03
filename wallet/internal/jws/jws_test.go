package jws_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
)

// signer signs like a platform key store: ECDSA in DER, converted with P1363FromDER.
func signer(t *testing.T, alg jose.SignatureAlgorithm, private crypto.Signer) jws.SignFunc {
	return func(message []byte) ([]byte, error) {
		if _, ok := private.(ed25519.PrivateKey); ok {
			return private.Sign(nil, message, crypto.Hash(0))
		}
		hash := key.Algorithm(alg).Hash()
		h := hash.New()
		h.Write(message)
		der, err := private.Sign(rand.Reader, h.Sum(nil), hash)
		if err != nil {
			t.Fatal(err)
		}
		return jws.P1363FromDER(alg, der)
	}
}

func TestRoundTrip(t *testing.T) {
	payload := []byte(`{"iss":"https://issuer.example"}`)
	for _, alg := range []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.ES512, jose.EdDSA} {
		key := fixture.Key(t, alg)
		token, err := jws.Sign(alg, map[string]any{"typ": "dc+sd-jwt", "kid": "k1"}, payload, signer(t, alg, key))
		if err != nil {
			t.Fatalf("%s: Sign: %v", alg, err)
		}
		signed, err := jws.Parse(token, []jose.SignatureAlgorithm{alg})
		if err != nil {
			t.Fatalf("%s: Parse: %v", alg, err)
		}
		if signed.Header.KeyID != "k1" || signed.Header.ExtraHeaders["typ"] != "dc+sd-jwt" {
			t.Errorf("%s: header = %+v", alg, signed.Header)
		}
		got, err := signed.Verify(key.Public())
		if err != nil || !bytes.Equal(got, payload) {
			t.Errorf("%s: Verify = %s, %v", alg, got, err)
		}

		head, _, _ := strings.Cut(token, ".")
		for range 10 {
			again, err := jws.Sign(alg, map[string]any{"typ": "dc+sd-jwt", "kid": "k1"}, payload, signer(t, alg, key))
			if err != nil || !strings.HasPrefix(again, head+".") {
				t.Fatalf("%s: header encoding changed between Sign calls: %s vs %s (%v)", alg, head, again, err)
			}
		}
		forged, err := jws.Parse(head+"."+base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"x"}`))+token[strings.LastIndex(token, "."):], []jose.SignatureAlgorithm{alg})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := forged.Verify(key.Public()); !errors.Is(err, jws.ErrSignature) {
			t.Errorf("%s: changed payload: Verify error = %v; want ErrSignature", alg, err)
		}
	}
}

func TestSignRefuses(t *testing.T) {
	key := fixture.Key(t, jose.ES256)
	for _, name := range []string{"alg", "crit", "b64"} {
		_, err := jws.Sign(jose.ES256, map[string]any{name: "x"}, []byte("{}"), signer(t, jose.ES256, key))
		assertArgumentError(t, err)
	}
	for _, n := range []int{63, 65} {
		sign := func([]byte) ([]byte, error) { return make([]byte, n), nil }
		_, err := jws.Sign(jose.ES256, nil, []byte("{}"), sign)
		assertArgumentError(t, err)
	}
}

func TestVerifyKeyTypes(t *testing.T) {
	ed := fixture.Key(t, jose.EdDSA)
	es := fixture.Key(t, jose.ES256)
	for _, tt := range []struct {
		name string
		alg  jose.SignatureAlgorithm
		key  crypto.Signer
		pub  crypto.PublicKey
	}{
		{"short Ed25519 key", jose.EdDSA, ed, ed25519.PublicKey{1, 2}},
		{"nil RSA key", jose.EdDSA, ed, (*rsa.PublicKey)(nil)},
		{"nil ECDSA key", jose.ES256, es, (*ecdsa.PublicKey)(nil)},
		{"ECDSA key without a curve", jose.ES256, es, &ecdsa.PublicKey{}},
		{"JWK wrapper", jose.EdDSA, ed, &jose.JSONWebKey{Key: ed.Public()}},
		{"ECDSA key by value", jose.ES256, es, *fixture.As[*ecdsa.PublicKey](es.Public())},
	} {
		token, err := jws.Sign(tt.alg, nil, []byte("{}"), signer(t, tt.alg, tt.key))
		if err != nil {
			t.Fatal(err)
		}
		signed, err := jws.Parse(token, []jose.SignatureAlgorithm{tt.alg})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signed.Verify(tt.pub); !errors.Is(err, jws.ErrKey) {
			t.Errorf("%s: Verify error = %v; want ErrKey", tt.name, err)
		}
	}
}

func TestParseRefusesCritAndB64(t *testing.T) {
	key := fixture.As[ed25519.PrivateKey](fixture.Key(t, jose.EdDSA))
	token := func(header string) string {
		input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte("{}"))
		return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(input)))
	}
	allowed := []jose.SignatureAlgorithm{jose.EdDSA}
	signed, err := jws.Parse(token(`{"alg":"EdDSA"}`), allowed)
	if err != nil {
		t.Fatalf("plain header: Parse: %v", err)
	}
	if _, err := signed.Verify(key.Public()); err != nil {
		t.Fatalf("plain header: Verify: %v", err)
	}
	for _, header := range []string{
		`{"alg":"EdDSA","crit":["exp"],"exp":1}`,
		`{"alg":"EdDSA","crit":["b64"],"b64":false}`,
		`{"alg":"EdDSA","b64":false}`,
		`{"alg":"EdDSA","b64":true}`,
		`{"alg":"EdDSA","crit":null}`,
	} {
		if _, err := jws.Parse(token(header), allowed); !errors.Is(err, jws.ErrMalformed) {
			t.Errorf("%s: Parse error does not match ErrMalformed", header)
		}
	}
}

func joseSign(t *testing.T, alg jose.SignatureAlgorithm, key any) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := s.Sign([]byte(`{"iss":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	token, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestVerifyAlgAllowList(t *testing.T) {
	es384 := fixture.Key(t, jose.ES384)
	es384Token := joseSign(t, jose.ES384, es384)
	every := []jose.SignatureAlgorithm{"none", jose.HS256, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA, jose.RS256, jose.PS256}
	refused := []struct {
		name    string
		token   string
		allowed []jose.SignatureAlgorithm
	}{
		{"none", base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + ".e30.", every},
		{"none beside a case-variant ALG", base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","ALG":"ES256"}`)) + ".e30.", every},
		{"HS256", joseSign(t, jose.HS256, bytes.Repeat([]byte{1}, 32)), every},
		{"ES384 outside the list", es384Token, []jose.SignatureAlgorithm{jose.ES256}},
	}
	for _, tt := range refused {
		if _, err := jws.Parse(tt.token, tt.allowed); !errors.Is(err, jws.ErrAlgorithm) {
			t.Errorf("%s: Parse error = %v; want ErrAlgorithm", tt.name, err)
		}
	}

	signed, err := jws.Parse(es384Token, []jose.SignatureAlgorithm{jose.ES384})
	if err != nil {
		t.Fatalf("ES384 in the list: %v", err)
	}
	if _, err := signed.Verify(es384.Public()); err != nil {
		t.Errorf("ES384 in the list: Verify: %v", err)
	}
}

func TestParseRSAAlgorithms(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, key.MinRSABits)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512} {
		signed, err := jws.Parse(joseSign(t, alg, private), jws.Algorithms())
		if err != nil {
			t.Errorf("%s: Parse: %v", alg, err)
			continue
		}
		if _, err := signed.Verify(&private.PublicKey); err != nil {
			t.Errorf("%s: Verify: %v", alg, err)
		}
	}
}

func TestRSAFloor(t *testing.T) {
	for _, tt := range []struct {
		bits int
		ok   bool
	}{{1024, false}, {2048, true}} {
		private, err := rsa.GenerateKey(rand.Reader, tt.bits)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := jws.Parse(joseSign(t, jose.RS256, private), []jose.SignatureAlgorithm{jose.RS256})
		if err != nil {
			t.Fatal(err)
		}
		certDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &private.PublicKey, private)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			t.Fatal(err)
		}
		for _, pub := range []crypto.PublicKey{&private.PublicKey, cert.PublicKey} {
			_, err = signed.Verify(pub)
			if tt.ok && err != nil {
				t.Errorf("%d-bit key: Verify: %v", tt.bits, err)
			}
			if !tt.ok && (!errors.Is(err, jws.ErrKey) || !errors.Is(err, key.ErrKeyType)) {
				t.Errorf("%d-bit key: Verify = %v, want ErrKey and ErrKeyType", tt.bits, err)
			}
		}

	}
}

func TestMalformedCompact(t *testing.T) {
	for _, token := range []string{
		"!.e30.", "bm90IGpzb24.e30.", "eyJhbGciOiJFZERTQSJ9.!.*",
		`{"protected":"eyJhbGciOiJFZERTQSJ9","payload":"e30","signature":"AA"}`,
		" eyJhbGciOiJFZERTQSJ9.e30.AA", "eyJhbGciOiJFZERTQSJ9.e30.AA ",
		"eyJhbGciOiJFZERTQSJ9. e30.AA", "eyJhbGciOiJFZERTQSJ9.e30.A\tA",
	} {
		if _, err := jws.Parse(token, []jose.SignatureAlgorithm{jose.EdDSA}); !errors.Is(err, jws.ErrMalformed) {
			t.Errorf("Parse(%q) = %v, want ErrMalformed", token, err)
		}
	}
}

func TestParseRefusesLineBreaks(t *testing.T) {
	private := fixture.Key(t, jose.EdDSA)
	token := joseSign(t, jose.EdDSA, private)
	allowed := []jose.SignatureAlgorithm{jose.EdDSA}
	message, err := jws.Parse(token, allowed)
	if err != nil {
		t.Fatal(err)
	}
	if payload, err := message.Verify(private.Public()); err != nil || string(payload) != `{"iss":"x"}` {
		t.Fatalf("valid control: Verify = %s, %v", payload, err)
	}
	for _, lineBreak := range []struct{ name, value string }{{"CR", "\r"}, {"LF", "\n"}, {"CRLF", "\r\n"}} {
		for _, position := range []struct {
			name   string
			offset int
		}{
			{"header", 1},
			{"payload", strings.IndexByte(token, '.') + 2},
			{"signature", strings.LastIndexByte(token, '.') + 2},
			{"leading", 0},
			{"trailing", len(token)},
		} {
			t.Run(lineBreak.name+"/"+position.name, func(t *testing.T) {
				raw := token[:position.offset] + lineBreak.value + token[position.offset:]
				if _, err := jws.Parse(raw, allowed); !errors.Is(err, jws.ErrMalformed) {
					t.Fatalf("Parse = %v, want ErrMalformed", err)
				}
			})
		}
	}
}

func TestParseRefusesPaddingBits(t *testing.T) {
	private := fixture.Key(t, jose.EdDSA)
	token, err := jws.Sign(jose.EdDSA, map[string]any{"kid": "k1"}, []byte(`{"iss":"x"}`), signer(t, jose.EdDSA, private))
	if err != nil {
		t.Fatal(err)
	}
	allowed := []jose.SignatureAlgorithm{jose.EdDSA}
	message, err := jws.Parse(token, allowed)
	if err != nil {
		t.Fatal(err)
	}
	if payload, err := message.Verify(private.Public()); err != nil || string(payload) != `{"iss":"x"}` {
		t.Fatalf("valid control: Verify = %s, %v", payload, err)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	parts := [3]string(strings.Split(token, "."))
	for i, name := range []string{"header", "payload", "signature"} {
		t.Run(name, func(t *testing.T) {
			segment := parts[i]
			if len(segment)%4 != 2 && len(segment)%4 != 3 {
				t.Fatal("fixture segment has no unused padding bits")
			}
			variant := parts
			variant[i] = segment[:len(segment)-1] + string(alphabet[strings.IndexByte(alphabet, segment[len(segment)-1])|1])
			if _, err := jws.Parse(strings.Join(variant[:], "."), allowed); !errors.Is(err, jws.ErrMalformed) {
				t.Fatalf("Parse = %v, want ErrMalformed", err)
			}
		})
	}
}

func TestSignKeepsStoreCause(t *testing.T) {
	_, err := jws.Sign(jose.EdDSA, nil, []byte("{}"), func([]byte) ([]byte, error) { return nil, key.ErrCancelled })
	if !errors.Is(err, key.ErrCancelled) || errors.Is(err, jws.ErrSignature) {
		t.Fatalf("Sign: %v", err)
	}
	_, err = jws.Sign(jose.RS256, nil, nil, func([]byte) ([]byte, error) { return make([]byte, 64), nil })
	assertArgumentError(t, err)
}

func TestSignNilSigner(t *testing.T) {
	_, err := jws.Sign(jose.EdDSA, nil, nil, nil)
	assertArgumentError(t, err)
}

func assertArgumentError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("argument or port fault succeeded")
	}
	for _, sentinel := range []error{jws.ErrAlgorithm, jws.ErrKey, jws.ErrSignature, jws.ErrMalformed, wallet.ErrConfig, key.ErrKeyType, key.ErrCancelled, key.ErrInvalidated, key.ErrUnsupported} {
		if errors.Is(err, sentinel) {
			t.Fatalf("argument or port fault %v matches %v", err, sentinel)
		}
	}
}

func TestX5CIsUnverifiedCopy(t *testing.T) {
	private := fixture.Key(t, jose.EdDSA)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: fixture.Now, NotAfter: fixture.Now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jws.Sign(jose.EdDSA, map[string]any{"x5c": []string{base64.StdEncoding.EncodeToString(der)}}, []byte(`{}`), signer(t, jose.EdDSA, private))
	if err != nil {
		t.Fatal(err)
	}
	message, err := jws.Parse(raw, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		t.Fatal(err)
	}
	chain := message.X5C()
	if len(chain) != 1 || !bytes.Equal(chain[0], der) {
		t.Fatalf("chain = %x", chain)
	}
	chain[0][0] ^= 1
	if !bytes.Equal(message.X5C()[0], der) {
		t.Fatal("caller changed the parsed chain")
	}
}
