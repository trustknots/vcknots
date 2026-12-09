package soft_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"pgregory.net/rapid"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/key/keytest"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
)

func TestContract(t *testing.T) {
	keytest.TestStore(t, new(soft.Store))
}

func generateOne(t *testing.T, s *soft.Store, alg key.Algorithm) key.Ref {
	t.Helper()
	refs, err := s.Generate(t.Context(), key.Spec{Algorithm: alg, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatalf("Generate %s: %v", alg, err)
	}
	return refs[0]
}

// signJWS returns a compact JWS signed by the store and checks it with go-jose against the Ref's public key.
func signJWS(t *testing.T, s *soft.Store, r key.Ref) ([]byte, error) {
	t.Helper()
	var sig []byte
	compact, err := jws.Sign(jose.SignatureAlgorithm(r.Algorithm), nil, []byte(`{"n":1}`), func(m []byte) ([]byte, error) {
		var err error
		sig, err = s.Sign(t.Context(), r.ID, r.Algorithm, m)
		return sig, err
	})
	if err != nil {
		t.Fatalf("jws.Sign %s: %v", r.Algorithm, err)
	}
	parsed, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(r.Algorithm)})
	if err != nil {
		t.Fatalf("go-jose parse %s: %v", r.Algorithm, err)
	}
	public, err := r.Public.CryptoKey()
	if err != nil {
		t.Fatalf("public JWK: %v", err)
	}
	_, err = parsed.Verify(public)
	return sig, err
}

func TestSignaturesVerifyWithGoJOSE(t *testing.T) {
	s := new(soft.Store)
	for _, alg := range key.Algorithms() {
		t.Run(string(alg), func(t *testing.T) {
			if _, err := signJWS(t, s, generateOne(t, s, alg)); err != nil {
				t.Errorf("go-jose refused the %s signature: %v", alg, err)
			}
		})
	}
}

// A P1363 r with a leading zero byte must stay left-padded to 32 bytes; about 1 in 256 signatures has one.
func TestShortRVerifies(t *testing.T) {
	s := new(soft.Store)
	r := generateOne(t, s, key.AlgorithmES256)
	for range 20000 {
		sig, err := signJWS(t, s, r)
		if err != nil {
			t.Fatalf("go-jose refused signature %x: %v", sig, err)
		}
		if sig[0] == 0 {
			return
		}
	}
	t.Fatal("no short-r signature in 20000 attempts")
}

func TestGenerateRefuses(t *testing.T) {
	s := new(soft.Store)
	for name, spec := range map[string]key.Spec{
		"key_storage":         {Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding, Protection: key.Protection{Storage: []string{"iso_18045_high"}}},
		"user_authentication": {Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding, Protection: key.Protection{UserAuthentication: []string{"iso_18045_high"}}},
		"RS256":               {Algorithm: "RS256", Count: 1, Use: key.UseCredentialBinding},
	} {
		if refs, err := s.Generate(t.Context(), spec); !errors.Is(err, key.ErrUnsupported) {
			t.Errorf("%s: Generate = %v, %v; want ErrUnsupported", name, refs, err)
		}
	}
}

func privateJWK(t *testing.T, private any, alg, kid string) []byte {
	t.Helper()
	raw, err := jose.JSONWebKey{Key: private, Algorithm: alg, KeyID: kid}.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestImport(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		jwk  []byte
		want key.Algorithm
	}{
		{privateJWK(t, p256, "ES256", "fixed-p256"), key.AlgorithmES256},
		{privateJWK(t, p521, "", ""), key.AlgorithmES512},
		{privateJWK(t, ed, "EdDSA", ""), key.AlgorithmEdDSA},
	} {
		s := new(soft.Store)
		r, err := s.Import(tc.jwk)
		if err != nil {
			t.Fatalf("Import %s: %v", tc.want, err)
		}
		if r.Algorithm != tc.want {
			t.Errorf("Import Algorithm = %q, want %q", r.Algorithm, tc.want)
		}
		if _, err := signJWS(t, s, r); err != nil {
			t.Errorf("imported %s key: go-jose refused its signature: %v", tc.want, err)
		}
	}

	var public jose.JSONWebKey
	s := new(soft.Store)
	r, err := s.Import(privateJWK(t, p256, "ES256", "fixed-p256"))
	if err != nil {
		t.Fatal(err)
	}
	if err := public.UnmarshalJSON(r.Public.JWK()); err != nil || public.KeyID != "fixed-p256" {
		t.Errorf("imported Ref kid = %q, %v; want the JWK's kid", public.KeyID, err)
	}
}

func TestImportRefuses(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, jwk := range map[string][]byte{
		"x/y not d·G":  swapPublic(t, privateJWK(t, p256, "ES256", ""), privateJWK(t, other, "ES256", "")),
		"public only":  privateJWK(t, &p256.PublicKey, "ES256", ""),
		"alg mismatch": privateJWK(t, p256, "ES384", ""),
		"not JSON":     []byte("{"),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := new(soft.Store).Import(jwk)
			if err == nil {
				t.Fatal("invalid Import succeeded")
			}
			for _, expected := range []error{wallet.ErrConfig, key.ErrUnsupported, key.ErrKeyType, key.ErrInvalidated, key.ErrCancelled} {
				if errors.Is(err, expected) {
					t.Fatalf("Import argument fault %v matches %v", err, expected)
				}
			}
		})
	}
}

func TestImportUnsupportedRSA(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, err = new(soft.Store).Import(privateJWK(t, rsaKey, "RS256", ""))
	if !errors.Is(err, key.ErrUnsupported) {
		t.Fatalf("unsupported RSA key: %v", err)
	}
}

// swapPublic returns private with the x and y members of from.
func swapPublic(t *testing.T, private, from []byte) []byte {
	t.Helper()
	var p, f map[string]any
	if err := json.Unmarshal(private, &p); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(from, &f); err != nil {
		t.Fatal(err)
	}
	p["x"], p["y"] = f["x"], f["y"]
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

var signerType = reflect.TypeFor[crypto.Signer]()

// checkNoPrivateMaterial checks that v exposes no private signer through its exported fields.
func checkNoPrivateMaterial(v reflect.Value, path string) error {
	if !v.IsValid() {
		return nil
	}
	if t := v.Type(); t.Implements(signerType) || reflect.PointerTo(t).Implements(signerType) {
		return fmt.Errorf("%s is a %s", path, t)
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		return checkNoPrivateMaterial(v.Elem(), path)
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Type().Field(i); f.IsExported() {
				if err := checkNoPrivateMaterial(v.Field(i), path+"."+f.Name); err != nil {
					return err
				}
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			if err := checkNoPrivateMaterial(v.Index(i), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func TestNoExportedPrivateMaterial(t *testing.T) {
	s := new(soft.Store)
	var refs []key.Ref
	for _, alg := range key.Algorithms() {
		refs = append(refs, generateOne(t, s, alg))
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := s.Import(privateJWK(t, p256, "ES256", "k"))
	if err != nil {
		t.Fatal(err)
	}
	refs = append(refs, imported)

	if err := checkNoPrivateMaterial(reflect.ValueOf(s), "Store"); err != nil {
		t.Error(err)
	}
	if err := checkNoPrivateMaterial(reflect.ValueOf(refs), "refs"); err != nil {
		t.Error(err)
	}
	for _, r := range refs {
		// Thumbprint refuses a JWK with any private member (d, p, q, ...).
		if _, err := r.Public.Thumbprint(); err != nil {
			t.Errorf("Ref %s Public: %v", r.ID, err)
		}
	}
}

func TestConcurrentUse(t *testing.T) {
	s := new(soft.Store)
	ctx := context.Background()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			refs, err := s.Generate(ctx, key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding})
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := s.Sign(ctx, refs[0].ID, key.AlgorithmES256, []byte("m")); err != nil {
				t.Error(err)
			}
			if err := s.Delete(ctx, refs[0].ID); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

func TestAllocatorContract(t *testing.T) {
	keytest.TestAllocator(t, new(soft.Store))
}

func TestAllocationTraceProperty(t *testing.T) {
	s := new(soft.Store)
	rapid.Check(t, func(rt *rapid.T) { keytest.TraceAllocations(rt, s) })
}
