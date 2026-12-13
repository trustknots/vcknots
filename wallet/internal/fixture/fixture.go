// Package fixture holds fixed keys, a fixed time and a TLS server for this module's tests.
package fixture

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha512"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/key"
)

// Now is the fixed instant used by tests.
var Now = time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)

// Key returns the fixed private key for alg, one of key's algorithms; each call returns the same key.
func Key(t testing.TB, alg jose.SignatureAlgorithm) crypto.Signer {
	t.Helper()
	seed := sha512.Sum512([]byte("vcknots testutil " + string(alg)))
	if alg == jose.EdDSA {
		return ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
	}
	curve := key.Algorithm(alg).Curve()
	if curve == nil {
		t.Fatalf("fixture.Key: no key for %q", alg)
	}
	size := (curve.Params().BitSize + 7) / 8
	scalar := make([]byte, size)
	copy(scalar[max(0, size-len(seed)):], seed[:])
	scalar[0] &= 0x7f // keeps the scalar below the group order of every curve here
	private, err := ecdsa.ParseRawPrivateKey(curve, scalar)
	if err != nil {
		t.Fatalf("fixture.Key(%s): %v", alg, err)
	}
	return private
}

// NewTLSServer starts an HTTPS test server for handler, closed when t ends, and returns it with a client that trusts it.
func NewTLSServer(t testing.TB, handler http.Handler) (*httptest.Server, *http.Client) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	return server, server.Client()
}

// As asserts the type of a known test fixture value.
func As[T any](value any) T {
	typed, ok := value.(T)
	if !ok {
		panic(fmt.Sprintf("fixture: got %T, want %T", value, *new(T)))
	}
	return typed
}
