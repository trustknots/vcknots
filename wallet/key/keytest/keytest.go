// Package keytest is the contract kit every key.Store adapter runs.
package keytest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/key"
)

var message = []byte("keytest signing input")

// TestStore tests s against the key.Store contract for every algorithm s reports.
func TestStore(t *testing.T, s key.Store) {
	t.Helper()
	algs, err := s.Algorithms(t.Context())
	if err != nil || len(algs) == 0 {
		t.Fatalf("Algorithms = %v, %v; want at least one", algs, err)
	}
	for _, alg := range algs {
		t.Run(string(alg), func(t *testing.T) {
			if !slices.Contains(key.Algorithms(), alg) {
				t.Fatalf("Algorithms reports %q, which the contract does not define", alg)
			}
			testAlgorithm(t, s, alg)
		})
	}
	t.Run("invalid Spec", func(t *testing.T) {
		for name, spec := range map[string]key.Spec{
			"Count 0": {Algorithm: algs[0], Count: 0, Use: key.UseCredentialBinding},
			"Use 0":   {Algorithm: algs[0], Count: 1},
		} {
			refs, err := s.Generate(t.Context(), spec)
			switch {
			case err == nil:
				t.Errorf("%s: Generate = %d keys; want the Spec refused", name, len(refs))
			case errors.Is(err, key.ErrUnsupported), errors.Is(err, key.ErrCancelled), errors.Is(err, key.ErrInvalidated), errors.Is(err, key.ErrKeyType), errors.Is(err, errconfig.ErrConfig):
				t.Errorf("%s: Generate error %v is a key sentinel; want the caller's fault, as Spec.Validate reports it", name, err)
			}
		}
	})
}

func testAlgorithm(t *testing.T, s key.Store, alg key.Algorithm) {
	ctx := t.Context()
	spec := key.Spec{Algorithm: alg, Count: 3, Use: key.UseCredentialBinding}
	first, err := s.Generate(ctx, spec)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	second, err := s.Generate(ctx, spec)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(first) != spec.Count || len(second) != spec.Count {
		t.Fatalf("Generate(Count %d) returned %d and %d keys", spec.Count, len(first), len(second))
	}
	refs := slices.Concat(first, second)
	t.Run("empty Delete", func(t *testing.T) {
		if err := s.Delete(t.Context()); err != nil {
			t.Fatalf("empty Delete: %v", err)
		}
	})
	ids, thumbprints := map[string]bool{}, map[string]bool{}
	for _, r := range refs {
		if r.ID == "" || ids[r.ID] {
			t.Fatalf("Generate returned empty or repeated ID %q", r.ID)
		}
		ids[r.ID] = true
		if r.Algorithm != alg {
			t.Errorf("Ref %s Algorithm = %q, want %q", r.ID, r.Algorithm, alg)
		}
		tp, err := r.Public.Thumbprint()
		if err != nil || thumbprints[tp] {
			t.Fatalf("Ref %s Public: thumbprint %q, %v; want a distinct public key", r.ID, tp, err)
		}
		thumbprints[tp] = true
		sig, err := s.Sign(ctx, r.ID, alg, message)
		if err != nil {
			t.Fatalf("Sign %s: %v", r.ID, err)
		}
		if err := verify(alg, r.Public, sig); err != nil {
			t.Errorf("Ref %s signature %x does not verify over the message: %v", r.ID, sig, err)
		}
	}

	// Every contract algorithm, not only the reported ones, so a single-algorithm Store is still checked.
	// An undefined name: a Store must refuse it rather than sign with a default hash.
	for _, other := range append(key.Algorithms(), "keytest-undefined") {
		if other == alg {
			continue
		}
		if _, err := s.Sign(ctx, first[0].ID, other, message); !errors.Is(err, key.ErrUnsupported) {
			t.Errorf("Sign with %s on a %s key: %v, want ErrUnsupported", other, alg, err)
		}
	}

	for range 2 {
		if err := s.Delete(ctx, first[0].ID, first[1].ID); err != nil {
			t.Fatalf("Delete: %v", err)
		}
	}
	for i, r := range refs {
		_, err := s.Sign(ctx, r.ID, alg, message)
		if deleted := i < 2; deleted && !errors.Is(err, key.ErrInvalidated) {
			t.Errorf("Sign %s after Delete: %v, want ErrInvalidated", r.ID, err)
		} else if !deleted && err != nil {
			t.Errorf("Sign %s, which was not deleted: %v", r.ID, err)
		}
	}
}

// verify checks that sig is a JOSE signature over message under alg by the key p names.
func verify(alg key.Algorithm, p key.PublicKey, sig []byte) error {
	pub, err := p.CryptoKey()
	if err != nil {
		return err
	}
	switch pub := pub.(type) {
	case ed25519.PublicKey:
		if alg != key.AlgorithmEdDSA {
			break
		}
		if !ed25519.Verify(pub, message, sig) {
			return errors.New("ed25519.Verify failed")
		}
		return nil
	case *ecdsa.PublicKey:
		if pub.Curve != alg.Curve() {
			return errors.New("public key is on " + pub.Curve.Params().Name)
		}
		size := alg.SignatureSize()
		if len(sig) != size {
			return errors.New("signature is not IEEE P1363 r||s of the curve's size")
		}
		h := alg.Hash().New()
		h.Write(message)
		r, s := new(big.Int).SetBytes(sig[:size/2]), new(big.Int).SetBytes(sig[size/2:])
		if !ecdsa.Verify(pub, h.Sum(nil), r, s) {
			return errors.New("ecdsa.Verify failed")
		}
		return nil
	}
	return fmt.Errorf("public key %T has the wrong type for %s", pub, alg)
}
