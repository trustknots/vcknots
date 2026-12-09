package soft

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"sync"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/key"
)

var es256 = key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding}

func (s *Store) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.keys)
}

// A retry that loses the race to commit keeps none of the keys it generated.
func TestParallelAllocateKeepsOneBatch(t *testing.T) {
	s := new(Store)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := s.Allocate(t.Context(), "issuance", es256); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := s.count(); n != es256.Count {
		t.Fatalf("Store holds %d keys after parallel retries, want %d", n, es256.Count)
	}
	if err := s.Release(t.Context(), "issuance"); err != nil {
		t.Fatal(err)
	}
	if n := s.count(); n != 0 {
		t.Fatalf("Store holds %d keys after Release, want 0", n)
	}
}

// fixedSigners returns the signers in order and then fails with cause.
func fixedSigners(cause error, signers ...crypto.Signer) func(key.Algorithm) (crypto.Signer, error) {
	return func(key.Algorithm) (crypto.Signer, error) {
		if len(signers) == 0 {
			return nil, cause
		}
		next := signers[0]
		signers = signers[1:]
		return next, nil
	}
}

func newSigner(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAllocateRefusesWholeBatch(t *testing.T) {
	cause := errors.New("entropy unavailable")
	held, imported, twice := newSigner(t), newSigner(t), newSigner(t)
	for name, tc := range map[string]struct {
		signers []crypto.Signer
		want    error
	}{
		"second key fails":          {[]crypto.Signer{newSigner(t)}, cause},
		"same key twice":            {[]crypto.Signer{twice, twice}, nil},
		"key of another allocation": {[]crypto.Signer{newSigner(t), held}, nil},
		"imported key":              {[]crypto.Signer{imported, newSigner(t)}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			s := new(Store)
			s.newSigner = fixedSigners(nil, held)
			if _, err := s.Allocate(t.Context(), "other", key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding}); err != nil {
				t.Fatal(err)
			}
			raw, err := jose.JSONWebKey{Key: imported}.MarshalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Import(raw); err != nil {
				t.Fatal(err)
			}
			s.newSigner = fixedSigners(cause, tc.signers...)
			refs, err := s.Allocate(t.Context(), "issuance", es256)
			if err == nil || refs != nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("Allocate = %d keys, %v; want no Ref and cause %v", len(refs), err, tc.want)
			}
			if n := s.count(); n != 2 {
				t.Fatalf("Store holds %d keys, want only the other allocation's and the imported one", n)
			}
			// Nothing was committed, so the id is still free and Release leaves the others alone.
			s.newSigner = nil
			if _, err := s.Allocate(t.Context(), "issuance", es256); err != nil {
				t.Fatalf("Allocate after the refused batch: %v", err)
			}
			if err := s.Release(t.Context(), "issuance"); err != nil {
				t.Fatal(err)
			}
			if n := s.count(); n != 2 {
				t.Fatalf("Store holds %d keys after Release, want 2", n)
			}
		})
	}
}

func TestAllocateKeepsCauses(t *testing.T) {
	s := new(Store)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if refs, err := s.Allocate(ctx, "issuance", es256); !errors.Is(err, context.Canceled) || refs != nil {
		t.Errorf("Allocate with a cancelled context = %d keys, %v; want context.Canceled", len(refs), err)
	}
	// Cancelled while the batch is generated: nothing is committed.
	ctx, cancel = context.WithCancel(t.Context())
	s.newSigner = func(alg key.Algorithm) (crypto.Signer, error) {
		cancel()
		return generate(alg)
	}
	if refs, err := s.Allocate(ctx, "issuance", es256); !errors.Is(err, context.Canceled) || refs != nil {
		t.Errorf("Allocate cancelled during generation = %d keys, %v; want context.Canceled", len(refs), err)
	}
	s.newSigner = nil
	protected := es256
	protected.Storage = []string{"iso_18045_high"}
	if refs, err := s.Allocate(t.Context(), "issuance", protected); !errors.Is(err, key.ErrUnsupported) {
		t.Errorf("Allocate with key_storage = %d keys, %v; want ErrUnsupported", len(refs), err)
	}
	if n := s.count(); n != 0 {
		t.Fatalf("Store holds %d keys after refused calls, want 0", n)
	}
	if _, err := s.Allocate(t.Context(), "issuance", es256); err != nil {
		t.Fatalf("Allocate after refused calls: %v", err)
	}
}

// Release that completes while Allocate generates its batch leaves no key and no Ref.
func TestReleaseDuringGenerationKeepsNoKey(t *testing.T) {
	s := new(Store)
	s.newSigner = func(alg key.Algorithm) (crypto.Signer, error) {
		if err := s.Release(t.Context(), "issuance"); err != nil {
			t.Fatal(err)
		}
		return generate(alg)
	}
	refs, err := s.Allocate(t.Context(), "issuance", es256)
	if !errors.Is(err, key.ErrInvalidated) || refs != nil {
		t.Fatalf("Allocate with Release during generation = %d keys, %v; want no Ref and ErrInvalidated", len(refs), err)
	}
	if n := s.count(); n != 0 {
		t.Fatalf("Store holds %d keys, want 0", n)
	}
}

// Only Release changes a key an allocation owns; Import of the same private key cannot take it over.
func TestImportLeavesAllocatedKeys(t *testing.T) {
	owned, kept := newSigner(t), newSigner(t)
	s := new(Store)
	s.newSigner = fixedSigners(nil, owned)
	refs, err := s.Allocate(t.Context(), "issuance", key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []*ecdsa.PrivateKey{owned, kept, kept} {
		raw, err := jose.JSONWebKey{Key: private}.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Import(raw)
		if private == owned && err == nil {
			t.Fatal("Import of an allocated key succeeded; want it refused")
		} else if private != owned && err != nil {
			t.Fatalf("Import of an unowned key: %v", err)
		}
	}
	if owner := s.keys[refs[0].ID].allocation; owner != "issuance" {
		t.Fatalf("allocated key owner = %q after Import, want issuance", owner)
	}
	if err := s.Release(t.Context(), "issuance"); err != nil {
		t.Fatal(err)
	}
	if n := s.count(); n != 1 {
		t.Fatalf("Store holds %d keys after Release, want only the imported one", n)
	}
}
