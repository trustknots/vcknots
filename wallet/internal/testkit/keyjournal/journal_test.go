package keyjournal_test

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/key/keytest"
)

func TestStoreContract(t *testing.T) {
	keytest.TestStore(t, keyjournal.New(filepath.Join(t.TempDir(), "keys.json")))
}

func TestAllocatorContract(t *testing.T) {
	keytest.TestAllocator(t, keyjournal.New(filepath.Join(t.TempDir(), "keys.json")))
}

func TestMemberSignsAfterReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	first := keyjournal.New(path)
	ctx := t.Context()
	const allocation key.AllocationID = "holder"
	refs, err := first.Allocate(ctx, allocation, key.Spec{Use: key.UseCredentialBinding, Algorithm: key.AlgorithmES256, Count: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Retire(ctx, allocation, refs[0].ID); err != nil {
		t.Fatal(err)
	}

	reopened := keyjournal.New(path)
	message := []byte("independent reopen")
	if _, err := reopened.Sign(ctx, refs[0].ID, key.AlgorithmES256, message); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("retired key = %v, want ErrInvalidated", err)
	}
	signature, err := reopened.Sign(ctx, refs[1].ID, key.AlgorithmES256, message)
	if err != nil || len(signature) != 64 {
		t.Fatalf("live sibling signature length = %d, error = %v", len(signature), err)
	}
	public, err := refs[1].Public.CryptoKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, ok := public.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("live sibling public key = %T", public)
	}
	digest := sha256.Sum256(message)
	if !ecdsa.Verify(signer, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("live sibling produced an invalid signature")
	}
}
