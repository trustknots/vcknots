package keytest_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"sync"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/key/keytest"
)

func TestStoreContract(t *testing.T) {
	keytest.TestStore(t, &fakeStore{keys: map[string]fakeKey{}})
}

type fakeKey struct {
	alg    key.Algorithm
	signer crypto.Signer
}

type fakeStore struct {
	mu   sync.Mutex
	next int
	keys map[string]fakeKey
}

func (s *fakeStore) Algorithms(context.Context) ([]key.Algorithm, error) {
	return key.Algorithms(), nil
}

func (s *fakeStore) Generate(_ context.Context, spec key.Spec) ([]key.Ref, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	refs := make([]key.Ref, 0, spec.Count)
	for range spec.Count {
		var signer crypto.Signer
		var err error
		switch curve := spec.Algorithm.Curve(); {
		case spec.Algorithm == key.AlgorithmEdDSA:
			_, signer, err = ed25519.GenerateKey(rand.Reader)
		case curve != nil:
			signer, err = ecdsa.GenerateKey(curve, rand.Reader)
		default:
			return nil, key.ErrUnsupported
		}
		if err != nil {
			return nil, err
		}
		jwk, err := jose.JSONWebKey{Key: signer.Public()}.MarshalJSON()
		if err != nil {
			return nil, err
		}
		s.next++
		id := fmt.Sprint(s.next)
		s.keys[id] = fakeKey{alg: spec.Algorithm, signer: signer}
		public, err := key.ParsePublicKey(jwk)
		if err != nil {
			return nil, err
		}
		refs = append(refs, key.Ref{ID: id, Public: public, Algorithm: spec.Algorithm})
	}
	return refs, nil
}

func (s *fakeStore) Sign(_ context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	s.mu.Lock()
	k, ok := s.keys[id]
	s.mu.Unlock()
	switch {
	case !ok:
		return nil, key.ErrInvalidated
	case alg != k.alg:
		return nil, key.ErrUnsupported
	}
	if alg == key.AlgorithmEdDSA {
		return k.signer.Sign(rand.Reader, message, crypto.Hash(0))
	}
	h := alg.Hash().New()
	h.Write(message)
	private, ok := k.signer.(*ecdsa.PrivateKey)
	if !ok {
		return nil, key.ErrUnsupported
	}
	r, sv, err := ecdsa.Sign(rand.Reader, private, h.Sum(nil))
	if err != nil {
		return nil, err
	}
	half := alg.SignatureSize() / 2
	out := make([]byte, 2*half)
	r.FillBytes(out[:half])
	sv.FillBytes(out[half:])
	return out, nil
}

func (s *fakeStore) Delete(_ context.Context, ids ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		delete(s.keys, id)
	}
	return nil
}
