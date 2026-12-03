// Package soft is a key.Store that holds ECDSA and Ed25519 private keys in process memory.
package soft

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
)

// Store holds software keys; the zero value is an empty Store, safe for concurrent use.
type Store struct {
	mu   sync.Mutex
	keys map[string]entry
}

type entry struct {
	alg    key.Algorithm
	signer crypto.Signer
}

var _ key.Store = (*Store)(nil)

// Algorithms reports every algorithm key defines.
func (s *Store) Algorithms(context.Context) ([]key.Algorithm, error) {
	return key.Algorithms(), nil
}

// Generate creates spec.Count keys. Requests with key storage or user
// authentication requirements return [key.ErrUnsupported].
func (s *Store) Generate(_ context.Context, spec key.Spec) ([]key.Ref, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if len(spec.Storage) > 0 || len(spec.UserAuthentication) > 0 {
		return nil, fmt.Errorf("soft: software keys meet no key_storage or user_authentication requirement: %w", key.ErrUnsupported)
	}
	refs := make([]key.Ref, 0, spec.Count)
	entries := make([]entry, 0, spec.Count)
	for range spec.Count {
		signer, err := generate(spec.Algorithm)
		if err != nil {
			return nil, fmt.Errorf("soft: generate %s: %w", spec.Algorithm, err)
		}
		ref, err := newRef(jose.JSONWebKey{Key: signer.Public()}, spec.Algorithm)
		if err != nil {
			return nil, fmt.Errorf("soft: encode %s key: %w", spec.Algorithm, err)
		}
		refs = append(refs, ref)
		entries = append(entries, entry{alg: spec.Algorithm, signer: signer})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range refs {
		s.set(r.ID, entries[i])
	}
	return refs, nil
}

// Import loads a private JWK and returns its public reference. It is intended
// for fixed example and test keys.
func (s *Store) Import(privateJWK []byte) (key.Ref, error) {
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON(privateJWK); err != nil {
		return key.Ref{}, fmt.Errorf("soft: parse JWK: %w", err)
	}
	signer, ok := jwk.Key.(crypto.Signer)
	if !ok || jwk.IsPublic() || !jwk.Valid() {
		return key.Ref{}, errors.New("soft: JWK holds no private signing key")
	}
	alg, err := key.AlgorithmOf(signer.Public())
	if err != nil {
		return key.Ref{}, err
	}
	if err := checkPublicMatchesPrivate(signer); err != nil {
		return key.Ref{}, err
	}
	if jwk.Algorithm != "" && key.Algorithm(jwk.Algorithm) != alg {
		return key.Ref{}, fmt.Errorf("soft: JWK alg %q does not match its %s key", jwk.Algorithm, alg)
	}
	ref, err := newRef(jwk.Public(), alg)
	if err != nil {
		return key.Ref{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.set(ref.ID, entry{alg: alg, signer: signer})
	return ref, nil
}

// Sign signs message with the stored key, returning ECDSA signatures in IEEE P1363 form.
// An unknown id returns [key.ErrInvalidated], and an algorithm mismatch returns [key.ErrUnsupported].
func (s *Store) Sign(_ context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	s.mu.Lock()
	e, ok := s.keys[id]
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("soft: key %q: %w", id, key.ErrInvalidated)
	}
	if alg != e.alg {
		return nil, fmt.Errorf("soft: key %q is %s, not %s: %w", id, e.alg, alg, key.ErrUnsupported)
	}
	if alg == key.AlgorithmEdDSA {
		sig, err := e.signer.Sign(rand.Reader, message, crypto.Hash(0))
		if err != nil {
			return nil, fmt.Errorf("soft: sign with %q: %w", id, err)
		}
		return sig, nil
	}
	h := alg.Hash().New()
	h.Write(message)
	der, err := e.signer.Sign(rand.Reader, h.Sum(nil), alg.Hash())
	if err != nil {
		return nil, fmt.Errorf("soft: sign with %q: %w", id, err)
	}
	sig, err := jws.P1363FromDER(jose.SignatureAlgorithm(alg), der)
	if err != nil {
		return nil, fmt.Errorf("soft: signature from %q: %w", id, err)
	}
	return sig, nil
}

// Delete removes the keys; unknown IDs are ignored.
func (s *Store) Delete(_ context.Context, ids ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		delete(s.keys, id)
	}
	return nil
}

func (s *Store) set(id string, e entry) {
	if s.keys == nil {
		s.keys = map[string]entry{}
	}
	s.keys[id] = e
}

func generate(alg key.Algorithm) (crypto.Signer, error) {
	if alg == key.AlgorithmEdDSA {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		return private, err
	}
	if curve := alg.Curve(); curve != nil {
		return ecdsa.GenerateKey(curve, rand.Reader)
	}
	return nil, fmt.Errorf("soft: generate %q: %w", alg, key.ErrUnsupported)
}

// checkPublicMatchesPrivate refuses an EC JWK whose x and y are not d·G; go-jose checks this for Ed25519 only.
func checkPublicMatchesPrivate(signer crypto.Signer) error {
	k, ok := signer.(*ecdsa.PrivateKey)
	if !ok {
		return nil
	}
	scalar, err := k.Bytes()
	if err != nil {
		return fmt.Errorf("soft: EC private key: %w", err)
	}
	derived, err := ecdsa.ParseRawPrivateKey(k.Curve, scalar)
	if err != nil {
		return fmt.Errorf("soft: EC private key: %w", err)
	}
	if !derived.PublicKey.Equal(&k.PublicKey) {
		return errors.New("soft: JWK x and y do not belong to its d")
	}
	return nil
}

// newRef names a key by its RFC 7638 thumbprint, so importing the same key twice yields one entry.
func newRef(public jose.JSONWebKey, alg key.Algorithm) (key.Ref, error) {
	raw, err := public.MarshalJSON()
	if err != nil {
		return key.Ref{}, fmt.Errorf("soft: encode public JWK: %w", err)
	}
	p, err := key.ParsePublicKey(raw)
	if err != nil {
		return key.Ref{}, fmt.Errorf("soft: public JWK: %w", err)
	}
	id, err := p.Thumbprint()
	if err != nil {
		return key.Ref{}, err
	}
	return key.Ref{ID: id, Public: p, Algorithm: alg}, nil
}
