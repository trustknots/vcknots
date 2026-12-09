// Package soft is a key.Store and key.Allocator that holds ECDSA and Ed25519 private keys in process memory.
package soft

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
)

// Store holds software keys; the zero value is an empty Store, safe for concurrent use.
// Keys and allocations live only in process memory and do not survive a restart.
// A released allocation keeps a small record for the life of the Store, so that
// it stays fenced.
type Store struct {
	mu          sync.Mutex
	keys        map[string]entry
	allocations map[key.AllocationID]allocation
	newSigner   func(key.Algorithm) (crypto.Signer, error) // nil means generate
}

type entry struct {
	alg        key.Algorithm
	signer     crypto.Signer
	allocation key.AllocationID // the owner; empty for Generate and Import keys
}

// allocation is the batch an AllocationID created. A released or retired
// allocation keeps its Refs only to recognise its own keys.
type allocation struct {
	spec     key.Spec
	refs     []key.Ref
	released bool
	retired  map[string]bool
}

var (
	_ key.Store     = (*Store)(nil)
	_ key.Allocator = (*Store)(nil)
)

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
	refs, entries, err := s.create(spec)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.store(refs, entries); err != nil {
		return nil, err
	}
	return refs, nil
}

// Allocate creates spec.Count keys for id once, as Generate would, and returns
// that batch again on every retry with an equal Spec.
func (s *Store) Allocate(ctx context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	if id == "" {
		return nil, errors.New("soft: empty AllocationID")
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	refs, found, err := s.allocated(id, spec)
	s.mu.Unlock()
	if found {
		return refs, err
	}
	refs, entries, err := s.create(spec)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A concurrent call for id may have committed or released it meanwhile.
	if committed, found, err := s.allocated(id, spec); found {
		return committed, err
	}
	for i := range entries {
		entries[i].allocation = id
	}
	if err := s.store(refs, entries); err != nil {
		return nil, err
	}
	if s.allocations == nil {
		s.allocations = map[key.AllocationID]allocation{}
	}
	spec.Storage, spec.UserAuthentication = slices.Clone(spec.Storage), slices.Clone(spec.UserAuthentication)
	s.allocations[id] = allocation{spec: spec, refs: refs}
	return slices.Clone(refs), nil
}

// allocated reports what id already holds; the caller holds s.mu.
func (s *Store) allocated(id key.AllocationID, spec key.Spec) (refs []key.Ref, found bool, err error) {
	a, found := s.allocations[id]
	switch {
	case !found:
		return nil, false, nil
	case a.released || len(a.retired) > 0:
		return nil, true, fmt.Errorf("soft: allocation %q was released or retired: %w", id, key.ErrInvalidated)
	case !a.spec.Equal(spec):
		return nil, true, fmt.Errorf("soft: allocation %q holds keys for another Spec", id)
	}
	return slices.Clone(a.refs), true, nil
}

// Release deletes the keys Allocate created for id and fences id.
func (s *Store) Release(_ context.Context, id key.AllocationID) error {
	if id == "" {
		return errors.New("soft: empty AllocationID")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.allocations[id].retired) > 0 {
		return fmt.Errorf("soft: allocation %q was adopted and retires its keys one by one", id)
	}
	for _, r := range s.allocations[id].refs {
		if s.keys[r.ID].allocation == id {
			delete(s.keys, r.ID)
		}
	}
	if s.allocations == nil {
		s.allocations = map[key.AllocationID]allocation{}
	}
	a := s.allocations[id]
	a.released = true
	s.allocations[id] = a
	return nil
}

// Retire deletes one key that Allocate created for id.
func (s *Store) Retire(_ context.Context, id key.AllocationID, keyID string) error {
	if id == "" || keyID == "" {
		return errors.New("soft: Retire requires an AllocationID and a key ID")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, found := s.allocations[id]
	if !found || !slices.ContainsFunc(a.refs, func(r key.Ref) bool { return r.ID == keyID }) {
		return fmt.Errorf("soft: allocation %q did not create key %q", id, keyID)
	}
	if s.keys[keyID].allocation == id {
		delete(s.keys, keyID)
	}
	if a.retired == nil {
		a.retired = map[string]bool{}
	}
	a.retired[keyID] = true
	s.allocations[id] = a
	return nil
}

// create makes spec.Count distinct keys without storing them.
func (s *Store) create(spec key.Spec) ([]key.Ref, []entry, error) {
	if len(spec.Storage) > 0 || len(spec.UserAuthentication) > 0 {
		return nil, nil, fmt.Errorf("soft: software keys meet no key_storage or user_authentication requirement: %w", key.ErrUnsupported)
	}
	newSigner := s.newSigner
	if newSigner == nil {
		newSigner = generate
	}
	refs := make([]key.Ref, 0, spec.Count)
	entries := make([]entry, 0, spec.Count)
	for range spec.Count {
		signer, err := newSigner(spec.Algorithm)
		if err != nil {
			return nil, nil, fmt.Errorf("soft: generate %s: %w", spec.Algorithm, err)
		}
		ref, err := newRef(jose.JSONWebKey{Key: signer.Public()}, spec.Algorithm)
		if err != nil {
			return nil, nil, fmt.Errorf("soft: encode %s key: %w", spec.Algorithm, err)
		}
		if slices.ContainsFunc(refs, func(r key.Ref) bool { return r.ID == ref.ID }) {
			return nil, nil, fmt.Errorf("soft: generated key %q twice", ref.ID)
		}
		refs = append(refs, ref)
		entries = append(entries, entry{alg: spec.Algorithm, signer: signer})
	}
	return refs, entries, nil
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
	if err := s.store([]key.Ref{ref}, []entry{{alg: alg, signer: signer}}); err != nil {
		return key.Ref{}, err
	}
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

// Delete removes the keys; unknown IDs are ignored. It refuses, deleting
// nothing, an ID that an allocation owns: only Release removes those.
func (s *Store) Delete(_ context.Context, ids ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		if owner := s.keys[id].allocation; owner != "" {
			return fmt.Errorf("soft: key %q belongs to allocation %q, which only Release removes", id, owner)
		}
	}
	for _, id := range ids {
		delete(s.keys, id)
	}
	return nil
}

// store adds the batch, or nothing. A key an allocation owns is never replaced,
// and an allocation's batch takes no key the Store already holds. The caller holds s.mu.
func (s *Store) store(refs []key.Ref, entries []entry) error {
	for i, r := range refs {
		held, ok := s.keys[r.ID]
		if ok && (held.allocation != "" || entries[i].allocation != "") {
			return fmt.Errorf("soft: key %q is already held", r.ID)
		}
	}
	if s.keys == nil {
		s.keys = map[string]entry{}
	}
	for i, r := range refs {
		s.keys[r.ID] = entries[i]
	}
	return nil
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
