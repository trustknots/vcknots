// Package keyjournal supplies a file-backed Key Store for Wallet restart tests.
package keyjournal

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
)

// Store reads its file on each call, so a new Store opens only the saved state.
type Store struct{ path string }

// New returns a fixture store backed by path.
func New(path string) Store { return Store{path: path} }

// Allocation records the original members and what the store removed.
type Allocation struct {
	Spec     *key.Spec `json:"spec,omitempty"` // nil for a release before Allocate
	Keys     []string  `json:"keys"`
	Released bool      `json:"released,omitempty"`
	Retired  []string  `json:"retired,omitempty"`
}

// Snapshot exposes key IDs and allocation facts for assertions.
type Snapshot struct {
	Keys        map[string]struct{}
	Allocations map[key.AllocationID]*Allocation
}

type state struct {
	Keys        map[string]json.RawMessage       `json:"keys"`
	Allocations map[key.AllocationID]*Allocation `json:"allocations"`
}

// Multiple Store instances can name the same journal.
var journalLock sync.Mutex

var _ key.AllocatingStore = Store{}

func (j Store) read() (state, error) {
	s := state{Keys: map[string]json.RawMessage{}, Allocations: map[key.AllocationID]*Allocation{}}
	raw, err := os.ReadFile(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(raw, &s)
}

// Inspect reads the persisted state for assertions without exposing private keys.
func (j Store) Inspect() (Snapshot, error) {
	journalLock.Lock()
	defer journalLock.Unlock()
	s, err := j.read()
	if err != nil {
		return Snapshot{}, err
	}
	out := Snapshot{Keys: make(map[string]struct{}, len(s.Keys)), Allocations: s.Allocations}
	for id := range s.Keys {
		out.Keys[id] = struct{}{}
	}
	return out, nil
}

func (j Store) write(change func(*state) error) error {
	journalLock.Lock()
	defer journalLock.Unlock()
	s, err := j.read()
	if err != nil {
		return err
	}
	if err := change(&s); err != nil {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	next := j.path + ".next"
	if err := os.WriteFile(next, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(next, j.path)
}

func journalRef(id string, raw []byte) (key.Ref, *ecdsa.PrivateKey, error) {
	var private jose.JSONWebKey
	if err := private.UnmarshalJSON(raw); err != nil {
		return key.Ref{}, nil, err
	}
	signer, ok := private.Key.(*ecdsa.PrivateKey)
	if !ok {
		return key.Ref{}, nil, fmt.Errorf("journal key %q is not ECDSA", id)
	}
	publicJWK, err := (jose.JSONWebKey{Key: signer.Public()}).MarshalJSON()
	if err != nil {
		return key.Ref{}, nil, err
	}
	public, err := key.ParsePublicKey(publicJWK)
	return key.Ref{ID: id, Algorithm: key.AlgorithmES256, Public: public}, signer, err
}

func (s *state) refs(ids []string) ([]key.Ref, error) {
	refs := make([]key.Ref, len(ids))
	for n, id := range ids {
		raw, ok := s.Keys[id]
		if !ok {
			return nil, key.ErrInvalidated
		}
		ref, _, err := journalRef(id, raw)
		if err != nil {
			return nil, err
		}
		refs[n] = ref
	}
	return refs, nil
}

func (s *state) create(spec key.Spec) ([]string, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if spec.Algorithm != key.AlgorithmES256 || len(spec.Storage)+len(spec.UserAuthentication) > 0 {
		return nil, key.ErrUnsupported
	}
	ids := make([]string, spec.Count)
	for n := range ids {
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		raw, err := (jose.JSONWebKey{Key: private}).MarshalJSON()
		if err != nil {
			return nil, err
		}
		ids[n] = rand.Text()
		s.Keys[ids[n]] = raw
	}
	return ids, nil
}

// Algorithms returns the fixture's supported signing algorithm.
func (Store) Algorithms(context.Context) ([]key.Algorithm, error) {
	return []key.Algorithm{key.AlgorithmES256}, nil
}

// Generate saves new keys outside an allocation.
func (j Store) Generate(_ context.Context, spec key.Spec) ([]key.Ref, error) {
	var refs []key.Ref
	if err := j.write(func(s *state) error {
		ids, err := s.create(spec)
		if err != nil {
			return err
		}
		refs, err = s.refs(ids)
		return err
	}); err != nil {
		return nil, err
	}
	return refs, nil
}

// Allocate saves a new batch or replays its recorded members.
func (j Store) Allocate(_ context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	if id == "" {
		return nil, errors.New("allocation ID is empty")
	}
	var refs []key.Ref
	if err := j.write(func(s *state) error {
		if a, ok := s.Allocations[id]; ok {
			if a.Released || len(a.Retired) > 0 {
				return key.ErrInvalidated
			}
			if a.Spec == nil || !a.Spec.Equal(spec) {
				return fmt.Errorf("allocation %q holds keys for another Spec", id)
			}
			var err error
			refs, err = s.refs(a.Keys)
			return err
		}
		ids, err := s.create(spec)
		if err != nil {
			return err
		}
		s.Allocations[id] = &Allocation{Spec: &spec, Keys: ids}
		refs, err = s.refs(ids)
		return err
	}); err != nil {
		return nil, err
	}
	return refs, nil
}

// Release removes a whole batch and keeps its recorded terminal state.
func (j Store) Release(_ context.Context, id key.AllocationID) error {
	if id == "" {
		return errors.New("allocation ID is empty")
	}
	return j.write(func(s *state) error {
		a, ok := s.Allocations[id]
		if !ok {
			a = &Allocation{}
			s.Allocations[id] = a
		}
		if len(a.Retired) > 0 {
			return fmt.Errorf("allocation %q retires its keys one by one", id)
		}
		for _, id := range a.Keys {
			delete(s.Keys, id)
		}
		a.Released = true
		return nil
	})
}

// Retire removes one member and records its retirement.
func (j Store) Retire(_ context.Context, id key.AllocationID, keyID string) error {
	return j.write(func(s *state) error {
		a, ok := s.Allocations[id]
		if !ok || !slices.Contains(a.Keys, keyID) {
			return fmt.Errorf("allocation %q did not create key %q", id, keyID)
		}
		delete(s.Keys, keyID)
		if !slices.Contains(a.Retired, keyID) {
			a.Retired = append(a.Retired, keyID)
		}
		return nil
	})
}

// Delete removes keys generated outside allocations.
func (j Store) Delete(_ context.Context, ids ...string) error {
	return j.write(func(s *state) error {
		for _, id := range ids {
			if _, held := s.Keys[id]; held {
				for _, a := range s.Allocations {
					if slices.Contains(a.Keys, id) {
						return fmt.Errorf("key %q belongs to an allocation", id)
					}
				}
			}
		}
		for _, id := range ids {
			delete(s.Keys, id)
		}
		return nil
	})
}

// Sign returns the P1363 signature expected by key.Store.
func (j Store) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	der, err := j.SignDER(ctx, id, alg, message)
	if err != nil {
		return nil, err
	}
	return jws.P1363FromDER(jose.SignatureAlgorithm(alg), der)
}

// SignDER returns the fixture's native ECDSA signature for ABI adapter tests.
func (j Store) SignDER(_ context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	if alg != key.AlgorithmES256 {
		return nil, key.ErrUnsupported
	}
	journalLock.Lock()
	s, err := j.read()
	journalLock.Unlock()
	if err != nil {
		return nil, err
	}
	raw, ok := s.Keys[id]
	if !ok {
		return nil, key.ErrInvalidated
	}
	_, private, err := journalRef(id, raw)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(message)
	return ecdsa.SignASN1(rand.Reader, private, digest[:])
}
