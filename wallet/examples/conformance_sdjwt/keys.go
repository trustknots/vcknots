package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"go.etcd.io/bbolt"
)

// diskKeys keeps private keys and allocations in one bbolt file, so a
// restart keeps both. Bucket "keys" maps a key ID to its private JWK,
// "allocations" an allocation ID to its record, and "allocated" an allocated
// key ID to its allocation.
type diskKeys struct{ db *bbolt.DB }

var _ key.AllocatingStore = (*diskKeys)(nil)

var (
	keysBucket        = []byte("keys")
	allocationsBucket = []byte("allocations")
	allocatedBucket   = []byte("allocated")
)

// diskAllocation is one allocation's durable record.
type diskAllocation struct {
	Spec     *key.Spec `json:"spec,omitempty"` // nil for a release before any Allocate
	Keys     []string  `json:"keys"`
	Released bool      `json:"released,omitempty"`
	Retired  []string  `json:"retired,omitempty"`
}

func privateDirectory(path string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("private storage requires Linux ownership and mode checks")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err := os.Mkdir(absolute, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return err
	}
	if resolved != absolute {
		return fmt.Errorf("private directory must not traverse symlinks")
	}
	return privatePath(absolute, true)
}

func openKeys(path string) (*diskKeys, error) {
	if err := privateDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := privatePath(path, false); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: time.Second, NoFreelistSync: true})
	if err != nil {
		return nil, fmt.Errorf("open private key store: %w", err)
	}
	fail := func(err error) (*diskKeys, error) { return nil, errors.Join(err, db.Close()) }
	if err := privatePath(path, false); err != nil {
		return fail(err)
	}
	// Validate existing state before any write, including bucket creation.
	if err := db.View(func(tx *bbolt.Tx) error {
		return tx.ForEach(func(name []byte, bucket *bbolt.Bucket) error {
			switch string(name) {
			case string(allocationsBucket):
				return bucket.ForEach(func(_, raw []byte) error {
					var a diskAllocation
					if err := json.Unmarshal(raw, &a); err != nil {
						return fmt.Errorf("invalid stored allocation: %w", err)
					}
					return nil
				})
			case string(allocatedBucket):
				return nil
			case string(keysBucket):
			default:
				return fmt.Errorf("unknown private key store bucket")
			}
			return bucket.ForEach(func(id, raw []byte) error {
				ref, err := (&soft.Store{}).Import(raw)
				if err != nil {
					return fmt.Errorf("invalid stored key: %w", err)
				}
				if ref.ID != string(id) {
					return fmt.Errorf("stored key identity mismatch")
				}
				return nil
			})
		})
	}); err != nil {
		return fail(err)
	}
	db.NoFreelistSync = false
	if err := db.Update(func(tx *bbolt.Tx) error {
		for _, name := range [][]byte{keysBucket, allocationsBucket, allocatedBucket} {
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fail(err)
	}
	return &diskKeys{db: db}, nil
}

func (s *diskKeys) Close() error                                        { return s.db.Close() }
func (s *diskKeys) Algorithms(context.Context) ([]key.Algorithm, error) { return key.Algorithms(), nil }

func (s *diskKeys) importKey(raw []byte) (key.Ref, error) {
	ref, err := (&soft.Store{}).Import(raw)
	if err != nil {
		return key.Ref{}, err
	}
	err = s.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(keysBucket).Put([]byte(ref.ID), raw) })
	if err != nil {
		return key.Ref{}, fmt.Errorf("store imported key: %w", err)
	}
	return ref, nil
}

func (s *diskKeys) Generate(ctx context.Context, spec key.Spec) ([]key.Ref, error) {
	refs, raws, err := create(ctx, spec)
	if err != nil {
		return nil, err
	}
	err = s.db.Update(func(tx *bbolt.Tx) error {
		for i, ref := range refs {
			if err := tx.Bucket(keysBucket).Put([]byte(ref.ID), raws[i]); err != nil {
				return err
			}
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("persist generated keys: %w", err)
	}
	return refs, nil
}

// create makes spec.Count new private keys without storing them.
func create(ctx context.Context, spec key.Spec) ([]key.Ref, [][]byte, error) {
	if err := spec.Validate(); err != nil {
		return nil, nil, err
	}
	if len(spec.Storage) != 0 || len(spec.UserAuthentication) != 0 {
		return nil, nil, key.ErrUnsupported
	}
	refs := make([]key.Ref, 0, spec.Count)
	raws := make([][]byte, 0, spec.Count)
	for range spec.Count {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		var private any
		var err error
		if spec.Algorithm == key.AlgorithmEdDSA {
			_, private, err = ed25519.GenerateKey(rand.Reader)
		} else if curve := spec.Algorithm.Curve(); curve != nil {
			private, err = ecdsa.GenerateKey(curve, rand.Reader)
		} else {
			return nil, nil, key.ErrUnsupported
		}
		if err != nil {
			return nil, nil, fmt.Errorf("generate private key: %w", err)
		}
		raw, err := (jose.JSONWebKey{Key: private, Algorithm: string(spec.Algorithm)}).MarshalJSON()
		if err != nil {
			return nil, nil, err
		}
		ref, err := (&soft.Store{}).Import(raw)
		if err != nil {
			return nil, nil, err
		}
		refs, raws = append(refs, ref), append(raws, raw)
	}
	return refs, raws, nil
}

// Allocate creates the batch for id once, in the same transaction that
// records the allocation, and returns that batch for every later equal Spec.
func (s *diskKeys) Allocate(ctx context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	if id == "" {
		return nil, errors.New("empty allocation ID")
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	var refs []key.Ref
	err := s.db.Update(func(tx *bbolt.Tx) error {
		a, found, err := loadAllocation(tx, id)
		if err != nil {
			return err
		}
		if found {
			if a.Released || len(a.Retired) > 0 {
				return fmt.Errorf("allocation %q was released or retired: %w", id, key.ErrInvalidated)
			}
			if a.Spec == nil || !a.Spec.Equal(spec) {
				return fmt.Errorf("allocation %q holds keys for another Spec", id)
			}
			for _, keyID := range a.Keys {
				ref, err := (&soft.Store{}).Import(tx.Bucket(keysBucket).Get([]byte(keyID)))
				if err != nil {
					return fmt.Errorf("load allocated key: %w", err)
				}
				refs = append(refs, ref)
			}
			return nil
		}
		created, raws, err := create(ctx, spec)
		if err != nil {
			return err
		}
		a = diskAllocation{Spec: &spec}
		for i, ref := range created {
			if tx.Bucket(keysBucket).Get([]byte(ref.ID)) != nil {
				return fmt.Errorf("key %q is already held", ref.ID)
			}
			if err := tx.Bucket(keysBucket).Put([]byte(ref.ID), raws[i]); err != nil {
				return err
			}
			if err := tx.Bucket(allocatedBucket).Put([]byte(ref.ID), []byte(id)); err != nil {
				return err
			}
			a.Keys = append(a.Keys, ref.ID)
		}
		if err := putAllocation(tx, id, a); err != nil {
			return err
		}
		refs = created
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	return refs, nil
}

// Release deletes the keys Allocate created for id and fences id.
func (s *diskKeys) Release(ctx context.Context, id key.AllocationID) error {
	if id == "" {
		return errors.New("empty allocation ID")
	}
	return s.db.Update(func(tx *bbolt.Tx) error {
		a, _, err := loadAllocation(tx, id)
		if err != nil {
			return err
		}
		if len(a.Retired) > 0 {
			return fmt.Errorf("allocation %q was adopted and retires its keys one by one", id)
		}
		for _, keyID := range a.Keys {
			if err := removeAllocated(tx, id, keyID); err != nil {
				return err
			}
		}
		a.Released = true
		if err := putAllocation(tx, id, a); err != nil {
			return err
		}
		return ctx.Err()
	})
}

// Retire deletes one key that Allocate created for id.
func (s *diskKeys) Retire(ctx context.Context, id key.AllocationID, keyID string) error {
	if id == "" || keyID == "" {
		return errors.New("retire requires an allocation ID and a key ID")
	}
	return s.db.Update(func(tx *bbolt.Tx) error {
		a, found, err := loadAllocation(tx, id)
		if err != nil {
			return err
		}
		if !found || !slices.Contains(a.Keys, keyID) {
			return fmt.Errorf("allocation %q did not create key %q", id, keyID)
		}
		if err := removeAllocated(tx, id, keyID); err != nil {
			return err
		}
		if !slices.Contains(a.Retired, keyID) {
			a.Retired = append(a.Retired, keyID)
		}
		if err := putAllocation(tx, id, a); err != nil {
			return err
		}
		return ctx.Err()
	})
}

func loadAllocation(tx *bbolt.Tx, id key.AllocationID) (diskAllocation, bool, error) {
	raw := tx.Bucket(allocationsBucket).Get([]byte(id))
	if raw == nil {
		return diskAllocation{}, false, nil
	}
	var a diskAllocation
	if err := json.Unmarshal(raw, &a); err != nil {
		return diskAllocation{}, false, fmt.Errorf("invalid stored allocation: %w", err)
	}
	return a, true, nil
}

func putAllocation(tx *bbolt.Tx, id key.AllocationID, a diskAllocation) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return tx.Bucket(allocationsBucket).Put([]byte(id), raw)
}

// removeAllocated deletes keyID when id still owns it.
func removeAllocated(tx *bbolt.Tx, id key.AllocationID, keyID string) error {
	if string(tx.Bucket(allocatedBucket).Get([]byte(keyID))) != string(id) {
		return nil
	}
	if err := tx.Bucket(keysBucket).Delete([]byte(keyID)); err != nil {
		return err
	}
	return tx.Bucket(allocatedBucket).Delete([]byte(keyID))
}

func (s *diskKeys) Sign(ctx context.Context, id string, alg key.Algorithm, input []byte) ([]byte, error) {
	var signature []byte
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(keysBucket).Get([]byte(id))
		if raw == nil {
			return key.ErrInvalidated
		}
		store := &soft.Store{}
		ref, err := store.Import(raw)
		if err != nil {
			return fmt.Errorf("load signing key: %w", err)
		}
		if ref.ID != id {
			return fmt.Errorf("signing key identity mismatch")
		}
		signature, err = store.Sign(ctx, id, alg, input)
		return err
	})
	return signature, err
}

func (s *diskKeys) Delete(ctx context.Context, ids ...string) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		for _, id := range ids {
			if owner := tx.Bucket(allocatedBucket).Get([]byte(id)); owner != nil {
				return fmt.Errorf("key %q belongs to allocation %q, which only Release removes", id, owner)
			}
		}
		for _, id := range ids {
			if err := tx.Bucket(keysBucket).Delete([]byte(id)); err != nil {
				return err
			}
		}
		return ctx.Err()
	})
}
