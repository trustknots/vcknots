package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"go.etcd.io/bbolt"
)

type diskKeys struct{ db *bbolt.DB }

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
			if string(name) != "keys" {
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
	if err := db.Update(func(tx *bbolt.Tx) error { _, err := tx.CreateBucketIfNotExists([]byte("keys")); return err }); err != nil {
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
	err = s.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket([]byte("keys")).Put([]byte(ref.ID), raw) })
	if err != nil {
		return key.Ref{}, fmt.Errorf("store imported key: %w", err)
	}
	return ref, nil
}

func (s *diskKeys) Generate(ctx context.Context, spec key.Spec) ([]key.Ref, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if len(spec.Storage) != 0 || len(spec.UserAuthentication) != 0 {
		return nil, key.ErrUnsupported
	}
	refs := make([]key.Ref, 0, spec.Count)
	raws := make([][]byte, 0, spec.Count)
	for range spec.Count {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var private any
		var err error
		if spec.Algorithm == key.AlgorithmEdDSA {
			_, private, err = ed25519.GenerateKey(rand.Reader)
		} else if curve := spec.Algorithm.Curve(); curve != nil {
			private, err = ecdsa.GenerateKey(curve, rand.Reader)
		} else {
			return nil, key.ErrUnsupported
		}
		if err != nil {
			return nil, fmt.Errorf("generate private key: %w", err)
		}
		raw, err := (jose.JSONWebKey{Key: private, Algorithm: string(spec.Algorithm)}).MarshalJSON()
		if err != nil {
			return nil, err
		}
		ref, err := (&soft.Store{}).Import(raw)
		if err != nil {
			return nil, err
		}
		refs, raws = append(refs, ref), append(raws, raw)
	}
	err := s.db.Update(func(tx *bbolt.Tx) error {
		for i, ref := range refs {
			if err := tx.Bucket([]byte("keys")).Put([]byte(ref.ID), raws[i]); err != nil {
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

func (s *diskKeys) Sign(ctx context.Context, id string, alg key.Algorithm, input []byte) ([]byte, error) {
	var signature []byte
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket([]byte("keys")).Get([]byte(id))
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
			if err := tx.Bucket([]byte("keys")).Delete([]byte(id)); err != nil {
				return err
			}
		}
		return ctx.Err()
	})
}
