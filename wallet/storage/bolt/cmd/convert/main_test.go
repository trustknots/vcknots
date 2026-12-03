//go:build !wasip1

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"go.etcd.io/bbolt"
)

func TestConversionArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"-source", "old"}, {"-target", "new"}, {"-source", "old", "-target", "new", "extra"}, {"-unknown"}} {
		if err := convert(args, io.Discard); err == nil {
			t.Fatalf("accepted arguments %v", args)
		}
	}
}

func TestConversionCommand(t *testing.T) {
	for _, prefix := range [][]string{nil, {"convert"}} {
		dir := t.TempDir()
		source, target := filepath.Join(dir, "old.db"), filepath.Join(dir, "new.db")
		db, err := bbolt.Open(source, 0o600, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = db.Update(func(tx *bbolt.Tx) error {
			for _, name := range []string{"metadata", "records", "grants", "grant_keys", "issuance_ends"} {
				if _, err := tx.CreateBucket([]byte(name)); err != nil {
					return err
				}
			}
			return tx.Bucket([]byte("metadata")).Put([]byte("schema"), []byte("4"))
		})
		if err := errors.Join(err, db.Close()); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := convert(append(prefix, "-source", source, "-target", target), io.Discard); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(source)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("command changed source", err)
		}
		db, err = bbolt.Open(target, 0o600, &bbolt.Options{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		err = db.View(func(tx *bbolt.Tx) error {
			if string(tx.Bucket([]byte("metadata")).Get([]byte("schema"))) != "5" || len(tx.Bucket([]byte("metadata")).Get([]byte("namespace"))) != 32 {
				return credential.ErrSchema
			}
			return nil
		})
		if err := errors.Join(err, db.Close()); err != nil {
			t.Fatal(err)
		}
	}
}
