//go:build !wasip1

// Package imagetest contains shared bbolt image fixtures.
package imagetest

import (
	"bytes"
	"testing"

	"go.etcd.io/bbolt"
)

type BucketContents struct {
	Sequence uint64
	Values   map[string][]byte
}

// Snapshot records each bucket's sequence and values.
func Snapshot(t *testing.T, db *bbolt.DB) map[string]BucketContents {
	t.Helper()
	facts := make(map[string]BucketContents)
	if err := db.View(func(tx *bbolt.Tx) error {
		return tx.ForEach(func(name []byte, b *bbolt.Bucket) error {
			row := BucketContents{Sequence: b.Sequence(), Values: make(map[string][]byte)}
			if err := b.ForEach(func(k, v []byte) error { row.Values[string(k)] = bytes.Clone(v); return nil }); err != nil {
				return err
			}
			facts[string(name)] = row
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	return facts
}
