//go:build !wasip1

package issuance_test

import (
	"path/filepath"
	"testing"

	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

func init() {
	snapshotAdapters["bolt"] = func(t *testing.T) snapshotRepository {
		r, err := bolt.Open(filepath.Join(t.TempDir(), "wallet.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := r.Close(); err != nil {
				t.Error(err)
			}
		})
		return r
	}
}
