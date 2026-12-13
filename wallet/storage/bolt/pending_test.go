//go:build !wasip1

package bolt_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
	"go.etcd.io/bbolt"
)

func TestPendingIssuanceEnds(t *testing.T) {
	repotest.TestPendingIssuanceEnds(t, openRepository(t, filepath.Join(t.TempDir(), "wallet.db")))
}

// endOnlyRow is a terminal row as earlier releases stored it: its holder
// work is recorded only on the end, never in the shared key queue.
const endOnlyRow = `{"id":"ended","mode":"fail","state":"failed","dataset":"historical","credential_ids":[],"by_user":false,"failure":"observed_failure","holder_keys":["holder"],"grant_keys":["retired"]}`

func TestPendingIssuanceEndsStoredRows(t *testing.T) {
	stored := func(t *testing.T, raw string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "wallet.db")
		repo, err := bolt.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.Close(); err != nil {
			t.Fatal(err)
		}
		writeDatabase(t, path, func(tx *bbolt.Tx) error {
			return tx.Bucket([]byte(boltimage.EndsBucket)).Put([]byte("ended"), []byte(raw))
		})
		return path
	}
	t.Run("an earlier end-only row is listed after reopening without a backfill", func(t *testing.T) {
		path := stored(t, endOnlyRow)
		repo, err := bolt.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		ids, err := repo.ListPendingIssuanceEnds(t.Context())
		if err != nil || !slices.Equal(ids, []issuance.ID{"ended"}) {
			t.Fatalf("ListPendingIssuanceEnds = %q, %v; want the end-only row", ids, err)
		}
		var row []byte
		if err := repo.Close(); err != nil {
			t.Fatal(err)
		}
		writeDatabase(t, path, func(tx *bbolt.Tx) error {
			row = slices.Clone(tx.Bucket([]byte(boltimage.EndsBucket)).Get([]byte("ended")))
			return nil
		})
		if !bytes.Equal(row, []byte(endOnlyRow)) {
			t.Fatalf("listing rewrote the row: %s", row)
		}
	})
	t.Run("acknowledged work stays cleared after reopening", func(t *testing.T) {
		path := stored(t, endOnlyRow)
		repo, err := bolt.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.AcknowledgeIssuanceKeyDeletions(t.Context(), storage.IssuanceKeyDeletions{ID: "ended", HolderKeys: []string{"holder"}}); err != nil {
			t.Fatal(err)
		}
		if err := repo.Close(); err != nil {
			t.Fatal(err)
		}
		reopened := openRepository(t, path)
		ids, err := reopened.ListPendingIssuanceEnds(t.Context())
		if err != nil || len(ids) != 0 {
			t.Fatalf("ListPendingIssuanceEnds = %q, %v; want none", ids, err)
		}
		end, ok, err := reopened.LookupIssuanceEnd(t.Context(), "ended")
		if err != nil || !ok || end.State != issuance.StateFailed {
			t.Fatalf("acknowledgment lost the terminal result: %+v, %t, %v", end, ok, err)
		}
	})
	t.Run("a corrupt row refuses Open before any listing", func(t *testing.T) {
		path := stored(t, `{"id":"ended","mode":"fail","state":"failed","dataset":"historical","credential_ids":[],"by_user":false,"failure":"observed_failure","grant_keys":[]}`)
		repo, err := bolt.Open(path)
		if repo != nil || !errors.Is(err, credential.ErrSchema) {
			t.Fatalf("Open = %v, %v; want ErrSchema", repo, err)
		}
	})
}
