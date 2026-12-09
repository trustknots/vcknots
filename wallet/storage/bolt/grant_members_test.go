//go:build !wasip1

package bolt_test

import (
	"fmt"
	"path/filepath"
	"testing"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

func TestGrantMembers(t *testing.T) {
	repo := openRepository(t, filepath.Join(t.TempDir(), "wallet.db"))
	repotest.TestGrantMembers(t, repo, repo.LookupGrantMembers)
}

// Each run opens its own file and closes it in its cleanup.
func TestGrantMembersProperty(t *testing.T) {
	dir, runs := t.TempDir(), 0
	rapid.Check(t, repotest.GrantMembersOracle(func(rt *rapid.T) (storage.Repository, repotest.GrantMembersRead) {
		runs++
		repo, err := bolt.Open(filepath.Join(dir, fmt.Sprintf("wallet-%d.db", runs)))
		if err != nil {
			rt.Fatal(err)
		}
		rt.Cleanup(func() {
			if err := repo.Close(); err != nil {
				t.Errorf("close grant members case: %v", err)
			}
		})
		return repo, repo.LookupGrantMembers
	}))
}
