//go:build !wasip1

package bolt

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// The ordinary calls of a bbolt Repository on a current image and on a
// successor image: every reopen closes the file and opens it again, with a
// new Key Store over the same journal.
func TestOrdinaryMemberRetirementContract(t *testing.T) {
	for _, image := range []struct {
		name         string
		create, open func(ctx context.Context, path string) (*Repository, error)
	}{
		{"current", func(_ context.Context, path string) (*Repository, error) { return Open(path) }, func(_ context.Context, path string) (*Repository, error) { return Open(path) }},
		{"successor", createSuccessor, openSuccessor},
	} {
		t.Run(image.name, func(t *testing.T) {
			repotest.TestOrdinaryMemberRetirement(t, func(t *testing.T) (repotest.OrdinaryMemberHost, func() repotest.OrdinaryMemberHost) {
				dir := t.TempDir()
				path, journal := filepath.Join(dir, "repository.db"), filepath.Join(dir, "keys.json")
				r, err := image.create(t.Context(), path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { closeDB(t, r.db) })
				host := func() repotest.OrdinaryMemberHost {
					return repotest.OrdinaryMemberHost{Repo: r, Keys: keyjournal.New(journal)}
				}
				return host(), func() repotest.OrdinaryMemberHost {
					closeDB(t, r.db)
					if r, err = image.open(t.Context(), path); err != nil {
						t.Fatal(err)
					}
					return host()
				}
			})
		})
	}
}
