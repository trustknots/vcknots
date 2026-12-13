//go:build !wasip1

package bolt

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// Member retirement on a successor image: every reopen closes the file and
// opens it again, with a new Key Store over the same journal.
func TestMemberRetirementContract(t *testing.T) {
	repotest.TestMemberRetirement(t, func(t *testing.T, clock func() time.Time) (repotest.MemberHost, func() repotest.MemberHost) {
		dir := t.TempDir()
		path, journal := filepath.Join(dir, "successor.db"), filepath.Join(dir, "keys.json")
		r, err := createSuccessor(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeDB(t, r.db) })
		host := func() repotest.MemberHost {
			return repotest.MemberHost{Repo: admissionRoute{Repository: r, clock: clock}, Keys: keyjournal.New(journal)}
		}
		return host(), func() repotest.MemberHost {
			closeDB(t, r.db)
			if r, err = openSuccessor(t.Context(), path); err != nil {
				t.Fatal(err)
			}
			return host()
		}
	})
}
