package mem

import (
	"path/filepath"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// The ordinary calls of a mem Repository: a reopen keeps the Repository and
// opens the Key Store again.
func TestOrdinaryMemberRetirementContract(t *testing.T) {
	repotest.TestOrdinaryMemberRetirement(t, func(t *testing.T) (repotest.OrdinaryMemberHost, func() repotest.OrdinaryMemberHost) {
		repo, journal := New(), filepath.Join(t.TempDir(), "keys.json")
		host := func() repotest.OrdinaryMemberHost {
			return repotest.OrdinaryMemberHost{Repo: repo, Keys: keyjournal.New(journal)}
		}
		return host(), host
	})
}
