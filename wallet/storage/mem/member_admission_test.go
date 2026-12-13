package mem

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// A mem Repository lives as long as its process, so a reopen keeps the
// Repository and opens the Key Store again.
func TestMemberRetirementContract(t *testing.T) {
	repotest.TestMemberRetirement(t, func(t *testing.T, clock func() time.Time) (repotest.MemberHost, func() repotest.MemberHost) {
		repo, journal := New(WithClock(clock)), filepath.Join(t.TempDir(), "keys.json")
		host := func() repotest.MemberHost { return repotest.MemberHost{Repo: repo, Keys: keyjournal.New(journal)} }
		return host(), host
	})
}
