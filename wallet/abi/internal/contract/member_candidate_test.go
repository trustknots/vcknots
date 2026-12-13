//go:build vcknots_admission_candidate

package contract_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// The candidate wire answers member retirement as the Go Repository does:
// the reference host serves its ordinary calls and the candidate admission
// calls from one store. Each reopen is a new proxy over the same mem store
// and a new Key Store over the same journal; it restarts the guest, not the
// Repository host, whose own restart a persistent reference host tests.
func TestCandidateMemberRetirement(t *testing.T) {
	repotest.TestMemberRetirement(t, func(t *testing.T, clock func() time.Time) (repotest.MemberHost, func() repotest.MemberHost) {
		stores := &hostStores{repo: mem.New(mem.WithClock(clock))}
		host, err := abi.CandidateRepositoryHost(stores.store(), func(storage.Repository) func(context.Context, string, []byte) (any, error) {
			return stores.output
		})
		if err != nil {
			t.Fatal(err)
		}
		journal := filepath.Join(t.TempDir(), "keys.json")
		open := func() repotest.MemberHost {
			repo, err := abi.NewCandidateRepository(host)
			if err != nil {
				t.Fatal(err)
			}
			return repotest.MemberHost{Repo: repo, Keys: keyjournal.New(journal)}
		}
		return open(), open
	})
}
