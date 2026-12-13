package hostnode_test

import (
	"path/filepath"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// The ordinary calls of the standalone Node Repository. Its state lives only
// in the Node process, so a reopen is a proxy reconnect: a new Go proxy over
// the same process, not a restart. The Key Store is a signing journal in this
// process, reopened from its file.
func TestOrdinaryMemberRetirement(t *testing.T) {
	repotest.TestOrdinaryMemberRetirement(t, func(t *testing.T) (repotest.OrdinaryMemberHost, func() repotest.OrdinaryMemberHost) {
		port, journal := nodePort(t), filepath.Join(t.TempDir(), "keys.json")
		host := func() repotest.OrdinaryMemberHost {
			return repotest.OrdinaryMemberHost{Repo: abi.NewRepository(port), Keys: keyjournal.New(journal)}
		}
		return host(), host
	})
}
