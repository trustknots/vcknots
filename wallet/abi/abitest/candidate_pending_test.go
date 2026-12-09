//go:build vcknots_admission_candidate

package abitest

import (
	"context"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// The storage listing contract holds through the candidate Repository proxy
// and the candidate host over one mem store.
func TestCandidatePendingEnds(t *testing.T) {
	repo := mem.New()
	host, err := abi.CandidateRepositoryHost(repo, func(r storage.Repository) func(context.Context, string, []byte) (any, error) {
		return func(ctx context.Context, method string, input []byte) (any, error) {
			return scenario.RepositoryOutput(ctx, r, method, input)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := abi.NewCandidateRepository(host)
	if err != nil {
		t.Fatal(err)
	}
	pending, ok := proxy.(repotest.PendingRepository)
	if !ok {
		t.Fatalf("the candidate proxy %T lists no terminal decisions", proxy)
	}
	repotest.TestPendingIssuanceEnds(t, pending)
}
