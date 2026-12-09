//go:build vcknots_admission_candidate && !wasip1

package reference

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

func TestReferencePendingIssuanceContractAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.db")
	table := NewTable(nil)
	ref := mustOpen(t, table, config(abi.CandidateRevision, store("bolt", path, true)))
	reopens := 0
	defer func() {
		if ref == 0 {
			return
		}
		if err := release(t, table, ref); err != nil {
			t.Error(err)
		}
	}()

	host := func(ctx context.Context, method string, data []byte) ([]byte, error) {
		if method == "repository.list_pending_issuance_ends" {
			// Each list must find the previous operation's effects on disk.
			if err := release(t, table, ref); err != nil {
				return nil, err
			}
			ref = 0
			next := NewTable(nil)
			nextRef, err := open(t, next, config(abi.CandidateRevision, store("bolt", path, false)))
			if err != nil {
				return nil, err
			}
			table, ref = next, nextRef
			reopens++
		}
		return table.Call(ctx, ref, method, data)
	}
	proxy, err := abi.NewCandidateRepository(host)
	if err != nil {
		t.Fatal(err)
	}
	pending, ok := proxy.(repotest.PendingRepository)
	if !ok {
		t.Fatalf("%T cannot list pending issuance decisions", proxy)
	}
	repotest.TestPendingIssuanceEnds(t, pending)
	if reopens == 0 {
		t.Fatal("the listing never reached the host")
	}
}
