package hostpython_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// The ordinary calls of the standalone Python Repository through the Go ABI
// proxy. The Repository lives in the host process's memory, so a reopen is a
// proxy reconnect: a new Repository proxy over the same process, not a
// durable restart. The Key Store is a signing journal opened again from its
// file at every reopen.
func TestPythonOrdinaryMemberRetirement(t *testing.T) {
	repotest.TestOrdinaryMemberRetirement(t, func(t *testing.T) (repotest.OrdinaryMemberHost, func() repotest.OrdinaryMemberHost) {
		port, journal := pythonPort(t), filepath.Join(t.TempDir(), "keys.json")
		host := func() repotest.OrdinaryMemberHost {
			return repotest.OrdinaryMemberHost{Repo: abi.NewRepository(port), Keys: keyjournal.New(journal)}
		}
		return host(), host
	})
}

// A failed End that names an acknowledged grant member as a candidate queues
// only its unretired sibling, as Go's mem Repository does: a retired member
// never re-enters pending work.
func TestPythonRetiredCandidateNotQueuedAgain(t *testing.T) {
	for _, c := range []struct {
		name string
		open func(t *testing.T) storage.Repository
	}{
		{"go mem", func(*testing.T) storage.Repository { return mem.New() }},
		{"python", func(t *testing.T) storage.Repository { return abi.NewRepository(pythonPort(t)) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			repo, ctx, flow := c.open(t), t.Context(), "requeue-flow"
			spec := key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseDPoP}
			if _, err := repo.BeginKeyAllocation(ctx, storage.KeyAllocation{ID: "requeue", Owner: storage.FlowKeyOwner(flow), Spec: spec}); err != nil {
				t.Fatal(err)
			}
			retired, sibling := "requeue-retired", "requeue-sibling"
			if _, err := repo.RecordAllocatedKeys(ctx, "requeue", []string{retired, sibling}); err != nil {
				t.Fatal(err)
			}
			record := repotest.Record(t, "-requeue")
			if _, err := repo.Add(ctx, []credential.Record{record}, storage.GrantWrite{ID: "requeue-grant", KeyID: retired, KeyFlow: flow, Value: []byte("opaque")}, ""); err != nil {
				t.Fatal(err)
			}
			stored, err := repo.Get(ctx, repotest.ID(record))
			if err != nil {
				t.Fatal(err)
			}
			// Deleting the grant's only record detaches it and queues its key.
			if err := repo.Delete(ctx, repotest.ID(record), stored.AddedVersion); err != nil {
				t.Fatal(err)
			}
			if err := repo.AcknowledgeKeyDeletion(ctx, retired); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join("..", "..", "abi", "testdata", "issuance-end-request.json"))
			if err != nil {
				t.Fatal(err)
			}
			var request storage.IssuanceEndRequest
			if err := abi.Unmarshal(raw, &request); err != nil {
				t.Fatal(err)
			}
			request.Mode, request.CandidateGrantKeys, request.CandidateKeyFlow = issuance.EndModeReconcile, []string{retired, sibling}, flow
			end, err := repo.PutIssuanceEnd(ctx, request)
			if err != nil || !slices.Equal(end.GrantKeys, []string{sibling}) {
				t.Fatalf("PutIssuanceEnd = %+v, %v; want only %s queued", end, err, sibling)
			}
			if queued, err := repo.ListPendingKeyDeletions(ctx); err != nil || !slices.Equal(queued, []string{sibling}) {
				t.Fatalf("ListPendingKeyDeletions = %v, %v; want only %s", queued, err, sibling)
			}
		})
	}
}
