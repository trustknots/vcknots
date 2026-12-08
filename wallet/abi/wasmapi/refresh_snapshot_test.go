//go:build vcknots_admission_candidate

package wasmapi_test

import (
	"context"
	"sync"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest/reftest"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
	"pgregory.net/rapid"
)

func TestOpRefreshSnapshot(t *testing.T) {
	reftest.TestOpRefreshSnapshot(t, opBinding, referenceInstance, false)
}

func TestReferenceRefreshProperty(t *testing.T) {
	var mu sync.Mutex
	var host abi.HostFunc
	bound := wasmBinding(t, func(ctx context.Context, method string, request []byte) ([]byte, error) {
		return host(ctx, method, request)
	})
	proxy, err := abi.NewCandidateRepository(func(ctx context.Context, method string, request []byte) ([]byte, error) {
		// The read and write schedules may overlap, but Wazero requires
		// serialization of calls on the single transport probe instance.
		mu.Lock()
		defer mu.Unlock()
		return bound(ctx, method, request)
	})
	if err != nil {
		t.Fatal(err)
	}
	reader, ok := proxy.(interface {
		LookupGrantMembers(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)
	})
	if !ok {
		t.Fatal("candidate proxy has no refresh capture")
	}
	rapid.Check(t, repotest.GrantMembersOracle(func(rt *rapid.T) (storage.Repository, repotest.GrantMembersRead) {
		repo := mem.New()
		caseHost, err := abi.ReferenceHost(repo, abi.CandidateRevision)
		if err != nil {
			rt.Fatal(err)
		}
		// The oracle joins its reader before Rapid opens the next case.
		mu.Lock()
		host = caseHost
		mu.Unlock()
		return repo, reader.LookupGrantMembers
	}))
}
