//go:build capi_test

package main

import (
	"path/filepath"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

func TestOpBinding(t *testing.T) { abitest.TestOps(t, opBinding) }

func TestOpRefreshContinuation(t *testing.T) { abitest.TestOpRefreshContinuation(t, opBinding) }

func TestOpForegroundCleanup(t *testing.T) { abitest.TestOpForegroundCleanup(t, opBinding, false) }

// wallet_call takes no caller context, so the caller cannot cancel.
func TestOpRefreshRefusal(t *testing.T) {
	abitest.TestOpRefreshRefusal(t, opBinding, abitest.RefusalWritten, abitest.RefusalRefused, abitest.RefusalLost, abitest.RefusalDeadline)
}

func TestOpGrantDeleteRecovery(t *testing.T) {
	abitest.TestOpGrantDeleteRecovery(t, opBinding, boltRepository)
}

func TestOpAllocationRecovery(t *testing.T) {
	abitest.TestOpAllocationRecovery(t, opBinding, boltRepository, false)
}

// boltRepository opens the bbolt Repository a host keeps in dir.
func boltRepository(t *testing.T, dir string) (wallet.Repository, func() error) {
	t.Helper()
	repo, err := bolt.Open(filepath.Join(dir, "wallet.db"))
	if err != nil {
		t.Fatal(err)
	}
	return repo, repo.Close
}

func opBinding(t *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc {
	for name, host := range ports {
		h := newTestHost(host, true)
		h.name = name
		if err := h.register(0); err != nil {
			h.destroy()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := releaseTestPort(h.ref); err != nil {
				t.Error(err)
			}
			calls, releases := h.counts()
			if calls != releases {
				t.Errorf("calls %d releases %d", calls, releases)
			}
			h.destroy()
		})
	}
	return testCallOp
}
