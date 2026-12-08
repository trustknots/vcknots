package inprocess_test

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

// The Go op table is the guest the C and WASM bindings wrap.
func TestInProcessForegroundCleanup(t *testing.T) {
	abitest.TestOpForegroundCleanup(t, func(_ *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc {
		return abi.NewOpTable(func(name string) (abi.HostFunc, error) {
			if host, ok := ports[name]; ok {
				return host, nil
			}
			return nil, fmt.Errorf("%w: unregistered port %q", wallet.ErrConfig, name)
		}).Call
	}, true)
}

func TestInProcessRefreshRefusal(t *testing.T) {
	abitest.TestOpRefreshRefusal(t, func(_ *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc {
		return abi.NewOpTable(func(name string) (abi.HostFunc, error) {
			if host, ok := ports[name]; ok {
				return host, nil
			}
			return nil, fmt.Errorf("%w: unregistered port %q", wallet.ErrConfig, name)
		}).Call
	}, abitest.RefusalWritten, abitest.RefusalRefused, abitest.RefusalLost, abitest.RefusalDeadline, abitest.RefusalCancelled)
}

func TestInProcessGrantDeleteRecovery(t *testing.T) {
	abitest.TestOpGrantDeleteRecovery(t, func(_ *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc {
		return abi.NewOpTable(func(name string) (abi.HostFunc, error) {
			if host, ok := ports[name]; ok {
				return host, nil
			}
			return nil, fmt.Errorf("%w: unregistered port %q", wallet.ErrConfig, name)
		}).Call
	}, func(t *testing.T, dir string) (wallet.Repository, func() error) {
		t.Helper()
		repo, err := bolt.Open(filepath.Join(dir, "wallet.db"))
		if err != nil {
			t.Fatal(err)
		}
		return repo, repo.Close
	})
}
