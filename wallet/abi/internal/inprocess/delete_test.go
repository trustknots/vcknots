package inprocess_test

import (
	"fmt"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest"
)

// The Go op table is the guest the C and WASM bindings wrap.
func TestInProcessLogicalDelete(t *testing.T) {
	abitest.TestOpLogicalDelete(t, func(_ *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc {
		return abi.NewOpTable(func(name string) (abi.HostFunc, error) {
			if host, ok := ports[name]; ok {
				return host, nil
			}
			return nil, fmt.Errorf("%w: unregistered port %q", wallet.ErrConfig, name)
		}).Call
	})
}
