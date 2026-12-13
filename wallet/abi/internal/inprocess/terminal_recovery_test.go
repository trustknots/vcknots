//go:build vcknots_admission_candidate

package inprocess_test

import (
	"fmt"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest"
)

func TestInProcessTerminalRecovery(t *testing.T) {
	abitest.TestOpTerminalRecovery(t, func(_ *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc {
		return abi.NewOpTable(func(name string) (abi.HostFunc, error) {
			if port, ok := ports[name]; ok {
				return port, nil
			}
			return nil, fmt.Errorf("unregistered %s", name)
		}).Call
	})
}
