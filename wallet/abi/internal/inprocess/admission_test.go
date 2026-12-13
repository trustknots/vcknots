//go:build vcknots_admission_candidate

package inprocess_test

import (
	"fmt"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest"
	"github.com/trustknots/vcknots/wallet/abi/abitest/reftest"
	"github.com/trustknots/vcknots/wallet/abi/reference"
)

func inProcess(_ *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc {
	return abi.NewOpTable(func(name string) (abi.HostFunc, error) {
		if port, ok := ports[name]; ok {
			return port, nil
		}
		return nil, fmt.Errorf("unregistered %s", name)
	}).Call
}

func inProcessReference(*testing.T) reftest.ReferenceCallFunc { return reference.NewTable(nil).Call }

func TestInProcessAdmission(t *testing.T) { abitest.TestOpAdmission(t, inProcess) }

func TestInProcessReference(t *testing.T) {
	reftest.TestOpReference(t, inProcess, inProcessReference, true)
}

func TestInProcessReferenceStops(t *testing.T) {
	reftest.TestReferenceStops(t, inProcessReference, true)
}
