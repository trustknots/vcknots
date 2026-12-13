//go:build vcknots_admission_candidate

package inprocess_test

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/reftest"
)

func TestInProcessRefreshSnapshot(t *testing.T) {
	reftest.TestOpRefreshSnapshot(t, inProcess, inProcessReference, true)
}

func TestInProcessRefreshProperty(t *testing.T) {
	reftest.TestReferenceRefreshProperty(t, inProcessReference(t), "memory")
}
