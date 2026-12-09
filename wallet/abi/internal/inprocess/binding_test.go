package inprocess_test

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest"
)

func TestInProcessBinding(t *testing.T) {
	abitest.TestBinding(t, func(t *testing.T, host abi.HostFunc) abi.HostFunc { return host })
}

func TestInProcessRefreshContinuation(t *testing.T) {
	abitest.TestRefreshContinuation(t, func(t *testing.T, host abi.HostFunc) abi.HostFunc { return host })
}
