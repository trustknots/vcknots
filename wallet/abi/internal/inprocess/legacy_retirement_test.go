package inprocess_test

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

func TestLegacyKeyRetirement(t *testing.T) {
	abitest.TestLegacyKeyRetirement(t, func(t *testing.T, host abi.HostFunc) abi.HostFunc { return host }, mem.New(), &soft.Store{})
}
