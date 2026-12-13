//go:build capi_test && vcknots_admission_candidate

package main

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

func TestPrecallRestart(t *testing.T) {
	abitest.TestPrecallRestart(t, opBinding, bolt.CreateCandidate, bolt.OpenCandidate)
}
