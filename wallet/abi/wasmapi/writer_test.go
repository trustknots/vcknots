//go:build vcknots_admission_candidate && !wasip1

package wasmapi_test

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/reftest"
	"github.com/trustknots/vcknots/wallet/abi/reference"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

func TestProtectedWriterCallbacks(t *testing.T) {
	reftest.TestProtectedWriterCallbacks(t, opBinding, writerStores)
}

func TestProtectedReferenceEntry(t *testing.T) {
	// WASI has no bbolt. Node uses the same native reference table as its
	// callback target; the guest owns only its Wallet.
	reftest.TestProtectedReferenceEntry(t, opBinding, reference.NewTable(nil).Call, writerStores)
}

var writerStores = reftest.WriterStores[bolt.Candidate]{
	Create:   bolt.CreateCandidate,
	Seal:     bolt.SealIndexed,
	Activate: bolt.ActivateIndexed,
	Open:     bolt.OpenProtectedIndexed,
}
