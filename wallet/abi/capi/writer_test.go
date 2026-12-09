//go:build capi_test && vcknots_admission_candidate

package main

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/reftest"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

func TestProtectedWriterCallbacks(t *testing.T) {
	reftest.TestProtectedWriterCallbacks(t, opBinding, writerStores)
}

func TestProtectedReferenceEntry(t *testing.T) {
	reftest.TestProtectedReferenceEntry(t, opBinding, referenceEntry(t), writerStores)
}

var writerStores = reftest.WriterStores[bolt.Candidate]{
	Create:   bolt.CreateCandidate,
	Seal:     bolt.SealIndexed,
	Activate: bolt.ActivateIndexed,
	Open:     bolt.OpenProtectedIndexed,
}
