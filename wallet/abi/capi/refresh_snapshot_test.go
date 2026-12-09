//go:build capi_test && vcknots_admission_candidate

package main

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/reftest"
)

func TestOpRefreshSnapshot(t *testing.T) {
	reftest.TestOpRefreshSnapshot(t, opBinding, referenceEntry, true)
}

func TestReferenceRefreshProperty(t *testing.T) {
	reftest.TestReferenceRefreshProperty(t, referenceEntry(t), "bolt")
}

func TestProtectedOpRefreshSnapshot(t *testing.T) {
	reftest.TestProtectedOpRefreshSnapshot(t, opBinding, referenceEntry(t), writerStores)
}

func TestProtectedReferenceRefreshProperty(t *testing.T) {
	reftest.TestProtectedReferenceRefreshProperty(t, referenceEntry(t), writerStores)
}
