//go:build capi_test && vcknots_admission_candidate

package main

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest"
)

func TestAdmittedBatchBoundary(t *testing.T) {
	abitest.TestOpAdmittedBatch(t, opBinding)
}

func TestCandidateProofCount(t *testing.T) {
	abitest.TestOpCandidateProofCount(t, opBinding)
}
