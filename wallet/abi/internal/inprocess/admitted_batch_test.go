//go:build vcknots_admission_candidate

package inprocess_test

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest"
)

func TestAdmittedBatchBoundary(t *testing.T) {
	abitest.TestOpAdmittedBatch(t, inProcess)
}

func TestCandidateProofCount(t *testing.T) {
	abitest.TestOpCandidateProofCount(t, inProcess)
}
