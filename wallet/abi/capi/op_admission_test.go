//go:build capi_test && vcknots_admission_candidate

package main

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest"
	"github.com/trustknots/vcknots/wallet/abi/abitest/reftest"
)

func TestOpAdmission(t *testing.T) { abitest.TestOpAdmission(t, opBinding) }

func TestOpTerminalRecovery(t *testing.T) { abitest.TestOpTerminalRecovery(t, opBinding) }

func TestOpAdmittedCheckpoint(t *testing.T) { abitest.TestOpAdmittedCheckpoint(t, opBinding) }

// The Wallet's Repository callback calls the library's reference entry while
// the Wallet waits on it.
func TestOpReference(t *testing.T) { reftest.TestOpReference(t, opBinding, referenceEntry, true) }

func TestReferenceStops(t *testing.T) { reftest.TestReferenceStops(t, referenceEntry, true) }

// An entry failure before the reference table answers in the reference's
// response shape too: one error, no output.
func TestReferenceEntryFailureShape(t *testing.T) {
	reftest.TestReferenceAnswerShape(t, testReferenceInvalidSlice())
}
