//go:build vcknots_admission_candidate

package wasmapi_test

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest"
)

// The guest is built with the candidate tag too, so its table opens the
// candidate revision.
func init() { guestTags = "vcknots_admission_candidate" }

func TestOpAdmission(t *testing.T) { abitest.TestOpAdmission(t, opBinding) }

func TestOpTerminalRecovery(t *testing.T) { abitest.TestOpTerminalRecovery(t, opBinding) }

func TestOpAdmittedCheckpoint(t *testing.T) { abitest.TestOpAdmittedCheckpoint(t, opBinding) }
