//go:build vcknots_admission_candidate

package inprocess_test

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest"
)

func TestInProcessAdmittedCheckpoint(t *testing.T) { abitest.TestOpAdmittedCheckpoint(t, inProcess) }
