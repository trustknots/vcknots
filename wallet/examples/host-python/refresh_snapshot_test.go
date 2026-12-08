//go:build vcknots_admission_candidate && !wasip1

package hostpython_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/reftest"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

func TestHostedProtectedRefresh(t *testing.T) {
	if os.Getenv("WALLET_REFERENCE_LIBRARY_DIR") == "" {
		t.Skip("set WALLET_REFERENCE_LIBRARY_DIR to the candidate library")
	}
	config, err := reftest.ProtectedRefreshConfig(t.Context(), t.TempDir(), reftest.WriterStores[bolt.Candidate]{
		Create: bolt.CreateCandidate, Seal: bolt.SealIndexed, Activate: bolt.ActivateIndexed,
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	python := os.Getenv("PYTHON")
	if python == "" {
		python = "python3"
	}
	command := exec.CommandContext(t.Context(), python, "-m", "unittest", "-v", "test_refresh_snapshot")
	command.Env = append(os.Environ(), "WALLET_PROTECTED_REFRESH_CONFIG="+string(data))
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("Python protected refresh: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
