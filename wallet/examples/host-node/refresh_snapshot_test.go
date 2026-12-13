//go:build vcknots_admission_candidate && !wasip1

package hostnode_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/reftest"
)

func TestHostedProtectedRefresh(t *testing.T) {
	if os.Getenv("WALLET_CANDIDATE_WASM") == "" {
		t.Skip("set WALLET_CANDIDATE_WASM to the candidate reactor")
	}
	config, err := reftest.ProtectedRefreshConfig(t.Context(), t.TempDir(), refreshStores)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "node", "--test", "refresh_snapshot.test.mjs")
	command.Env = append(os.Environ(), "REFERENCE_BIN="+buildReference(t), "WALLET_PROTECTED_REFRESH_CONFIG="+string(data))
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("Node protected refresh: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
