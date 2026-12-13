package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMainObservationSecrets(t *testing.T) {
	if os.Getenv("WALLET_OBSERVATION_CHILD") == "1" {
		os.Args = []string{"example", "credential-input"}
		os.Args = os.Args[:1]
		main()
		return
	}
	const marker = "example-private-marker"
	command := exec.Command(os.Args[0], "-test.run=^TestMainObservationSecrets$")
	command.Env = []string{"WALLET_OBSERVATION_CHILD=1", "VCKNOTS_SERVER_URL=https://unused.example", "VCKNOTS_CERT_PATH=" + filepath.Join(t.TempDir(), marker), "OID4VC_PROFILE=standard", "OID4VC_STORE=" + t.TempDir(), "OID4VC_TLS_ROOTS=" + filepath.Join(t.TempDir(), marker)}
	output, err := command.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("example failure exit=%v output=%s", err, output)
	}
	if strings.Contains(string(output), marker) {
		t.Error("automatic example error output contains protected marker")
	}
	if !strings.Contains(string(output), "level=ERROR") || !strings.Contains(string(output), "failed") {
		t.Fatalf("example operation diagnostic missing: %s", output)
	}
}
