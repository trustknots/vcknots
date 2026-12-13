package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoredSampleCredential(t *testing.T) {
	raw, err := os.ReadFile("example_sd_jwt.txt")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.TrimSpace(raw)
	end := bytes.LastIndexByte(raw, '~')
	stored, err := storedSampleCredential(raw)
	if err != nil || !bytes.Equal(stored, raw[:end+1]) {
		t.Fatalf("sample issuer/disclosures changed: %v", err)
	}
	if again, err := storedSampleCredential(stored); err != nil || !bytes.Equal(again, stored) {
		t.Fatalf("stored sample changed: %v", err)
	}
	for _, invalid := range [][]byte{nil, []byte("issuer"), []byte("~"), []byte("~a.b.c"), append(bytes.Clone(stored), []byte("disclosure")...), append(bytes.Clone(stored), []byte("e30.e30.c2ln")...), append(bytes.Clone(stored), []byte("*.e30.c2ln")...)} {
		if _, err := storedSampleCredential(invalid); err == nil {
			t.Fatalf("accepted malformed sample: %q", invalid)
		}
	}
	for _, payload := range []string{"null", "[]"} {
		invalid := string(stored) + base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"kb+jwt"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".c2ln"
		if _, err := storedSampleCredential([]byte(invalid)); err == nil || !strings.Contains(err.Error(), "payload must be an object") {
			t.Fatalf("accepted non-object KB payload %q: %v", payload, err)
		}
	}
}

func TestRunRequiresExplicitVerifierTrust(t *testing.T) {
	t.Setenv("VCKNOTS_CERT_PATH", "")
	err := run(t.Context(), runOptions{OID4VPURI: "openid4vp://?request_uri=https://unreached.example/request"}, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "VCKNOTS_CERT_PATH") {
		t.Fatalf("missing verifier trust: %v", err)
	}
}

func TestRunOptions(t *testing.T) {
	for _, row := range []struct {
		args  []string
		valid bool
		tx    string
	}{
		{[]string{"--credential-offer-uri", "openid-credential-offer://?credential_offer=offer", "--tx-code", "123456"}, true, "123456"},
		{[]string{"--tx_code", "654321"}, true, "654321"},
		{[]string{"openid4vp://?request_uri=https://verifier.example/request"}, true, ""},
		{[]string{"--credential-offer-uri", "openid-credential-offer://?credential_offer=offer", "openid4vp://"}, false, ""},
		{[]string{"https://wrong.example"}, false, ""},
	} {
		opts, err := parseRunOptions(row.args)
		if (err == nil) != row.valid || row.valid && opts.TxCode != row.tx {
			t.Fatalf("%q: opts=%+v err=%v", row.args, opts, err)
		}
	}
}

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
