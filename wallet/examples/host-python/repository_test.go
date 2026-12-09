package hostpython_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/testkit/didpresentation"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
	"pgregory.net/rapid"
)

func pythonPort(t *testing.T) abi.HostFunc {
	t.Helper()
	if testing.Short() {
		t.Skip("short mode skips the external Python host")
	}
	return startPythonPort(t, t.Cleanup)
}

func startPythonPort(t *testing.T, cleanup func(func())) abi.HostFunc {
	t.Helper()
	python := os.Getenv("PYTHON")
	if python == "" {
		python = "python3"
	}
	command := exec.Command(python, "repository.py")
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	cleanup(func() {
		if err := input.Close(); err != nil {
			t.Error(err)
		}
		if err := command.Wait(); err != nil {
			t.Error(err)
		}
	})
	scanner := bufio.NewScanner(output)
	scanner.Buffer(make([]byte, 4096), 8<<20)
	var mu sync.Mutex
	host := func(ctx context.Context, method string, data []byte) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		var body abi.RepositoryRequest
		if err := abi.Unmarshal(data, &body); err != nil {
			return nil, err
		}
		request, err := abi.Marshal(struct {
			Method  string                `json:"method"`
			Request abi.RepositoryRequest `json:"request"`
		}{method, body})
		if err != nil {
			return nil, err
		}
		if _, err := fmt.Fprintln(input, string(request)); err != nil {
			return nil, err
		}
		for scanner.Scan() {
			line := append([]byte(nil), scanner.Bytes()...)
			if string(line) != `{"poll":true}` {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return line, nil
			}
			if _, err := fmt.Fprintf(input, "{\"cancelled\":%t}\n", ctx.Err() != nil); err != nil {
				return nil, err
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("python response: %w", err)
		}
		return nil, io.ErrUnexpectedEOF
	}
	return host
}

func TestPythonRepository(t *testing.T) { repotest.TestRepository(t, abi.NewRepository(pythonPort(t))) }

func TestPythonRepositoryAllocationProperty(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode skips the external Python host")
	}
	rapid.Check(t, repotest.AllocationOracle(func(rt *rapid.T) wallet.Repository {
		return abi.NewRepository(startPythonPort(t, rt.Cleanup))
	}))
}

func TestPythonRepositoryUnallocatedKeyRetirementProperty(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode skips the external Python host")
	}
	rapid.Check(t, repotest.UnallocatedKeyRetirementOracle(func(rt *rapid.T) wallet.Repository {
		return abi.NewRepository(startPythonPort(t, rt.Cleanup))
	}, wallet.Repository.RetireUnallocatedKey))
}

// The host process keeps its state, so a reopen builds a new Repository proxy
// over the same port, as a restarted guest would.
func TestPythonRepositoryAllocationMembersProperty(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode skips the external Python host")
	}
	rapid.Check(t, repotest.AllocationMembersOracle(func(rt *rapid.T) (wallet.Repository, func() wallet.Repository) {
		port := startPythonPort(t, rt.Cleanup)
		return abi.NewRepository(port), func() wallet.Repository { return abi.NewRepository(port) }
	}))
}

func TestMaintenanceHostSchemaProcess(t *testing.T) {
	host := pythonPort(t)
	fixture, err := os.ReadFile(filepath.Join("..", "..", "abi", "testdata", "issuance-end-request.json"))
	if err != nil {
		t.Fatal(err)
	}
	var terminal map[string]any
	if err := abi.Unmarshal(fixture, &terminal); err != nil {
		t.Fatal(err)
	}
	record, ok := terminal["record"].(map[string]any)
	if !ok {
		t.Fatal("issuance-end fixture has no record object")
	}
	record["version"] = "99.0.0"
	for _, request := range []struct {
		method  string
		version string
		input   any
	}{
		{"repository.capabilities", "2.0.0", map[string]any{}},
		{"repository.capabilities", "0.4.0", map[string]any{}},
		{"repository.retire_unallocated_key", "0.4.0", map[string]any{"key_id": "previous-revision"}},
		{"repository.put_issuance_end", abi.RepositoryWireVersion, terminal},
	} {
		raw, err := abi.Marshal(struct {
			Version string `json:"repository_version"`
			Input   any    `json:"input"`
		}{request.version, request.input})
		if err != nil {
			t.Fatal(err)
		}
		response, err := host(t.Context(), request.method, raw)
		if err != nil {
			t.Fatal(err)
		}
		var result abi.Response
		if err := abi.Unmarshal(response, &result); err != nil || result.Error == nil || !slices.Contains(result.Error.Codes, "schema") {
			t.Fatal(string(response), err)
		}
	}
	// The refused revision 0.4.0 retirement queued nothing.
	if queued, err := abi.NewRepository(host).ListPendingKeyDeletions(t.Context()); err != nil || slices.Contains(queued, "previous-revision") {
		t.Fatalf("ListPendingKeyDeletions after a revision 0.4.0 retirement = %v, %v", queued, err)
	}
	raw, err := host(t.Context(), "repository.capabilities", []byte(`{"repository_version":"1.0.0","input":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Output struct {
			Contract string `json:"contract"`
			Version  string `json:"repository_version"`
		} `json:"output"`
	}
	if err := abi.Unmarshal(raw, &result); err != nil || result.Output.Contract != abi.RepositoryWireContract || result.Output.Version != abi.RepositoryWireVersion {
		t.Fatal(string(raw), err)
	}
}

func TestDIDPresentation(t *testing.T) {
	format := ldpvc.Format{}
	didpresentation.Test(t, func(t *testing.T) wallet.Repository { return abi.NewRepository(pythonPort(t)) }, didpresentation.Adapters{
		JWTVC: jwtvc.Format{}, LDPVC: format, Keys: func() key.AllocatingStore { return &soft.Store{} },
		DID: func(method string, client *http.Client) (trust.KeyResolver, error) {
			return did.New(did.Options{Methods: []string{method}, Client: client})
		},
	})
}

func TestNonASCIIPolicyTerminalDigest(t *testing.T) {
	raw, err := os.ReadFile("../../abi/testdata/issuance-end-request.json")
	if err != nil {
		t.Fatal(err)
	}
	var request wallet.IssuanceEndRequest
	if err := abi.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}
	request.Record.Policy.Formats = []string{"host:日本"}
	digest, err := request.Record.Policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	request.Record.Issued = []issuance.IssuedCredential{{ID: "not-stored", PolicyDigest: digest}}
	repo := abi.NewRepository(pythonPort(t))
	end, err := repo.PutIssuanceEnd(t.Context(), request)
	if err != nil || !end.NewDecision {
		t.Fatal("Go policy digest refused by Python terminal", end, err)
	}
	request.Record.Issued[0].PolicyDigest = "mismatched"
	if _, err := repo.PutIssuanceEnd(t.Context(), request); !errors.Is(err, issuance.ErrMalformed) {
		t.Fatal("mismatched digest bypassed terminal validation", err)
	}
}
