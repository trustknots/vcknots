package hostnode_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	"fmt"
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
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/key/keytest"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
	"pgregory.net/rapid"
)

func nodePort(t *testing.T) abi.HostFunc {
	t.Helper()
	if testing.Short() {
		t.Skip("short mode skips the external Node host")
	}
	return startNodePort(t, t.Cleanup)
}

func startNodePort(t *testing.T, cleanup func(func())) abi.HostFunc {
	t.Helper()
	command := exec.Command("node", "stdio.mjs")
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var diagnostics bytes.Buffer
	command.Stderr = &diagnostics
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	cleanup(func() {
		if err := stdin.Close(); err != nil {
			t.Error(err)
		}
		if err := command.Wait(); err != nil {
			t.Errorf("node host: %v\n%s", err, &diagnostics)
		}
	})
	reader := bufio.NewReader(stdout)
	var mutex sync.Mutex
	return func(ctx context.Context, method string, request []byte) ([]byte, error) {
		mutex.Lock()
		defer mutex.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := abi.Marshal(struct {
			Method  string         `json:"method"`
			Request jsontext.Value `json:"request"`
		}{method, request})
		if err != nil {
			return nil, err
		}
		if _, err := stdin.Write(append(data, '\n')); err != nil {
			return nil, fmt.Errorf("write node request: %w", err)
		}
		for {
			response, err := reader.ReadBytes('\n')
			if err != nil {
				return nil, fmt.Errorf("read node response: %w", err)
			}
			var message struct {
				Poll bool `json:"poll"`
			}
			if err := abi.Unmarshal(response, &message); err == nil && message.Poll {
				answer, err := abi.Marshal(struct {
					Cancelled bool `json:"cancelled"`
				}{ctx.Err() != nil})
				if err != nil {
					return nil, err
				}
				if _, err := stdin.Write(append(answer, '\n')); err != nil {
					return nil, fmt.Errorf("write cancellation response: %w", err)
				}
				continue
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return response, nil
		}
	}
}

func TestRepository(t *testing.T) {
	repotest.TestRepository(t, abi.NewRepository(nodePort(t)))
}

func TestRepositoryAllocationProperty(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode skips the external Node host")
	}
	rapid.Check(t, repotest.AllocationOracle(func(rt *rapid.T) wallet.Repository {
		return abi.NewRepository(startNodePort(t, rt.Cleanup))
	}))
}

func TestRepositoryUnallocatedKeyRetirementProperty(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode skips the external Node host")
	}
	rapid.Check(t, repotest.UnallocatedKeyRetirementOracle(func(rt *rapid.T) wallet.Repository {
		return abi.NewRepository(startNodePort(t, rt.Cleanup))
	}, wallet.Repository.RetireUnallocatedKey))
}

// The host process keeps its state, so a reopen builds a new Repository proxy
// over the same port, as a restarted guest would.
func TestRepositoryAllocationMembersProperty(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode skips the external Node host")
	}
	rapid.Check(t, repotest.AllocationMembersOracle(func(rt *rapid.T) (wallet.Repository, func() wallet.Repository) {
		port := startNodePort(t, rt.Cleanup)
		return abi.NewRepository(port), func() wallet.Repository { return abi.NewRepository(port) }
	}))
}

func TestKeyStore(t *testing.T) {
	keytest.TestStore(t, abi.NewKeyStore(nodePort(t)))
}

func TestKeyAllocation(t *testing.T) {
	keytest.TestAllocator(t, abi.NewKeyStore(nodePort(t)))
}

func TestMaintenanceHostSchemaProcess(t *testing.T) {
	host := nodePort(t)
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
	didpresentation.Test(t, func(t *testing.T) wallet.Repository { return abi.NewRepository(nodePort(t)) }, didpresentation.Adapters{
		JWTVC: jwtvc.Format{}, LDPVC: format, Keys: func() key.AllocatingStore { return &soft.Store{} },
		DID: func(method string, client *http.Client) (trust.KeyResolver, error) {
			return did.New(did.Options{Methods: []string{method}, Client: client})
		},
	})
}
