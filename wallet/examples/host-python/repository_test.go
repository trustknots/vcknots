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
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	holderfixture "github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/repotest"
)

func pythonPort(t *testing.T) abi.HostFunc {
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
	t.Cleanup(func() {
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
	record["Schema"] = 99
	for _, request := range []struct {
		method  string
		version int
		input   any
	}{
		{"repository.capabilities", 1, map[string]any{}}, {"repository.put_issuance_end", 2, terminal},
	} {
		raw, err := abi.Marshal(struct {
			Version int `json:"repository_version"`
			Input   any `json:"input"`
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
	raw, err := host(t.Context(), "repository.capabilities", []byte(`{"repository_version":2,"input":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Output struct {
			Version         int  `json:"repository_version"`
			RetireHolderKey bool `json:"retire_holder_key"`
		} `json:"output"`
	}
	if err := abi.Unmarshal(raw, &result); err != nil || result.Output.Version != 2 || !result.Output.RetireHolderKey {
		t.Fatal(string(raw), err)
	}
}

func TestDIDPresentation(t *testing.T) {
	format, err := ldpvc.New(ldpvc.Options{Now: func() time.Time { return holderfixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	repotest.TestDIDPresentation(t, func(t *testing.T) wallet.Repository { return abi.NewRepository(pythonPort(t)) }, repotest.DIDPresentationAdapters{
		JWTVC: jwtvc.Format{}, LDPVC: format, Keys: func() key.Store { return &soft.Store{} },
		DID: func(method string, client *http.Client) (wallet.PublicKeyResolver, error) {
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
