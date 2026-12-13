package wasmapi_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

// guestTags are the build tags of the guest under test; a candidate test
// build adds its tag.
var guestTags string

var opGuest struct {
	sync.Once
	code []byte
	err  error
}

func opBinary(t *testing.T) []byte {
	t.Helper()
	opGuest.Do(func() {
		path := filepath.Join(t.TempDir(), "wallet.wasm")
		cmd := exec.Command("go", "build", "-buildmode=c-shared", "-tags="+guestTags, "-o", path, "./cmd/wallet")
		cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
		if output, err := cmd.CombinedOutput(); err != nil {
			opGuest.err = fmt.Errorf("build wallet: %w\n%s", err, output)
			return
		}
		opGuest.code, opGuest.err = os.ReadFile(path)
	})
	if opGuest.err != nil {
		t.Fatal(opGuest.err)
	}
	return opGuest.code
}

func opModule(t *testing.T, ports map[string]abi.HostFunc) (api.Module, *bytes.Buffer) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping WASM ABI operation guest build and execution in short mode")
	}
	ctx := t.Context()
	runtime := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigInterpreter().WithCompilationCache(compilationCache))
	t.Cleanup(func() {
		if err := runtime.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, runtime); err != nil {
		t.Fatal(err)
	}
	host := func(ctx context.Context, module api.Module, methodPtr, methodSize, requestPtr, requestSize uint32) uint64 {
		method, ok := module.Memory().Read(methodPtr, methodSize)
		if !ok {
			t.Fatal("method outside memory")
		}
		request, ok := module.Memory().Read(requestPtr, requestSize)
		if !ok {
			t.Fatal("request outside memory")
		}
		name, operation, ok := strings.Cut(string(method), "/")
		if !ok {
			t.Fatalf("missing registration in %s", method)
		}
		callback, ok := ports[name]
		if !ok {
			t.Fatalf("unregistered port %q", name)
		}
		response, err := callback(ctx, operation, bytes.Clone(request))
		if err != nil {
			t.Fatal(err)
		}
		ptr := allocateBytes(t, ctx, module, response)
		return uint64(ptr)<<32 | uint64(len(response))
	}
	if _, err := runtime.NewHostModuleBuilder("wallet_host").NewFunctionBuilder().WithFunc(host).Export("call").Instantiate(ctx); err != nil {
		t.Fatal(err)
	}
	var diagnostics bytes.Buffer
	module, err := runtime.InstantiateWithConfig(ctx, opBinary(t), wazero.NewModuleConfig().WithStartFunctions("_initialize").WithStdout(&diagnostics).WithStderr(&diagnostics).WithSysWalltime().WithSysNanotime().WithRandSource(rand.Reader))
	if err != nil {
		t.Fatalf("instantiate wallet: %v\n%s", err, &diagnostics)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(diagnostics.String())
		}
	})
	for name := range ports {
		ptr := allocateBytes(t, ctx, module, []byte(name))
		out, err := module.ExportedFunction("wallet_register_port").Call(ctx, uint64(ptr), uint64(len(name)))
		if err != nil {
			t.Fatal(err)
		}
		var response struct {
			Output []any      `json:"output"`
			Error  *abi.Error `json:"error"`
		}
		if err := abi.Unmarshal(opResponseBytes(t, ctx, module, out[0]), &response); err != nil || response.Error != nil {
			t.Fatalf("register port: %+v, %v", response, err)
		}
		if _, err := module.ExportedFunction("free").Call(ctx, uint64(ptr)); err != nil {
			t.Fatal(err)
		}
	}
	return module, &diagnostics
}

func opResponseBytes(t *testing.T, ctx context.Context, module api.Module, output uint64) []byte {
	t.Helper()
	ptr, size := uint32(output>>32), uint32(output)
	out, ok := module.Memory().Read(ptr, size)
	if !ok {
		t.Fatal("op response outside memory")
	}
	result := bytes.Clone(out)
	if _, err := module.ExportedFunction("free").Call(ctx, uint64(ptr)); err != nil {
		t.Fatal(err)
	}
	return result
}

func opBinding(t *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc {
	t.Helper()
	module, diagnostics := opModule(t, ports)

	return func(ctx context.Context, ref uint64, op string, request []byte) ([]byte, error) {
		opPtr := allocateBytes(t, ctx, module, []byte(op))
		requestPtr := allocateBytes(t, ctx, module, request)
		defer func() {
			for _, ptr := range []uint32{opPtr, requestPtr} {
				if _, err := module.ExportedFunction("free").Call(context.Background(), uint64(ptr)); err != nil {
					t.Error(err)
				}
			}
		}()
		output, err := module.ExportedFunction("wallet_call").Call(ctx, ref, uint64(opPtr), uint64(len(op)), uint64(requestPtr), uint64(len(request)))
		if err != nil {
			return nil, fmt.Errorf("wallet_call %s: %w\n%s", op, err, diagnostics)
		}
		ptr, size := uint32(output[0]>>32), uint32(output[0])
		out, ok := module.Memory().Read(ptr, size)
		if !ok {
			return nil, fmt.Errorf("op response outside memory")
		}
		result := bytes.Clone(out)
		_, err = module.ExportedFunction("free").Call(ctx, uint64(ptr))
		return result, err
	}
}
func TestOpBinding(t *testing.T) { abitest.TestOps(t, opBinding) }

func TestOpRefreshContinuation(t *testing.T) { abitest.TestOpRefreshContinuation(t, opBinding) }

func TestOpForegroundCleanup(t *testing.T) { abitest.TestOpForegroundCleanup(t, opBinding, false) }

// Each case costs a full issuance under the race detector, and a wall-clock
// deadline cannot be placed after classification reliably at this speed, so
// the guest runs the ordinary refusal and the refusal with a lost grant-write
// reply; the deadline and grant-refusal cases run in process and over C, through
// the same op table code.
func TestOpRefreshRefusal(t *testing.T) {
	abitest.TestOpRefreshRefusal(t, opBinding, abitest.RefusalWritten, abitest.RefusalLost)
}

func TestOpGrantDeleteRecovery(t *testing.T) {
	abitest.TestOpGrantDeleteRecovery(t, opBinding, boltRepository)
}

func TestOpAllocationRecovery(t *testing.T) {
	abitest.TestOpAllocationRecovery(t, opBinding, boltRepository, false)
}

// boltRepository opens the bbolt Repository a host keeps in dir.
func boltRepository(t *testing.T, dir string) (wallet.Repository, func() error) {
	t.Helper()
	repo, err := bolt.Open(filepath.Join(dir, "wallet.db"))
	if err != nil {
		t.Fatal(err)
	}
	return repo, repo.Close
}

func TestOpenWasmRequiresRepositoryAndHTTP(t *testing.T) {
	for _, ports := range []string{`{"keys":"host","http":"host"}`, `{"keys":"host","repository":"host"}`} {
		t.Run(ports, func(t *testing.T) {
			call := opBinding(t, map[string]abi.HostFunc{"host": func(context.Context, string, []byte) ([]byte, error) { t.Fatal("open invoked host"); return nil, nil }})
			out, err := call(t.Context(), 0, "open", []byte(`{"input":{"repository_version":"1.0.0","ports":`+ports+`}}`))
			if err != nil {
				t.Fatal(err)
			}
			var response struct {
				Output []jsontext.Value `json:"output"`
				Error  *abi.Error       `json:"error"`
			}
			if err := abi.Unmarshal(out, &response); err != nil {
				t.Fatal(err)
			}
			if response.Error == nil || !errors.Is(response.Error, wallet.ErrConfig) {
				t.Fatalf("missing required wasm port accepted: %s", out)
			}
		})
	}
}

func TestOpInvalidBuffersReturnEnvelope(t *testing.T) {
	module, _ := opModule(t, map[string]abi.HostFunc{"host": func(_ context.Context, method string, _ []byte) ([]byte, error) {
		if method == "repository.capabilities" {
			return []byte(`{"output":{"contract":"vcknots.wallet.repository","repository_version":"1.0.0"}}`), nil
		}
		if method == "key_store.capabilities" {
			return []byte(`{"output":{"key_store_version":"1.0.0"}}`), nil
		}
		t.Fatal("unexpected port call")
		return nil, nil
	}})
	ctx := t.Context()
	request := []byte(`{"input":{"repository_version":"1.0.0","ports":{"repository":"host","keys":"host","http":"host"}}}`)
	reqPtr := allocateBytes(t, ctx, module, request)
	openPtr := allocateBytes(t, ctx, module, []byte("open"))
	opened, err := module.ExportedFunction("wallet_call").Call(ctx, 0, uint64(openPtr), 4, uint64(reqPtr), uint64(len(request)))
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Output []uint64   `json:"output"`
		Error  *abi.Error `json:"error"`
	}
	if err := abi.Unmarshal(opResponseBytes(t, ctx, module, opened[0]), &root); err != nil || root.Error != nil || len(root.Output) != 1 {
		t.Fatalf("open: %+v, %v", root, err)
	}
	op := allocateBytes(t, ctx, module, []byte("open"))
	for _, args := range [][]uint64{{0, 1, 1, 0, 0}, {0, uint64(op), 4, 1, 1}} {
		out, err := module.ExportedFunction("wallet_call").Call(ctx, args...)
		if err != nil {
			t.Fatalf("invalid buffer trapped: %v", err)
		}
		var response struct {
			Output any        `json:"output"`
			Error  *abi.Error `json:"error"`
		}
		raw := opResponseBytes(t, ctx, module, out[0])
		if err := abi.Unmarshal(raw, &response); err != nil || response.Error == nil || response.Output != nil {
			t.Fatalf("bad buffer envelope %s: %v", raw, err)
		}
	}
	release := allocateBytes(t, ctx, module, []byte("release"))
	empty := allocateBytes(t, ctx, module, []byte(`{"input":{}}`))
	closed, err := module.ExportedFunction("wallet_call").Call(ctx, root.Output[0], uint64(release), 7, uint64(empty), 12)
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		Output []any      `json:"output"`
		Error  *abi.Error `json:"error"`
	}
	if err := abi.Unmarshal(opResponseBytes(t, ctx, module, closed[0]), &response); err != nil || response.Error != nil {
		t.Fatalf("bad pointer lost wallet state: %+v, %v", response, err)
	}
	for _, ptr := range []uint32{op, openPtr, reqPtr, release, empty} {
		if _, err := module.ExportedFunction("free").Call(ctx, uint64(ptr)); err != nil {
			t.Fatal(err)
		}
	}
}
