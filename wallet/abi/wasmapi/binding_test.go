package wasmapi_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

var guest struct {
	sync.Once
	code []byte
	err  error
}

var compilationCache = wazero.NewCompilationCache()

func probeBinary(t *testing.T) []byte {
	t.Helper()
	guest.Do(func() {
		path := filepath.Join(t.TempDir(), "probe.wasm")
		cmd := exec.Command("go", "build", "-buildmode=c-shared", "-o", path, "./cmd/jspiprobe")
		cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
		if output, err := cmd.CombinedOutput(); err != nil {
			guest.err = fmt.Errorf("build probe: %w\n%s", err, output)
			return
		}
		guest.code, guest.err = os.ReadFile(path)
	})
	if guest.err != nil {
		t.Fatal(guest.err)
	}
	return guest.code
}

func probeModule(t *testing.T, host func(context.Context, api.Module, uint32, uint32, uint32, uint32) uint64) (api.Module, *bytes.Buffer) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping WASM ABI probe guest build and execution in short mode")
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
	if _, err := runtime.NewHostModuleBuilder("wallet_host").NewFunctionBuilder().WithFunc(host).Export("call").Instantiate(ctx); err != nil {
		t.Fatal(err)
	}
	var diagnostics bytes.Buffer
	module, err := runtime.InstantiateWithConfig(ctx, probeBinary(t), wazero.NewModuleConfig().WithStartFunctions("_initialize").WithStdout(&diagnostics).WithStderr(&diagnostics).WithSysWalltime().WithSysNanotime().WithRandSource(bytes.NewReader(make([]byte, 4096))))
	if err != nil {
		t.Fatalf("instantiate probe: %v\n%s", err, &diagnostics)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(diagnostics.String())
		}
	})
	return module, &diagnostics
}

func allocateBytes(t *testing.T, ctx context.Context, module api.Module, value []byte) uint32 {
	t.Helper()
	out, err := module.ExportedFunction("alloc").Call(ctx, uint64(len(value)))
	if err != nil {
		t.Fatal(err)
	}
	ptr := uint32(out[0])
	if !module.Memory().Write(ptr, value) {
		t.Fatal("guest allocation outside memory")
	}
	return ptr
}

func wasmBinding(t *testing.T, host abi.HostFunc) abi.HostFunc {
	t.Helper()
	var frames []*error
	module, _ := probeModule(t, func(ctx context.Context, module api.Module, methodPtr, methodSize, requestPtr, requestSize uint32) uint64 {
		method, ok := module.Memory().Read(methodPtr, methodSize)
		if !ok {
			t.Fatal("method outside guest memory")
		}
		request, ok := module.Memory().Read(requestPtr, requestSize)
		if !ok {
			t.Fatal("request outside guest memory")
		}
		response, err := host(ctx, string(method), bytes.Clone(request))
		if err != nil {
			*frames[len(frames)-1] = err
			return 0
		}
		ptr := allocateBytes(t, ctx, module, response)
		return uint64(ptr)<<32 | uint64(len(response))
	})
	return func(ctx context.Context, method string, request []byte) ([]byte, error) {
		var hostErr error
		frames = append(frames, &hostErr)
		defer func() { frames = frames[:len(frames)-1] }()
		methodPtr := allocateBytes(t, ctx, module, []byte(method))
		requestPtr := allocateBytes(t, ctx, module, request)
		defer func() {
			for _, ptr := range []uint32{methodPtr, requestPtr} {
				if _, err := module.ExportedFunction("free").Call(context.Background(), uint64(ptr)); err != nil {
					t.Error(err)
				}
			}
		}()
		result, err := module.ExportedFunction("port_call").Call(ctx, uint64(methodPtr), uint64(len(method)), uint64(requestPtr), uint64(len(request)))
		if hostErr != nil {
			return nil, hostErr
		}
		if err != nil {
			return nil, err
		}
		ptr, size := uint32(result[0]>>32), uint32(result[0])
		value, ok := module.Memory().Read(ptr, size)
		if !ok {
			return nil, fmt.Errorf("response outside guest memory")
		}
		response := bytes.Clone(value)
		if _, err := module.ExportedFunction("free").Call(ctx, uint64(ptr)); err != nil {
			return nil, err
		}
		return response, nil
	}
}

func TestBinding(t *testing.T) { abitest.TestBinding(t, wasmBinding) }

func TestMalformedHostBufferRefused(t *testing.T) {
	for _, name := range []string{"unregistered", "oversized", "double free", "stale"} {
		t.Run(name, func(t *testing.T) {
			module, diagnostics := probeModule(t, func(ctx context.Context, module api.Module, _, _, _, _ uint32) uint64 {
				if name == "unregistered" {
					return uint64(1)<<32 | 1
				}
				ptr := allocateBytes(t, ctx, module, []byte{0})
				if name == "oversized" {
					return uint64(ptr)<<32 | 2
				}
				count := 1
				if name == "double free" {
					count = 2
				}
				for range count {
					if _, err := module.ExportedFunction("free").Call(ctx, uint64(ptr)); err != nil {
						t.Fatal(err)
					}
				}
				return uint64(ptr)<<32 | 1
			})
			ctx := t.Context()
			method := []byte("repository.list")
			request := []byte(`{"input":{}}`)
			methodPtr := allocateBytes(t, ctx, module, method)
			requestPtr := allocateBytes(t, ctx, module, request)
			_, err := module.ExportedFunction("port_call").Call(ctx, uint64(methodPtr), uint64(len(method)), uint64(requestPtr), uint64(len(request)))
			if err == nil || !bytes.Contains(diagnostics.Bytes(), []byte("wasmapi: invalid buffer")) {
				t.Fatalf("malformed host buffer did not retain its refusal: %v\n%s", err, diagnostics)
			}
		})
	}
}

func TestPortCallbackDoesNotDeadlock(t *testing.T) {
	var binding abi.HostFunc
	calls := 0
	binding = wasmBinding(t, func(ctx context.Context, method string, request []byte) ([]byte, error) {
		if method == "repository.capabilities" {
			return []byte(`{"output":{"contract":"vcknots.wallet.repository","repository_version":"1.0.0"}}`), nil
		}
		if method == "key_store.capabilities" {
			return []byte(`{"output":{"key_store_version":"1.0.0"}}`), nil
		}
		calls++
		if method == "repository.list" {
			if _, err := binding(ctx, "repository.delete_grant", []byte(`{"input":{"dataset":"callback","expect":0}}`)); err != nil {
				return nil, err
			}
			return []byte(`{"output":[]}`), nil
		}
		return []byte(`{"output":{}}`), nil
	})
	if _, err := abi.NewRepository(binding).List(t.Context()); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("host calls=%d, want 2", calls)
	}
}

func TestRefreshRepository(t *testing.T) {
	abitest.TestRefreshRepository(t, func(t *testing.T, host abi.HostFunc) abi.HostFunc { return wasmBinding(t, host) }, mem.New())
}

func TestRefreshContinuation(t *testing.T) { abitest.TestRefreshContinuation(t, wasmBinding) }

// TestLegacyKeyRetirement checks the host callback transport and the
// Repository and Key Store proxies for a legacy key discard. The guest's
// public operations and Open's version negotiation are checked by TestOpBinding.
func TestLegacyKeyRetirement(t *testing.T) {
	abitest.TestLegacyKeyRetirement(t, func(t *testing.T, host abi.HostFunc) abi.HostFunc { return wasmBinding(t, host) }, mem.New(), &soft.Store{})
}
