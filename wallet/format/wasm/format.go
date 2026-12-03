// Package wasm loads import-free Format plugins with isolated, bounded memories.
package wasm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/internal/formatwire"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
)

const documentLimit = 4 << 20

// DefaultTimeout is the recommended execution budget for one plugin operation.
const DefaultTimeout = 5 * time.Second

var errRefused = errors.New("wasm: plugin refused operation")

// Options fixes the plugin's resource policy at construction.
type Options struct {
	// Timeout must be positive and bounds compilation and each operation separately.
	Timeout time.Duration
}

// Format owns a compiled plugin; each operation gets a fresh instance.
type Format struct {
	runtime  wazero.Runtime
	compiled wazero.CompiledModule
	id       string
	timeout  time.Duration
}

var _ format.Format = (*Format)(nil)

// New compiles an import-free ABI v1 plugin with bounded execution and memory.
func New(ctx context.Context, binary []byte, id string, options Options) (_ *Format, err error) {
	if id == "" || options.Timeout <= 0 {
		return nil, fmt.Errorf("%w: wasm needs a format ID and a positive timeout", errconfig.ErrConfig)
	}
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	if err := validateModule(binary); err != nil {
		return nil, fmt.Errorf("%w: %w", errconfig.ErrConfig, err)
	}
	runtime := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithMemoryLimitPages(256).WithCloseOnContextDone(true))
	defer func() {
		if err != nil {
			err = errors.Join(err, runtime.Close(context.WithoutCancel(ctx)))
		}
	}()
	compiled, err := runtime.CompileModule(ctx, binary)
	if err != nil {
		return nil, fmt.Errorf("%w: compile wasm plugin: %w", errconfig.ErrConfig, err)
	}
	if compiled.ExportedMemories()["memory"] == nil {
		return nil, fmt.Errorf("%w: wasm plugin needs exported memory", errconfig.ErrConfig)
	}
	for _, signature := range []struct {
		name            string
		params, results []api.ValueType
	}{
		{"abi_version", nil, []api.ValueType{api.ValueTypeI32}},
		{"alloc", []api.ValueType{api.ValueTypeI32}, []api.ValueType{api.ValueTypeI32}},
		{"free", []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, nil},
		{"parse", []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}},
		{"verify", []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}},
		{"present", []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}},
		{"finish", []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}, []api.ValueType{api.ValueTypeI64}},
	} {
		function := compiled.ExportedFunctions()[signature.name]
		if function == nil || !slices.Equal(function.ParamTypes(), signature.params) || !slices.Equal(function.ResultTypes(), signature.results) {
			return nil, fmt.Errorf("%w: wasm plugin export %s has the wrong signature", errconfig.ErrConfig, signature.name)
		}
	}
	f := &Format{runtime: runtime, compiled: compiled, id: id, timeout: options.Timeout}
	if err := f.invoke(ctx, func(ctx context.Context, module api.Module) error {
		version, err := module.ExportedFunction("abi_version").Call(ctx)
		if err != nil {
			return fmt.Errorf("wasm: plugin ABI version: %w", err)
		}
		if version[0] != 1 {
			return fmt.Errorf("wasm: plugin ABI version %d, want 1", version[0])
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("%w: %w", errconfig.ErrConfig, err)
	}
	return f, nil
}

// Close releases the plugin runtime and every active instance.
func (f *Format) Close(ctx context.Context) error {
	if f == nil || f.runtime == nil {
		return fmt.Errorf("%w: wasm Format is not constructed", errconfig.ErrConfig)
	}
	return f.runtime.Close(ctx)
}

// ID returns the format ID supplied at construction.
func (f *Format) ID() string {
	if f == nil {
		return ""
	}
	return f.id
}

func (f *Format) invoke(ctx context.Context, operation func(context.Context, api.Module) error) (err error) {
	if f == nil || f.runtime == nil || f.compiled == nil {
		return fmt.Errorf("%w: wasm Format is not constructed", errconfig.ErrConfig)
	}
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	module, err := f.runtime.InstantiateModule(ctx, f.compiled, wazero.NewModuleConfig().WithName("").WithStartFunctions())
	if err != nil {
		return fmt.Errorf("wasm: instantiate plugin: %w", err)
	}
	defer func() { err = errors.Join(err, module.Close(context.WithoutCancel(ctx))) }()
	return operation(ctx, module)
}

// Parse parses credential bytes without host calls.
func (f *Format) Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
	var out credential.ParsedCredential
	err := f.invoke(ctx, func(ctx context.Context, module api.Module) error {
		if err := f.call(ctx, module, "parse", raw, &out); err != nil {
			if errors.Is(err, errRefused) {
				return fmt.Errorf("%w: %w", credential.ErrRefused, err)
			}
			return err
		}
		if out.Format != f.id {
			return fmt.Errorf("wasm: plugin returned format %q, want %q", out.Format, f.id)
		}
		var err error
		out, err = formatwire.NewParsedCredential(raw, out)
		if err != nil {
			return fmt.Errorf("%w: %w", credential.ErrRefused, err)
		}
		return nil
	})
	return out, err
}

// VerifyProof verifies the proof using only the supplied issuer keys.
func (f *Format) VerifyProof(ctx context.Context, raw []byte, keys []credential.IssuerKey) (credential.ProofVerification, error) {
	var out credential.ProofVerification
	err := f.invoke(ctx, func(ctx context.Context, module api.Module) error {
		err := f.call(ctx, module, "verify", formatwire.VerifyRequest{Raw: raw, Keys: keys}, &out)
		if errors.Is(err, errRefused) {
			return fmt.Errorf("%w: %w", credential.ErrRefused, err)
		}
		return err
	})
	return out, err
}

// Present presents claims, signing in Go when a holder is supplied.
func (f *Format) Present(ctx context.Context, in presentation.PresentInput, store key.Store) (presentation.Presentation, error) {
	var out presentation.Presentation
	err := f.invoke(ctx, func(ctx context.Context, module api.Module) error {
		var signing formatwire.SigningInput
		if err := f.call(ctx, module, "present", in, &signing); err != nil {
			return err
		}
		var signature []byte
		if in.Holder != nil {
			if store == nil {
				return fmt.Errorf("wasm: nil holder key store")
			}
			if signing.Algorithm != in.Holder.Algorithm {
				return fmt.Errorf("wasm: plugin signing algorithm differs from holder")
			}
			var err error
			signature, err = store.Sign(ctx, in.Holder.ID, signing.Algorithm, signing.Message)
			if err != nil {
				return fmt.Errorf("wasm: sign presentation: %w", err)
			}
		}
		return f.call(ctx, module, "finish", formatwire.FinishRequest{State: signing.State, Signature: signature}, &out)
	})
	return out, err
}

func (f *Format) call(ctx context.Context, module api.Module, operation string, input, output any) error {
	request, err := formatwire.Marshal(formatwire.FormatInput[any]{Format: f.id, Value: input}, nil)
	if err != nil {
		return fmt.Errorf("wasm: encode %s: %w", operation, err)
	}
	if len(request) > documentLimit {
		return fmt.Errorf("wasm: %s request exceeds 4 MiB: %w", operation, errRefused)
	}
	allocated, err := module.ExportedFunction("alloc").Call(ctx, uint64(len(request)))
	if err != nil {
		return fmt.Errorf("wasm: allocate %s request: %w", operation, err)
	}
	pointer := allocated[0]
	if !module.Memory().Write(uint32(pointer), request) {
		return fmt.Errorf("wasm: %s allocation outside memory", operation)
	}
	result, err := module.ExportedFunction(operation).Call(ctx, pointer, uint64(len(request)))
	if err != nil {
		return fmt.Errorf("wasm: %s: %w", operation, err)
	}
	if result[0] == 0 {
		return fmt.Errorf("%s: %w", operation, errRefused)
	}
	outPointer, size := uint32(result[0]>>32), uint32(result[0])
	if size > documentLimit {
		return fmt.Errorf("wasm: %s response exceeds 4 MiB", operation)
	}
	document, ok := module.Memory().Read(outPointer, size)
	if !ok {
		return fmt.Errorf("wasm: %s result outside memory", operation)
	}
	document = bytes.Clone(document)
	for _, allocation := range [][2]uint64{{pointer, uint64(len(request))}, {uint64(outPointer), uint64(size)}} {
		if _, err := module.ExportedFunction("free").Call(ctx, allocation[0], allocation[1]); err != nil {
			return fmt.Errorf("wasm: free %s buffer: %w", operation, err)
		}
	}
	if err := formatwire.Unmarshal(document, output, nil); err != nil {
		return fmt.Errorf("wasm: decode %s response: %w", operation, err)
	}
	return nil
}
