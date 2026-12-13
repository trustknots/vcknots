//go:build vcknots_admission_candidate

package wasmapi_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tetratelabs/wazero/api"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest/reftest"
)

// exportCall calls a guest export that takes a handle and two buffers.
func exportCall(t *testing.T, module api.Module, export string) reftest.ReferenceCallFunc {
	return func(ctx context.Context, ref uint64, name string, request []byte) ([]byte, error) {
		namePtr := allocateBytes(t, ctx, module, []byte(name))
		requestPtr := allocateBytes(t, ctx, module, request)
		defer func() {
			for _, ptr := range []uint32{namePtr, requestPtr} {
				if _, err := module.ExportedFunction("free").Call(context.Background(), uint64(ptr)); err != nil {
					t.Error(err)
				}
			}
		}()
		output, err := module.ExportedFunction(export).Call(ctx, ref, uint64(namePtr), uint64(len(name)), uint64(requestPtr), uint64(len(request)))
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", export, name, err)
		}
		return opResponseBytes(t, ctx, module, output[0]), nil
	}
}

// referenceInstance instantiates another guest that holds no Wallet and
// returns its reference_call: a JS host forwards its Wallet's Repository
// callbacks to such an instance.
func referenceInstance(t *testing.T) reftest.ReferenceCallFunc {
	t.Helper()
	module, _ := opModule(t, map[string]abi.HostFunc{})
	return exportCall(t, module, "reference_call")
}

// The reference keeps its state in memory: a wasip1 guest has no bolt
// store, so durability needs a native reference.
func TestOpReference(t *testing.T) {
	reftest.TestOpReference(t, opBinding, referenceInstance, false)
}

func refusal(t *testing.T) func([]byte, error) error {
	return func(data []byte, err error) error {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var response abi.Response
		if err := abi.Unmarshal(data, &response); err != nil {
			t.Fatal(err)
		}
		if response.Error == nil {
			return nil
		}
		return response.Error
	}
}

// An instance that serves a reference refuses Wallet calls, and one that
// serves a Wallet refuses reference calls.
func TestOpReferenceInstanceServesOneRole(t *testing.T) {
	open := []byte(`{"input":{"repository_version":"1.0.0","store":{"kind":"memory"},"writer_generation":0,"clock":{"kind":"host"}}}`)
	references, _ := opModule(t, map[string]abi.HostFunc{})
	if err := refusal(t)(exportCall(t, references, "reference_call")(t.Context(), 0, "reference.open", open)); err != nil {
		t.Fatal(err)
	}
	const invalidPtr = uint64(1) << 31
	for name, args := range map[string][]uint64{
		"wallet_call":          {0, invalidPtr, 4, invalidPtr, 4},
		"wallet_register_port": {invalidPtr, 4},
	} {
		out, err := references.ExportedFunction(name).Call(t.Context(), args...)
		if err != nil {
			t.Fatal(err)
		}
		answer := opResponseBytes(t, t.Context(), references, out[0])
		if err := refusal(t)(answer, nil); !errors.Is(err, abi.ErrReference) || !strings.Contains(err.Error(), "serves a reference Repository") {
			t.Fatalf("%s on a reference instance = %s", name, answer)
		}
		var wire abi.Response
		if err := abi.Unmarshal(answer, &wire); err != nil || string(wire.Output) != "null" {
			t.Fatalf("%s refusal shape = %s (%v)", name, answer, err)
		}
	}
	wallets, _ := opModule(t, map[string]abi.HostFunc{"host": nil})
	out, err := wallets.ExportedFunction("reference_call").Call(t.Context(), 0, invalidPtr, 4, invalidPtr, 4)
	if err != nil {
		t.Fatal(err)
	}
	answer := opResponseBytes(t, t.Context(), wallets, out[0])
	if err := refusal(t)(answer, nil); !errors.Is(err, abi.ErrReference) || !strings.Contains(err.Error(), "serves a Wallet") {
		t.Fatalf("reference_call on a Wallet instance = %s", answer)
	}
	reftest.TestReferenceAnswerShape(t, answer)
}

func TestReferenceStops(t *testing.T) { reftest.TestReferenceStops(t, referenceInstance, false) }

// A buffer outside the guest's memory is refused before the reference table,
// in the reference's response shape.
func TestReferenceEntryFailureShape(t *testing.T) {
	module, _ := opModule(t, map[string]abi.HostFunc{})
	output, err := module.ExportedFunction("reference_call").Call(t.Context(), 0, uint64(1)<<31, 4, uint64(1)<<31, 4)
	if err != nil {
		t.Fatal(err)
	}
	reftest.TestReferenceAnswerShape(t, opResponseBytes(t, t.Context(), module, output[0]))
}
