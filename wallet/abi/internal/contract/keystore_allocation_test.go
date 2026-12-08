package contract_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
)

// allocationHost answers allocation calls with a soft store, then lets a test replace the reply.
type allocationHost struct {
	hostStores
	capabilities string
	reply        func(method string, refs []key.Ref) abi.Response
	calls        map[string]int
}

func (h *allocationHost) call(ctx context.Context, method string, data []byte) ([]byte, error) {
	if h.calls == nil {
		h.calls = map[string]int{}
	}
	h.calls[method]++
	if method == "key_store.capabilities" && h.capabilities != "" {
		return abi.Marshal(abi.Response{Output: []byte(h.capabilities)})
	}
	if method != "key_store.allocate" || h.reply == nil {
		return h.hostStores.call(ctx, method, data)
	}
	raw, err := h.hostStores.call(ctx, method, data)
	if err != nil {
		return nil, err
	}
	var response abi.Response
	if err := abi.Unmarshal(raw, &response); err != nil {
		return nil, err
	}
	var refs []key.Ref
	if err := abi.Unmarshal(response.Output, &refs); err != nil {
		return nil, err
	}
	return abi.Marshal(h.reply(method, refs))
}

func TestKeyStoreAllocationRefusesLegacyHosts(t *testing.T) {
	spec := key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding}
	for _, reply := range []string{`{}`, `{"key_store_version":0}`, `{"key_store_version":2}`, `{"key_store_version":"1"}`, `{"key_store_version":null}`} {
		t.Run(reply, func(t *testing.T) {
			host := &allocationHost{capabilities: reply}
			keys := abi.NewKeyStore(host.call)
			if refs, err := keys.Allocate(t.Context(), "allocation", spec); !errors.Is(err, wallet.ErrConfig) || refs != nil {
				t.Fatalf("Allocate on %s = %v, %v", reply, refs, err)
			}
			if err := keys.Release(t.Context(), "allocation"); !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("Release on %s = %v", reply, err)
			}
			if err := keys.Retire(t.Context(), "allocation", "key"); !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("Retire on %s = %v", reply, err)
			}
			if n := host.calls["key_store.allocate"] + host.calls["key_store.release"] + host.calls["key_store.retire"]; n != 0 {
				t.Fatalf("legacy host received %d allocation calls", n)
			}
		})
	}
}

func TestKeyStoreAllocationExposesOnlyCompleteBatches(t *testing.T) {
	spec := key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding}
	cause := errors.New("platform keychain locked")
	for name, tc := range map[string]struct {
		reply func([]key.Ref) abi.Response
		want  func(error) bool
	}{
		"partial batch": {func(refs []key.Ref) abi.Response {
			raw, _ := abi.Marshal(refs[:1]) //nolint:errcheck // A Ref slice always marshals.
			return abi.Response{Output: raw}
		}, func(err error) bool { return errors.Is(err, credential.ErrSchema) }},
		"repeated key": {func(refs []key.Ref) abi.Response {
			raw, _ := abi.Marshal([]key.Ref{refs[0], refs[0]}) //nolint:errcheck // A Ref slice always marshals.
			return abi.Response{Output: raw}
		}, func(err error) bool { return errors.Is(err, credential.ErrSchema) }},
		// The envelope carries output or error, never both: no Ref escapes.
		"refs with error": {func(refs []key.Ref) abi.Response {
			raw, _ := abi.Marshal(refs) //nolint:errcheck // A Ref slice always marshals.
			return abi.Response{Output: raw, Error: abi.NewError(cause)}
		}, func(err error) bool { return err != nil }},
		"error": {func([]key.Ref) abi.Response {
			return abi.Response{Error: abi.NewError(cause)}
		}, func(err error) bool { return err != nil && strings.Contains(err.Error(), cause.Error()) }},
		"cancelled": {func([]key.Ref) abi.Response {
			return abi.Response{Error: abi.NewError(key.ErrCancelled)}
		}, func(err error) bool { return errors.Is(err, key.ErrCancelled) }},
	} {
		t.Run(name, func(t *testing.T) {
			host := &allocationHost{reply: func(_ string, refs []key.Ref) abi.Response { return tc.reply(refs) }}
			refs, err := abi.NewKeyStore(host.call).Allocate(t.Context(), "allocation", spec)
			if refs != nil || !tc.want(err) {
				t.Fatalf("Allocate = %v, %v", refs, err)
			}
		})
	}
}
