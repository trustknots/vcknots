package abitest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

// OpenRepository opens the durable Repository a host keeps in dir and
// returns a function that closes it. Each call opens a new instance over
// the state the previous one committed.
type OpenRepository func(t *testing.T, dir string) (wallet.Repository, func() error)

// drop says how the host loses a reply after its store committed: by
// replying that the call was cancelled, or by failing the transport.
type drop int

const (
	keep drop = iota
	dropCancelled
	dropTransport
)

// recoveryHost is one process image of a host whose Repository and key
// store are durable. The op fixtures (issuer, formats, roots) stay the
// fixture's; only the two stores carry state across images.
type recoveryHost struct {
	*scenario.Host
	keys  keyjournal.Store
	close func() error
	drops map[string]drop
	// lost holds the output of each call whose reply was dropped.
	lost map[string]any
	// calls counts the store calls of this image that reached their store.
	calls map[string]int
	// tokens counts the token requests of every image.
	tokens *int
}

func (h *recoveryHost) host(ctx context.Context, method string, data []byte) ([]byte, error) {
	if prefixOf(method) != "" && !strings.HasSuffix(method, ".capabilities") {
		h.calls[method]++
	}
	if method == "http.round_trip" {
		var req abi.Request
		var r struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(data, &req) == nil && json.Unmarshal(req.Input, &r) == nil && strings.HasSuffix(r.URL, "/token") {
			*h.tokens++
		}
	}
	var raw []byte
	var err error
	if prefixOf(method) == "key_store." {
		raw, err = h.journalCall(ctx, method, data)
	} else {
		raw, err = h.Host.Serve(ctx, method, data)
	}
	mode := h.drops[method]
	if err != nil || mode == keep {
		return raw, err
	}
	delete(h.drops, method)
	h.lost[method] = raw
	if mode == dropCancelled {
		return abi.Marshal(abi.Response{Error: abi.NewError(fmt.Errorf("host stopped after %s committed: %w", method, context.Canceled))})
	}
	return nil, fmt.Errorf("host connection lost after %s committed", method)
}

// prefixOf returns the store a method belongs to, or "" for another port.
func prefixOf(method string) string {
	for _, prefix := range []string{"repository.", "key_store."} {
		if strings.HasPrefix(method, prefix) {
			return prefix
		}
	}
	return ""
}

func (h *recoveryHost) journalCall(ctx context.Context, method string, data []byte) ([]byte, error) {
	var req abi.Request
	if err := abi.Unmarshal(data, &req); err != nil {
		return nil, err
	}
	out, err := h.journalOutput(ctx, method, req.Input)
	response := abi.Response{Error: abi.NewError(err)}
	if err == nil {
		if response.Output, err = abi.Marshal(out); err != nil {
			return nil, err
		}
	}
	return abi.Marshal(response)
}

func (h *recoveryHost) journalOutput(ctx context.Context, method string, data []byte) (any, error) {
	switch method {
	case "key_store.capabilities":
		return struct {
			KeyStoreVersion string `json:"key_store_version"`
		}{abi.KeyStoreWireVersion}, nil
	case "key_store.algorithms":
		return h.keys.Algorithms(ctx)
	case "key_store.generate":
		spec, err := scenario.Decode[key.Spec](data)
		if err != nil {
			return nil, err
		}
		return h.keys.Generate(ctx, spec)
	case "key_store.allocate":
		r, err := scenario.Decode[struct {
			ID   key.AllocationID `json:"id"`
			Spec key.Spec         `json:"spec"`
		}](data)
		if err != nil {
			return nil, err
		}
		return h.keys.Allocate(ctx, r.ID, r.Spec)
	case "key_store.release":
		r, err := scenario.Decode[struct {
			ID key.AllocationID `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, h.keys.Release(ctx, r.ID)
	case "key_store.retire":
		r, err := scenario.Decode[struct {
			ID    key.AllocationID `json:"id"`
			KeyID string           `json:"key_id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, h.keys.Retire(ctx, r.ID, r.KeyID)
	case "key_store.delete":
		ids, err := scenario.Decode[[]string](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, h.keys.Delete(ctx, ids...)
	case "key_store.sign":
		r, err := scenario.Decode[struct {
			ID        string        `json:"id"`
			Algorithm key.Algorithm `json:"algorithm"`
			Message   []byte        `json:"message"`
		}](data)
		if err != nil {
			return nil, err
		}
		signature, err := h.keys.SignDER(ctx, r.ID, r.Algorithm, r.Message)
		return struct {
			Signature []byte `json:"signature"`
			Encoding  string `json:"encoding"`
		}{signature, "der"}, err
	default:
		return nil, fmt.Errorf("unexpected journal call %q", method)
	}
}

// recoveryImage is one guest Wallet over one host image.
type recoveryImage struct {
	t      *testing.T
	host   *recoveryHost
	client scenario.OpClient
	wallet uint64
}

func (r recoveryImage) invoke(ctx context.Context, ref uint64, op string, in any) ([]json.RawMessage, error) {
	out, err := r.client.Invoke(ctx, ref, op, in)
	raw := make([]json.RawMessage, len(out))
	for n, v := range out {
		raw[n] = json.RawMessage(v)
	}
	return raw, err
}

func (r recoveryImage) must(ref uint64, op string, in any) []json.RawMessage {
	r.t.Helper()
	out, err := r.invoke(r.t.Context(), ref, op, in)
	if err != nil {
		r.t.Fatalf("%s: %v", op, err)
	}
	return out
}

func (r recoveryImage) handle(out []json.RawMessage) uint64 {
	r.t.Helper()
	var ref uint64
	if len(out) == 0 || abi.Unmarshal(out[0], &ref) != nil || ref == 0 {
		r.t.Fatalf("no handle in %s", out)
	}
	return ref
}

// stop releases the guest Wallet and closes the host's Repository, as both processes exiting would.
func (r recoveryImage) stop() {
	r.t.Helper()
	if _, err := r.invoke(context.Background(), r.wallet, "release", struct{}{}); err != nil {
		r.t.Fatal(err)
	}
	if err := r.host.close(); err != nil {
		r.t.Fatal(err)
	}
}

// journalOf reads the host key store's file directly.
func journalOf(t *testing.T, dir string) keyjournal.Snapshot {
	t.Helper()
	s, err := keyjournal.New(filepath.Join(dir, "keys.json")).Inspect()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestOpAllocationRecovery drives key allocation recovery through bind's
// wallet operations. Each process image is a new guest Wallet registered on
// a new port, over a host whose Repository open reopens from dir and whose
// key store is a file journal it rereads on every call. The host drops a
// reply after its store committed; the guest reports the cancellation or
// transport failure with no partial batch. A retry with the same issuance
// and Spec, from the same guest handle or from a new guest that restores
// the flow the host saved, and the cleanup operation of a later image,
// converge on one physical allocation. faults says whether bind's transport
// carries a failed host callback to the guest as a transport fault. A host
// callback of the C API or the wasip1 import returns only a response, so
// those bindings run the cancelled reply alone.
func TestOpAllocationRecovery(t *testing.T, bind OpBindingFunc, open OpenRepository, faults bool) {
	t.Helper()
	fixtures := scenario.NewHost(t)
	images := 0
	tokens := 0
	start := func(t *testing.T, dir string, drops map[string]drop) recoveryImage {
		t.Helper()
		repo, closeRepo := open(t, dir)
		if drops == nil {
			drops = map[string]drop{}
		}
		h := &recoveryHost{Host: fixtures, keys: keyjournal.New(filepath.Join(dir, "keys.json")), close: closeRepo, drops: drops, lost: map[string]any{}, calls: map[string]int{}, tokens: &tokens}
		fixtures.Repository = repo
		images++
		port := fmt.Sprintf("recovery-%d", images)
		call := bind(t, map[string]abi.HostFunc{port: h.host})
		r := recoveryImage{t: t, host: h, client: scenario.OpClient{T: t, Call: call}}
		ports := map[string]string{"repository": port, "keys": port, "http": port, "roots": port, "wallet_attester": port, "key_attester": port, "type_metadata": port, "log": port}
		r.wallet = r.handle(r.must(0, "open", map[string]any{"repository_version": abi.RepositoryWireVersion, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": port}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
		return r
	}
	spec := key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding}
	refsOf := func(t *testing.T, out []json.RawMessage) []key.Ref {
		t.Helper()
		var refs []key.Ref
		if len(out) != 1 || abi.Unmarshal(out[0], &refs) != nil {
			t.Fatalf("bind_keys output %s", out)
		}
		return refs
	}
	idsOf := func(refs []key.Ref) []string {
		ids := make([]string, len(refs))
		for n, ref := range refs {
			ids[n] = ref.ID
		}
		return ids
	}

	// lostCause checks that err carries the classification the host gave
	// the lost reply.
	lostCause := func(t *testing.T, mode drop, op string, err error) {
		t.Helper()
		var classified *abi.Error
		if err == nil || !errors.As(err, &classified) {
			t.Fatalf("%s error %v (%T) is not an ABI error", op, err, err)
		}
		switch mode {
		case dropCancelled:
			if !errors.Is(err, context.Canceled) || errors.Is(err, key.ErrCancelled) {
				t.Fatalf("%s lost reply classification %v; want the call cancellation", op, classified.Codes)
			}
		case dropTransport:
			if errors.Is(err, context.Canceled) || !slices.Equal(classified.Codes, []string{"internal"}) {
				t.Fatalf("%s lost reply classification %v; want the transport fault", op, classified.Codes)
			}
		}
	}
	// lostReply also checks that the call returned no batch.
	lostReply := func(t *testing.T, mode drop, op string, out []json.RawMessage, err error) {
		t.Helper()
		if err == nil || len(out) > 1 || len(out) == 1 && string(out[0]) != "null" {
			t.Fatalf("%s with a lost reply = %s, %v; want no batch", op, out, err)
		}
		lostCause(t, mode, op, err)
	}
	modeName := map[drop]string{dropCancelled: "cancelled", dropTransport: "transport"}
	modes := []drop{dropCancelled}
	if faults {
		modes = append(modes, dropTransport)
	}
	for _, mode := range modes {
		t.Run(modeName[mode]+" reply after the batch committed", func(t *testing.T) {
			dir := t.TempDir()
			r := start(t, dir, map[string]drop{"key_store.allocate": mode})
			is := r.handle(r.must(r.wallet, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
			out, err := r.invoke(t.Context(), r.wallet, "issuances.bind_keys", map[string]any{"issuance": is, "spec": spec})
			lostReply(t, mode, "bind_keys", out, err)
			committed := journalOf(t, dir)
			if len(committed.Allocations) != 1 || len(committed.Keys) != 2 {
				t.Fatalf("journal after the lost reply = %+v", committed)
			}

			// The retry names the same issuance and Spec and gets the committed batch.
			refs := refsOf(t, r.must(r.wallet, "issuances.bind_keys", map[string]any{"issuance": is, "spec": spec}))
			id := key.AllocationID("issuance/")
			for allocation, batch := range committed.Allocations {
				id = allocation
				if !slices.Equal(batch.Keys, idsOf(refs)) {
					t.Fatalf("retry returned %v; the store committed %v", idsOf(refs), batch.Keys)
				}
			}
			if again := journalOf(t, dir); len(again.Allocations) != 1 || len(again.Keys) != 2 {
				t.Fatalf("retry created keys: %+v", again)
			}
			if n := r.host.calls["key_store.allocate"]; n != 2 {
				t.Fatalf("allocate calls = %d; want the lost one and its retry", n)
			}
			// The batch is usable: the Wallet adopts it with the issuance's
			// credentials, which the fixture issuer binds to the returned public keys.
			for _, ref := range refs {
				fixtures.Keys[ref.ID] = ref
			}
			result := r.must(r.wallet, "issuances.receive_issued_batch", map[string]any{"issuance": is, "batch": wallet.Batch{Format: "dc+sd-jwt", CredentialIdentifier: "recovered", Credentials: [][]byte{fixtures.Raw("First", refs[0].ID), fixtures.Raw("Second", refs[1].ID)}, ConfigurationID: "degree"}})
			var batchResult wallet.BatchResult
			if err := abi.Unmarshal(result[0], &batchResult); err != nil || len(batchResult.Events) != 2 {
				t.Fatalf("receive = %s, %v", result, err)
			}
			r.stop()

			// A new image finds the adoption, the credentials and nothing to clean.
			next := start(t, dir, nil)
			defer next.stop()
			a, ok, err := fixtures.Repository.LookupKeyAllocation(t.Context(), id)
			if err != nil || !ok || a.State != wallet.KeyAllocationAdopted || !slices.Equal(a.Keys, idsOf(refs)) {
				t.Fatalf("allocation after reopen = %+v, %t, %v", a, ok, err)
			}
			next.must(next.wallet, "wallet.reconcile_key_cleanup", struct{}{})
			var rows []struct {
				Record struct {
					BoundKey string `json:"bound_key"`
				} `json:"record"`
			}
			// Only the binding matters here, so read it with a lenient decoder.
			if err := json.Unmarshal(next.must(next.wallet, "credentials.list", struct{}{})[0], &rows); err != nil {
				t.Fatal(err)
			}
			var bound []string
			for _, row := range rows {
				bound = append(bound, row.Record.BoundKey)
			}
			slices.Sort(bound)
			want := idsOf(refs)
			slices.Sort(want)
			if !slices.Equal(bound, want) {
				t.Fatalf("credentials after reopen are bound to %v; want %v", bound, want)
			}
			for _, n := range []string{"key_store.allocate", "key_store.release", "key_store.retire", "key_store.delete"} {
				if next.host.calls[n] != 0 {
					t.Fatalf("reopened image called %s", n)
				}
			}
			if after := journalOf(t, dir); len(after.Keys) != 2 {
				t.Fatalf("journal after reopen = %+v", after)
			}
		})
	}

	for _, mode := range modes {
		t.Run(modeName[mode]+" holder reply, then a new guest restores the saved flow", func(t *testing.T) {
			dir := t.TempDir()
			tokens = 0
			r := start(t, dir, nil)
			flow := r.handle(r.must(r.wallet, "oid4vci.receive_offer", map[string]any{"offer_url": `openid-credential-offer://?credential_offer={"credential_issuer":"https://issuer.example","credential_configuration_ids":["degree"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"code"}}}`}))
			r.must(flow, "flow.offer", struct{}{})
			r.must(flow, "flow.request_token", map[string]any{"tx_code": ""})
			before := journalOf(t, dir)
			r.host.drops["key_store.allocate"] = mode
			out, err := r.invoke(t.Context(), flow, "flow.request_credentials", struct{}{})
			lostReply(t, mode, "request_credentials", out, err)
			// The Issuance begins inside the credential request, so the host
			// saves the flow after the failed call, as its contract requires.
			// A flow saved only before that call names no Issuance to resume;
			// that open gap is the credential request's, and this case
			// neither covers nor reproduces it.
			var raw []byte
			if err := abi.Unmarshal(r.must(flow, "flow.checkpoint", struct{}{})[0], &raw); err != nil {
				t.Fatal(err)
			}
			committed := journalOf(t, dir)
			var holder key.AllocationID
			for id := range committed.Allocations {
				if _, ok := before.Allocations[id]; !ok {
					holder = id
				}
			}
			if len(committed.Allocations) != len(before.Allocations)+1 || !strings.HasSuffix(string(holder), "/holder") {
				t.Fatalf("allocations after the lost reply = %v; before %v", committed.Allocations, before.Allocations)
			}
			r.stop()

			next := start(t, dir, nil)
			defer next.stop()
			restored := next.handle(next.must(next.wallet, "oid4vci.restore", map[string]any{"raw": raw}))
			// The fixture issuer's credential endpoint is offline, so the
			// request fails after the keys are bound and their proofs signed.
			if _, err := next.invoke(t.Context(), restored, "flow.request_credentials", struct{}{}); !errors.Is(err, wallet.ErrUnavailable) || !strings.Contains(err.Error(), "host credential endpoint offline") {
				t.Fatalf("restored request = %v; want the offline credential endpoint", err)
			}
			after := journalOf(t, dir)
			if len(after.Allocations) != len(committed.Allocations) || len(after.Keys) != len(committed.Keys) {
				t.Fatalf("retry created keys: %d allocations, %d keys; want %d, %d", len(after.Allocations), len(after.Keys), len(committed.Allocations), len(committed.Keys))
			}
			if !slices.Equal(after.Allocations[holder].Keys, committed.Allocations[holder].Keys) || !after.Allocations[holder].Spec.Equal(*committed.Allocations[holder].Spec) {
				t.Fatalf("holder allocation moved: %+v, then %+v", committed.Allocations[holder], after.Allocations[holder])
			}
			if n := next.host.calls["key_store.allocate"]; n != 1 {
				t.Fatalf("restored image allocate calls = %d; want the one retry", n)
			}
			a, ok, err := fixtures.Repository.LookupKeyAllocation(t.Context(), holder)
			if err != nil || !ok || !slices.Equal(a.Keys, committed.Allocations[holder].Keys) {
				t.Fatalf("holder allocation in the Repository = %+v, %t, %v", a, ok, err)
			}
			if tokens != 1 {
				t.Fatalf("token requests = %d; the restored flow must not exchange again", tokens)
			}
		})
	}

	t.Run("aborted release across lost replies and reopens", func(t *testing.T) {
		dir := t.TempDir()
		releaseDrop := modes[len(modes)-1]
		r := start(t, dir, map[string]drop{"key_store.release": releaseDrop})
		is := r.handle(r.must(r.wallet, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
		refs := refsOf(t, r.must(r.wallet, "issuances.bind_keys", map[string]any{"issuance": is, "spec": spec}))
		// Fail reports the lost release with its zero event; Reconcile owns the retry.
		out, err := r.invoke(t.Context(), r.wallet, "issuances.fail", map[string]any{"issuance": is, "reason": abi.NewError(credential.ErrExpired)})
		var failed issuance.Failed
		if len(out) != 1 || abi.Unmarshal(out[0], &failed) != nil || failed.ID != "" {
			t.Fatalf("fail with a lost release reply = %s", out)
		}
		lostCause(t, releaseDrop, "fail", err)
		var id key.AllocationID
		for allocation, batch := range journalOf(t, dir).Allocations {
			id = allocation
			if !batch.Released {
				t.Fatalf("the store did not commit the release: %+v", batch)
			}
		}
		r.stop()

		// The Repository still awaits acknowledgement; the reopened store holds the tombstone.
		second := start(t, dir, map[string]drop{"repository.acknowledge_key_release": dropCancelled})
		if listed, err := fixtures.Repository.ListKeyReleases(t.Context()); err != nil || !slices.Equal(listed, []key.AllocationID{id}) {
			t.Fatalf("releases after reopen = %v, %v", listed, err)
		}
		_, err = second.invoke(t.Context(), second.wallet, "wallet.reconcile_key_cleanup", struct{}{})
		lostCause(t, dropCancelled, "reconcile_key_cleanup", err)
		if second.host.calls["key_store.release"] != 1 || second.host.calls["key_store.allocate"] != 0 {
			t.Fatalf("reconcile calls = %v", second.host.calls)
		}
		second.stop()

		// The acknowledgement committed: nothing is left and nothing is created.
		third := start(t, dir, nil)
		defer third.stop()
		a, ok, err := fixtures.Repository.LookupKeyAllocation(t.Context(), id)
		if err != nil || !ok || a.State != wallet.KeyAllocationReleased {
			t.Fatalf("allocation after acknowledgement = %+v, %t, %v", a, ok, err)
		}
		third.must(third.wallet, "wallet.reconcile_key_cleanup", struct{}{})
		if third.host.calls["key_store.release"] != 0 {
			t.Fatal("an acknowledged release was repeated")
		}
		final := journalOf(t, dir)
		if len(final.Allocations) != 1 || len(final.Keys) != 0 || !final.Allocations[id].Released {
			t.Fatalf("journal = %+v", final)
		}
		for _, ref := range refs {
			if _, err := third.host.keys.Sign(t.Context(), ref.ID, spec.Algorithm, []byte("released key")); !errors.Is(err, key.ErrInvalidated) {
				t.Fatalf("released key %s still held: %v", ref.ID, err)
			}
		}
		if _, err := third.host.keys.Allocate(t.Context(), id, spec); !errors.Is(err, key.ErrInvalidated) {
			t.Fatalf("allocate after release = %v; want the tombstone to refuse it", err)
		}
		if again := journalOf(t, dir); len(again.Keys) != 0 {
			t.Fatalf("a refused allocate created keys: %+v", again)
		}
	})
}
