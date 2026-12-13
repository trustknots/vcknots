package abitest

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
)

// TestOpLogicalDelete drives credentials.delete and
// wallet.reconcile_key_cleanup through bind. The guest opens with a
// registered key store whose removals the host later refuses. Delete then
// succeeds with no key store callback and leaves the Repository holding
// exactly the deleted record's holder and grant keys beside an unrelated
// retirement and an aborted allocation. Reconciliation removes the deleted
// record's keys and releases the allocation while the unrelated retirement
// stays recorded behind the refusal, and a live credential's key stays usable
// throughout.
func TestOpLogicalDelete(t *testing.T, bind OpBindingFunc) {
	t.Helper()
	h := scenario.NewHost(t)
	c := scenario.OpClient{T: t, Call: bind(t, map[string]abi.HostFunc{"host": h.Serve})}
	empty := struct{}{}
	ports := map[string]string{"repository": "host", "keys": "host", "http": "host", "roots": "host", "wallet_attester": "host", "key_attester": "host", "type_metadata": "host", "log": "host"}
	walletRef := c.Handle(c.Must(0, "open", map[string]any{"repository_version": abi.RepositoryWireVersion, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": "host"}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
	t.Cleanup(func() {
		if _, err := c.Invoke(context.Background(), walletRef, "release", empty); err != nil {
			t.Error(err)
		}
	})
	seed := func(use key.Use) key.Ref {
		t.Helper()
		refs, err := h.NewKeys("", key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: use})
		if err != nil {
			t.Fatal(err)
		}
		return refs[0]
	}
	importBound := func(name string) (credential.StorageEvent, key.Ref) {
		t.Helper()
		ref := seed(key.UseCredentialBinding)
		var event credential.StorageEvent
		out := c.Must(walletRef, "credentials.import", map[string]any{"raw": h.Raw(name, ref.ID), "format": "dc+sd-jwt", "bound_keys": []key.Ref{ref}})
		if err := abi.Unmarshal(out[0], &event); err != nil {
			t.Fatal(err)
		}
		return event, ref
	}
	bindKeys := func(issuanceRef uint64, count int) []key.Ref {
		t.Helper()
		var refs []key.Ref
		out := c.Must(walletRef, "issuances.bind_keys", map[string]any{"issuance": issuanceRef, "spec": key.Spec{Algorithm: key.AlgorithmES256, Count: count, Use: key.UseCredentialBinding}})
		if err := abi.Unmarshal(out[0], &refs); err != nil {
			t.Fatal(err)
		}
		return refs
	}
	retired := func() []string {
		t.Helper()
		ids, err := h.Repository.ListPendingKeyDeletions(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(ids)
		return ids
	}
	releases := func() []key.AllocationID {
		t.Helper()
		ids, err := h.Repository.ListKeyReleases(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	usable := func(live bool, refs ...key.Ref) {
		t.Helper()
		requireSigning(t, h.Serve, live, refs...)
	}
	// keyCalls counts every key store callback, signing included.
	keyCalls := func() map[string]int {
		calls := map[string]int{}
		for method, n := range h.Calls {
			if strings.HasPrefix(method, "key_store.") {
				calls[method] = n
			}
		}
		return calls
	}

	// The target is the last record of its Dataset, whose grant holds a key.
	grantKey := seed(key.UseDPoP)
	issuanceRef := c.Handle(c.Must(walletRef, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
	holders := bindKeys(issuanceRef, 1)
	var received wallet.BatchResult
	out := c.Must(walletRef, "issuances.receive_issued_batch", map[string]any{"issuance": issuanceRef, "batch": wallet.Batch{Format: "dc+sd-jwt", CredentialIdentifier: "target", Credentials: [][]byte{h.Raw("Target", holders[0].ID)}, Grant: []byte("grant"), GrantID: "target-grant", GrantKeyID: grantKey.ID, ConfigurationID: "degree"}})
	if err := abi.Unmarshal(out[0], &received); err != nil || len(received.Events) != 1 {
		t.Fatalf("receive target %s: %v", out[0], err)
	}
	c.Must(issuanceRef, "release", empty)
	target := received.Events[0]
	_, live := importBound("Live")
	unrelated, unrelatedKey := importBound("Unrelated")
	c.Must(walletRef, "credentials.delete", map[string]any{"id": unrelated.ID})
	aborted := c.Handle(c.Must(walletRef, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
	abortedKeys := bindKeys(aborted, 2)
	h.Refused = map[string]bool{unrelatedKey.ID: true}
	for _, ref := range abortedKeys {
		h.Refused[ref.ID] = true
	}
	if _, err := c.Invoke(t.Context(), walletRef, "issuances.fail", map[string]any{"issuance": aborted, "reason": abi.NewError(credential.ErrExpired)}); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("fail with a refused release: %v", err)
	}
	c.Must(aborted, "release", empty)
	pending := releases()
	if len(pending) != 1 || !slices.Equal(retired(), []string{unrelatedKey.ID}) {
		t.Fatalf("unrelated obligations = %v, %v", retired(), pending)
	}

	h.DeleteError = wallet.ErrUnavailable
	before := keyCalls()
	out, err := c.Invoke(t.Context(), walletRef, "credentials.delete", map[string]any{"id": target.ID})
	h.DeleteError = nil
	var deleted credential.DeletionEvent
	if err != nil || len(out) != 1 || abi.Unmarshal(out[0], &deleted) != nil || deleted != credential.DeletionEvent(target) {
		t.Fatalf("delete = %s, %v", out, err)
	}
	if after := keyCalls(); !maps.Equal(after, before) {
		t.Fatalf("delete called the key store: %v, before %v", after, before)
	}
	if _, err := h.Repository.Get(t.Context(), target.ID); !errors.Is(err, wallet.ErrNotFound) {
		t.Fatalf("target record = %v", err)
	}
	want := []string{grantKey.ID, holders[0].ID, unrelatedKey.ID}
	slices.Sort(want)
	if got := retired(); !slices.Equal(got, want) || !slices.Equal(releases(), pending) {
		t.Fatalf("obligations after delete = %v, %v; want %v, %v", got, releases(), want, pending)
	}
	usable(true, append([]key.Ref{grantKey, holders[0], unrelatedKey, live}, abortedKeys...)...)

	h.Refused = map[string]bool{unrelatedKey.ID: true}
	if _, err := c.Invoke(t.Context(), walletRef, "wallet.reconcile_key_cleanup", empty); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("reconcile with a refused retirement: %v", err)
	}
	usable(false, append([]key.Ref{grantKey, holders[0]}, abortedKeys...)...)
	usable(true, unrelatedKey, live)
	if got := retired(); !slices.Equal(got, []string{unrelatedKey.ID}) || len(releases()) != 0 {
		t.Fatalf("obligations after partial reconcile = %v, %v", got, releases())
	}

	h.Refused = nil
	if out := c.Must(walletRef, "wallet.reconcile_key_cleanup", empty); len(out) != 0 {
		t.Fatalf("reconcile output = %s", out)
	}
	usable(false, unrelatedKey)
	usable(true, live)
	if got := retired(); len(got) != 0 || len(releases()) != 0 {
		t.Fatalf("obligations after reconcile = %v, %v", got, releases())
	}
}

// requireSigning signs through host's key_store.sign callback: a live key
// gives a signature its own public key verifies, a removed one ErrInvalidated.
func requireSigning(t *testing.T, host abi.HostFunc, live bool, refs ...key.Ref) {
	t.Helper()
	message := []byte("probe")
	for _, ref := range refs {
		input, err := abi.Marshal(map[string]any{"id": ref.ID, "algorithm": ref.Algorithm, "message": message})
		if err != nil {
			t.Fatal(err)
		}
		request, err := abi.Marshal(abi.Request{Input: input})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := host(t.Context(), "key_store.sign", request)
		if err != nil {
			t.Fatal(err)
		}
		var response struct {
			Output struct {
				Signature []byte `json:"signature"`
				Encoding  string `json:"encoding"`
			} `json:"output"`
			Error *abi.Error `json:"error"`
		}
		if err := abi.Unmarshal(raw, &response); err != nil {
			t.Fatal(err)
		}
		if !live {
			if response.Error == nil || !errors.Is(response.Error, key.ErrInvalidated) {
				t.Fatalf("removed key %s signs: %s", ref.ID, raw)
			}
			continue
		}
		if response.Error != nil {
			t.Fatalf("live key %s: %v", ref.ID, response.Error)
		}
		public, err := ref.Public.CryptoKey()
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(message)
		verifier, ok := public.(*ecdsa.PublicKey)
		if !ok || response.Output.Encoding != "der" || !ecdsa.VerifyASN1(verifier, digest[:], response.Output.Signature) {
			t.Fatalf("key %s signature does not verify with its public key", ref.ID)
		}
	}
}
