package abitest

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/key"
)

// TestOpGrantDeleteRecovery drives issuances.delete_refresh_grant through
// bind over the durable host of TestOpAllocationRecovery: open reopens the
// Repository from a directory and the key store is a journal file reread on
// every call. The host loses the reply after the conditional write of a
// shared grant committed. A later process image opens both stores anew and
// finds the grant gone from every member, every credential kept, and both
// Wallet-managed grant keys queued and still signing. Its explicit
// reconciliation removes those keys from the journal and leaves a live
// credential's key, and a second pass removes nothing.
func TestOpGrantDeleteRecovery(t *testing.T, bind OpBindingFunc, open OpenRepository) {
	t.Helper()
	fixtures := scenario.NewHost(t)
	dir := t.TempDir()
	images, tokens := 0, 0
	start := func(drops map[string]drop) recoveryImage {
		t.Helper()
		repo, closeRepo := open(t, dir)
		if drops == nil {
			drops = map[string]drop{}
		}
		h := &recoveryHost{Host: fixtures, keys: keyjournal.New(filepath.Join(dir, "keys.json")), close: closeRepo, drops: drops, lost: map[string]any{}, calls: map[string]int{}, tokens: &tokens}
		fixtures.Repository = repo
		images++
		port := fmt.Sprintf("grant-delete-%d", images)
		r := recoveryImage{t: t, host: h, client: scenario.OpClient{T: t, Call: bind(t, map[string]abi.HostFunc{port: h.host})}}
		ports := map[string]string{"repository": port, "keys": port, "http": port, "roots": port, "wallet_attester": port, "key_attester": port, "type_metadata": port, "log": port}
		r.wallet = r.handle(r.must(0, "open", map[string]any{"repository_version": abi.RepositoryWireVersion, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": port}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
		return r
	}
	generate := func(r recoveryImage, use key.Use) key.Ref {
		t.Helper()
		input, err := abi.Marshal(key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: use})
		if err != nil {
			t.Fatal(err)
		}
		request, err := abi.Marshal(abi.Request{Input: input})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := r.host.host(t.Context(), "key_store.generate", request)
		if err != nil {
			t.Fatal(err)
		}
		var response struct {
			Output []key.Ref  `json:"output"`
			Error  *abi.Error `json:"error"`
		}
		if err := abi.Unmarshal(raw, &response); err != nil || response.Error != nil || len(response.Output) != 1 {
			t.Fatalf("generate = %s, %v", raw, err)
		}
		// The format fixture parses a holder binding from the fixture's key list.
		fixtures.Keys[response.Output[0].ID] = response.Output[0]
		return response.Output[0]
	}
	receive := func(r recoveryImage, name string, batch wallet.Batch) wallet.BatchResult {
		t.Helper()
		issuanceRef := r.handle(r.must(r.wallet, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
		var refs []key.Ref
		if err := abi.Unmarshal(r.must(r.wallet, "issuances.bind_keys", map[string]any{"issuance": issuanceRef, "spec": key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding}})[0], &refs); err != nil {
			t.Fatal(err)
		}
		fixtures.Keys[refs[0].ID] = refs[0]
		batch.Format, batch.Credentials = "dc+sd-jwt", [][]byte{fixtures.Raw(name, refs[0].ID)}
		var result wallet.BatchResult
		if err := abi.Unmarshal(r.must(r.wallet, "issuances.receive_issued_batch", map[string]any{"issuance": issuanceRef, "batch": batch})[0], &result); err != nil || len(result.Events) != 1 {
			t.Fatalf("receive %s = %+v, %v", name, result, err)
		}
		r.must(issuanceRef, "release", struct{}{})
		return result
	}
	grantOf := func(r recoveryImage, dataset credential.DatasetID) bool {
		t.Helper()
		var ok bool
		if err := abi.Unmarshal(r.must(r.wallet, "issuances.lookup_refresh_grant", map[string]any{"dataset": dataset})[1], &ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	retired := func() []string {
		t.Helper()
		ids, err := fixtures.Repository.ListPendingKeyDeletions(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(ids)
		return ids
	}
	removals := func(r recoveryImage) int {
		return r.host.calls["key_store.delete"] + r.host.calls["key_store.retire"] + r.host.calls["key_store.release"]
	}
	inJournal := func(ids ...string) bool {
		keys := journalOf(t, dir).Keys
		return slices.ContainsFunc(ids, func(id string) bool { _, ok := keys[id]; return ok })
	}

	first := start(map[string]drop{})
	dpop, instance, liveKey := generate(first, key.UseDPoP), generate(first, key.UseClientInstance), generate(first, key.UseCredentialBinding)
	first.must(first.wallet, "credentials.import", map[string]any{"raw": fixtures.Raw("Live", liveKey.ID), "format": "dc+sd-jwt", "bound_keys": []key.Ref{liveKey}})
	shared := wallet.Batch{CredentialIdentifier: "a", Grant: []byte("shared"), GrantID: "shared", GrantKeyID: dpop.ID, GrantClientInstanceKeyID: instance.ID, ConfigurationID: "degree"}
	a := receive(first, "A", shared)
	shared.CredentialIdentifier, shared.ConfigurationID, shared.GrantJoinVersion = "b", "other", a.GrantVersion
	b := receive(first, "B", shared)
	datasets := []credential.DatasetID{a.Events[0].Dataset, b.Events[0].Dataset}
	refresh := first.handle(first.must(first.wallet, "issuances.begin_refresh", map[string]any{"dataset": datasets[0]}))
	first.host.drops["repository.delete_grant"] = dropCancelled
	if _, err := first.invoke(t.Context(), first.wallet, "issuances.delete_refresh_grant", map[string]any{"issuance": refresh}); !errors.Is(err, context.Canceled) {
		t.Fatalf("delete with a lost reply = %v", err)
	}
	if _, lost := first.host.lost["repository.delete_grant"]; !lost || first.host.calls["repository.delete_grant"] != 1 {
		t.Fatalf("grant writes = %d, lost reply %t", first.host.calls["repository.delete_grant"], lost)
	}
	if n := first.host.calls["repository.list_pending_key_deletions"] + first.host.calls["repository.list_key_releases"]; n != 0 || removals(first) != 0 {
		t.Fatalf("foreground calls passed over the queues %d times and removed %d keys", n, removals(first))
	}
	first.must(refresh, "release", struct{}{})
	first.stop()

	second := start(nil)
	for _, dataset := range datasets {
		if grantOf(second, dataset) {
			t.Fatalf("reopened Repository still links %s to the deleted grant", dataset)
		}
	}
	var listed []struct {
		ID      credential.ID               `json:"id"`
		Record  credential.Record           `json:"record"`
		Parsed  credential.ParsedCredential `json:"parsed"`
		Display []credential.Display        `json:"display"`
	}
	if err := abi.Unmarshal(second.must(second.wallet, "credentials.list", struct{}{})[0], &listed); err != nil || len(listed) != 3 {
		t.Fatalf("reopened credentials = %d, %v; want all 3", len(listed), err)
	}
	want := []string{dpop.ID, instance.ID}
	slices.Sort(want)
	if got := retired(); !slices.Equal(got, want) || !inJournal(dpop.ID) || !inJournal(instance.ID) {
		t.Fatalf("reopened stores: queued %v, want %v; journal holds dpop=%t instance=%t", got, want, inJournal(dpop.ID), inJournal(instance.ID))
	}
	requireSigning(t, second.host.host, true, dpop, instance, liveKey)
	if out := second.must(second.wallet, "wallet.reconcile_key_cleanup", struct{}{}); len(out) != 0 {
		t.Fatalf("reconcile output = %s", out)
	}
	if len(retired()) != 0 || inJournal(dpop.ID, instance.ID) || !inJournal(liveKey.ID) {
		t.Fatalf("after reconciliation: queued %v, journal holds grant keys %t, live key %t", retired(), inJournal(dpop.ID, instance.ID), inJournal(liveKey.ID))
	}
	requireSigning(t, second.host.host, false, dpop, instance)
	requireSigning(t, second.host.host, true, liveKey)
	done := removals(second)
	second.must(second.wallet, "wallet.reconcile_key_cleanup", struct{}{})
	if removals(second) != done {
		t.Fatal("a second reconciliation removed keys")
	}
	second.stop()
}
