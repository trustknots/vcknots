package abitest

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

// TestOpForegroundCleanup drives issuances.receive_issued_batch,
// issuances.delete_refresh_grant and wallet.reconcile_key_cleanup through
// bind. Beside an unrelated retired key and an aborted allocation whose
// removals the host refuses, receiving and replaying batches, joining a shared
// grant and retiring it make no pass over the cleanup queues and no key store
// removal. Deleting the refresh grant writes only the captured version: it
// unlinks every member Dataset, keeps their credentials, succeeds again on
// absence, returns conflict for a replaced version, and leaves the commit
// behind a lost reply for the Repository to show. A fresh Wallet handle then
// removes the retired grant keys of both kinds by explicit reconciliation,
// while a live credential's key keeps signing and a second pass finds
// nothing. callerContext says whether bind carries the caller's context to
// the guest; the C API and the wasip1 export take none, so those bindings
// skip the two cancellation checks.
func TestOpForegroundCleanup(t *testing.T, bind OpBindingFunc, callerContext bool) {
	t.Helper()
	h := scenario.NewHost(t)
	lostReply := false
	var cancelWrite context.CancelFunc
	writeCancelled := false
	host := func(ctx context.Context, method string, data []byte) ([]byte, error) {
		if method == "repository.delete_grant" && cancelWrite != nil {
			cancelWrite()
			writeCancelled = ctx.Err() != nil
		}
		out, err := h.Serve(ctx, method, data)
		if method == "repository.delete_grant" && lostReply && err == nil {
			return abi.Marshal(abi.Response{Error: abi.NewError(wallet.ErrUnavailable)})
		}
		return out, err
	}
	c := scenario.OpClient{T: t, Call: bind(t, map[string]abi.HostFunc{"host": host})}
	empty := struct{}{}
	ports := map[string]string{"repository": "host", "keys": "host", "http": "host", "roots": "host", "wallet_attester": "host", "key_attester": "host", "type_metadata": "host", "log": "host"}
	open := func() uint64 {
		t.Helper()
		return c.Handle(c.Must(0, "open", map[string]any{"repository_version": abi.RepositoryWireVersion, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": "host"}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
	}
	walletRef := open()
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
	begin := func() uint64 {
		t.Helper()
		return c.Handle(c.Must(walletRef, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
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
	// queueWork counts passes over the cleanup queues and key removals.
	queueWork := func() (passes, removals int) {
		for method, n := range h.Calls {
			switch {
			case method == "repository.list_pending_key_deletions", method == "repository.list_key_releases":
				passes += n
			case method == "key_store.delete", method == "key_store.retire", method == "key_store.release":
				removals += n
			case strings.HasPrefix(method, "repository.acknowledge_key_deletion"), method == "repository.acknowledge_key_release":
				removals += n
			}
		}
		return passes, removals
	}
	// foreground runs one call that must leave the shared queues alone.
	foreground := func(name string, call func()) {
		t.Helper()
		passes, removals := queueWork()
		call()
		if p, r := queueWork(); p != passes || r != removals {
			t.Fatalf("%s passed over the queues %d times and made %d removals", name, p-passes, r-removals)
		}
	}
	receive := func(issuanceRef uint64, batch wallet.Batch) (wallet.BatchResult, error) {
		t.Helper()
		var result wallet.BatchResult
		out, err := c.Invoke(t.Context(), walletRef, "issuances.receive_issued_batch", map[string]any{"issuance": issuanceRef, "batch": batch})
		if len(out) == 1 {
			if uerr := abi.Unmarshal(out[0], &result); uerr != nil {
				t.Fatal(uerr)
			}
		}
		return result, err
	}
	grantOf := func(dataset credential.DatasetID) (wallet.Grant, bool) {
		t.Helper()
		out := c.Must(walletRef, "issuances.lookup_refresh_grant", map[string]any{"dataset": dataset})
		var grant wallet.Grant
		var ok bool
		if err := abi.Unmarshal(out[0], &grant); err != nil {
			t.Fatal(err)
		}
		if err := abi.Unmarshal(out[1], &ok); err != nil {
			t.Fatal(err)
		}
		return grant, ok
	}
	beginRefresh := func(dataset credential.DatasetID) (uint64, wallet.RefreshGrant) {
		t.Helper()
		out := c.Must(walletRef, "issuances.begin_refresh", map[string]any{"dataset": dataset})
		var captured wallet.RefreshGrant
		if err := abi.Unmarshal(out[1], &captured); err != nil {
			t.Fatal(err)
		}
		return c.Handle(out), captured
	}
	deleteGrant := func(ctx context.Context, refresh uint64) error {
		t.Helper()
		out, err := c.Invoke(ctx, walletRef, "issuances.delete_refresh_grant", map[string]any{"issuance": refresh})
		if err == nil && len(out) != 0 {
			t.Fatalf("delete_refresh_grant output = %s", out)
		}
		return err
	}
	grantWrites := func() int { return h.Calls["repository.delete_grant"] }

	// Unrelated work: a deleted credential's key and an aborted allocation,
	// both behind refused removals, and a live credential.
	liveKey := seed(key.UseCredentialBinding)
	c.Must(walletRef, "credentials.import", map[string]any{"raw": h.Raw("Live", liveKey.ID), "format": "dc+sd-jwt", "bound_keys": []key.Ref{liveKey}})
	unrelatedKey := seed(key.UseCredentialBinding)
	var unrelated credential.StorageEvent
	if err := abi.Unmarshal(c.Must(walletRef, "credentials.import", map[string]any{"raw": h.Raw("Unrelated", unrelatedKey.ID), "format": "dc+sd-jwt", "bound_keys": []key.Ref{unrelatedKey}})[0], &unrelated); err != nil {
		t.Fatal(err)
	}
	c.Must(walletRef, "credentials.delete", map[string]any{"id": unrelated.ID})
	aborted := begin()
	abortedKeys := bindKeys(aborted, 2)
	h.Refused = map[string]bool{unrelatedKey.ID: true}
	for _, ref := range abortedKeys {
		h.Refused[ref.ID] = true
	}
	if _, err := c.Invoke(t.Context(), walletRef, "issuances.fail", map[string]any{"issuance": aborted, "reason": abi.NewError(credential.ErrExpired)}); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("fail with a refused release: %v", err)
	}
	c.Must(aborted, "release", empty)
	pendingReleases := releases()
	if len(pendingReleases) != 1 || !slices.Equal(retired(), []string{unrelatedKey.ID}) {
		t.Fatalf("unrelated obligations = %v, %v", retired(), pendingReleases)
	}

	// A new batch, its replay and a sibling joining the same grant, which
	// holds Wallet-managed keys of both kinds.
	dpop, instance := seed(key.UseDPoP), seed(key.UseClientInstance)
	first := begin()
	firstKeys := bindKeys(first, 1)
	batch := wallet.Batch{Format: "dc+sd-jwt", CredentialIdentifier: "first", Credentials: [][]byte{h.Raw("First", firstKeys[0].ID)}, Grant: []byte("shared"), GrantID: "shared", GrantKeyID: dpop.ID, GrantClientInstanceKeyID: instance.ID, ConfigurationID: "degree"}
	var received wallet.BatchResult
	foreground("receive", func() {
		var err error
		if received, err = receive(first, batch); err != nil || len(received.Events) != 1 || received.GrantVersion == 0 {
			t.Fatalf("receive = %+v, %v", received, err)
		}
	})
	foreground("replayed receive", func() {
		replay, err := receive(first, batch)
		if !errors.Is(err, issuance.ErrTransition) || len(replay.Events) != 0 || replay.Terminal == nil {
			t.Fatalf("replay = %+v, %v", replay, err)
		}
	})
	sibling := begin()
	siblingKeys := bindKeys(sibling, 1)
	var joined wallet.BatchResult
	foreground("joining receive", func() {
		var err error
		joined, err = receive(sibling, wallet.Batch{Format: "dc+sd-jwt", CredentialIdentifier: "sibling", Credentials: [][]byte{h.Raw("Sibling", siblingKeys[0].ID)}, Grant: []byte("shared"), GrantID: "shared", GrantKeyID: dpop.ID, GrantClientInstanceKeyID: instance.ID, GrantJoinVersion: received.GrantVersion, ConfigurationID: "other"})
		if err != nil || len(joined.Events) != 1 {
			t.Fatalf("join = %+v, %v", joined, err)
		}
	})
	c.Must(first, "release", empty)
	c.Must(sibling, "release", empty)
	datasets := []credential.DatasetID{received.Events[0].Dataset, joined.Events[0].Dataset}
	refresh, captured := beginRefresh(datasets[0])
	if len(captured.Datasets) != 2 {
		t.Fatalf("shared grant capture = %+v", captured)
	}

	writes := grantWrites()
	if callerContext {
		// A cancelled caller writes nothing.
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		if err := deleteGrant(cancelled, refresh); err == nil || grantWrites() != writes {
			t.Fatalf("cancelled delete = %v after %d writes", err, grantWrites()-writes)
		}
		if _, ok := grantOf(datasets[0]); !ok {
			t.Fatal("cancelled delete removed the grant")
		}
	}

	// The captured version leaves every member; credentials and keys stay.
	foreground("delete_refresh_grant", func() {
		writes = grantWrites()
		if err := deleteGrant(t.Context(), refresh); err != nil || grantWrites() != writes+1 {
			t.Fatalf("delete = %v with %d writes", err, grantWrites()-writes)
		}
	})
	for _, dataset := range datasets {
		if _, ok := grantOf(dataset); ok {
			t.Fatalf("Dataset %s kept the retired grant", dataset)
		}
	}
	for _, event := range append(received.Events, joined.Events...) {
		if _, err := h.Repository.Get(t.Context(), event.ID); err != nil {
			t.Fatalf("grant deletion removed credential %s: %v", event.ID, err)
		}
	}
	want := []string{dpop.ID, instance.ID, unrelatedKey.ID}
	slices.Sort(want)
	if got := retired(); !slices.Equal(got, want) || !slices.Equal(releases(), pendingReleases) {
		t.Fatalf("obligations after delete = %v, %v; want %v, %v", got, releases(), want, pendingReleases)
	}
	usable(true, dpop, instance, unrelatedKey, liveKey)
	foreground("repeated delete_refresh_grant", func() {
		if err := deleteGrant(t.Context(), refresh); err != nil {
			t.Fatalf("delete on absence = %v", err)
		}
	})
	c.Must(refresh, "release", empty)

	// A replaced version survives a stale delete; a lost reply leaves the
	// commit for the Repository to show, and a retry succeeds on absence.
	third := begin()
	thirdKeys := bindKeys(third, 1)
	replacementKey := seed(key.UseDPoP)
	thirdResult, err := receive(third, wallet.Batch{Format: "dc+sd-jwt", CredentialIdentifier: "third", Credentials: [][]byte{h.Raw("Third", thirdKeys[0].ID)}, Grant: []byte("third"), GrantID: "third", GrantKeyID: replacementKey.ID, ConfigurationID: "third"})
	if err != nil || len(thirdResult.Events) != 1 {
		t.Fatalf("third receive = %+v, %v", thirdResult, err)
	}
	c.Must(third, "release", empty)
	dataset := thirdResult.Events[0].Dataset
	stale, _ := beginRefresh(dataset)
	current, original := beginRefresh(dataset)
	var version uint64
	if err := abi.Unmarshal(c.Must(walletRef, "issuances.put_refresh_grant", map[string]any{"issuance": current, "update": wallet.GrantUpdate{ID: original.Grant.ID, Expect: original.Grant.Version, ExpectDatasets: original.Grant.Datasets, Value: []byte("rotated")}})[0], &version); err != nil {
		t.Fatal(err)
	}
	foreground("stale delete_refresh_grant", func() {
		if err := deleteGrant(t.Context(), stale); !errors.Is(err, wallet.ErrConflict) {
			t.Fatalf("stale delete = %v", err)
		}
	})
	if grant, ok := grantOf(dataset); !ok || grant.Version != version {
		t.Fatalf("stale delete changed the replacement: %+v, %t", grant, ok)
	}
	usable(true, replacementKey)
	foreground("delete_refresh_grant with a lost reply", func() {
		lostReply = true
		err := deleteGrant(t.Context(), current)
		lostReply = false
		if !errors.Is(err, wallet.ErrUnavailable) {
			t.Fatalf("lost reply = %v", err)
		}
	})
	if _, ok := grantOf(dataset); ok {
		t.Fatal("committed delete left the grant")
	}
	foreground("delete_refresh_grant retry", func() {
		if err := deleteGrant(t.Context(), current); err != nil {
			t.Fatalf("retry after lost reply = %v", err)
		}
	})
	c.Must(stale, "release", empty)
	c.Must(current, "release", empty)
	usable(true, replacementKey)

	if callerContext {
		// The write runs under the caller's context: cancelling it during the
		// write reaches the callback, and the Repository shows the outcome.
		fourth := begin()
		fourthKeys := bindKeys(fourth, 1)
		fourthResult, err := receive(fourth, wallet.Batch{Format: "dc+sd-jwt", CredentialIdentifier: "fourth", Credentials: [][]byte{h.Raw("Fourth", fourthKeys[0].ID)}, Grant: []byte("fourth"), GrantID: "fourth", ConfigurationID: "fourth"})
		if err != nil || len(fourthResult.Events) != 1 {
			t.Fatalf("fourth receive = %+v, %v", fourthResult, err)
		}
		c.Must(fourth, "release", empty)
		interrupted, _ := beginRefresh(fourthResult.Events[0].Dataset)
		ctx, cancelCaller := context.WithCancel(t.Context())
		defer cancelCaller()
		cancelWrite = cancelCaller
		interruptedErr := deleteGrant(ctx, interrupted)
		cancelWrite = nil
		if !writeCancelled {
			t.Fatal("delete_refresh_grant detached its write from the caller's context")
		}
		if _, ok := grantOf(fourthResult.Events[0].Dataset); ok {
			if interruptedErr == nil {
				t.Fatal("delete_refresh_grant reported success while the grant stayed")
			}
			if err := deleteGrant(t.Context(), interrupted); err != nil {
				t.Fatalf("retry after cancellation = %v", err)
			}
		}
		if _, ok := grantOf(fourthResult.Events[0].Dataset); ok {
			t.Fatal("retry left the grant")
		}
		c.Must(interrupted, "release", empty)
	}

	// A fresh Wallet handle finishes the work without any issuance handle.
	c.Must(walletRef, "release", empty)
	walletRef = open()
	h.Refused = map[string]bool{unrelatedKey.ID: true}
	if _, err := c.Invoke(t.Context(), walletRef, "wallet.reconcile_key_cleanup", empty); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("reconcile with a refused retirement: %v", err)
	}
	usable(false, append([]key.Ref{dpop, instance, replacementKey}, abortedKeys...)...)
	usable(true, unrelatedKey, liveKey)
	if got := retired(); !slices.Equal(got, []string{unrelatedKey.ID}) || len(releases()) != 0 {
		t.Fatalf("obligations after partial reconcile = %v, %v", got, releases())
	}
	h.Refused = nil
	c.Must(walletRef, "wallet.reconcile_key_cleanup", empty)
	usable(false, unrelatedKey)
	usable(true, liveKey)
	_, removals := queueWork()
	if out := c.Must(walletRef, "wallet.reconcile_key_cleanup", empty); len(out) != 0 {
		t.Fatalf("reconcile output = %s", out)
	}
	if _, again := queueWork(); again != removals || len(retired()) != 0 || len(releases()) != 0 {
		t.Fatalf("idle pass made %d removals; left %v, %v", again-removals, retired(), releases())
	}
}
