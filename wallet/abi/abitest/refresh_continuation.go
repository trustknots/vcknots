package abitest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
)

// refreshRow names a refresh grant write fault and the credential identifiers whose Datasets share
// the grant.
type refreshRow struct {
	fault       scenario.GrantFault
	identifiers []string
}

func (r refreshRow) String() string {
	return fmt.Sprintf("%s/%d datasets", r.fault, len(r.identifiers))
}

// refreshRows need no call cancellation, so they also run at the guest wallet_call entry points,
// which take no caller context.
var refreshRows = []refreshRow{
	{scenario.GrantWritten, []string{"dataset"}},
	{scenario.GrantUncommitted, []string{"dataset"}},
	{scenario.GrantUnacknowledged, []string{"dataset"}},
	{scenario.GrantUncommitted, []string{"a", "b"}},
	{scenario.GrantUnacknowledged, []string{"a", "b"}},
}

// TestRefreshContinuation drives an OID4VCI refresh Flow whose refresh grant write fails, then
// continues it from its checkpoint. Operations run in process and port callbacks go through bind's
// byte transport, which also carries the call cancellation.
func TestRefreshContinuation(t *testing.T, bind func(*testing.T, abi.HostFunc) abi.HostFunc) {
	t.Helper()
	ops := hostTransportOps(bind)
	for _, row := range append(slices.Clone(refreshRows), refreshRow{scenario.GrantCallCancelled, []string{"dataset"}}) {
		t.Run(row.String(), func(t *testing.T) { testRefreshContinuation(t, ops, row) })
	}
}

// TestOpRefreshContinuation drives the refreshRows through a guest's wallet_call entry point.
func TestOpRefreshContinuation(t *testing.T, bind OpBindingFunc) {
	t.Helper()
	for _, row := range refreshRows {
		t.Run(row.String(), func(t *testing.T) { testRefreshContinuation(t, bind, row) })
	}
}

// testRefreshContinuation drives issuance, oid4vci.begin_refresh with row's grant write fault,
// flow.checkpoint, oid4vci.restore and flow.request_credentials through bind.
func testRefreshContinuation(t *testing.T, bind OpBindingFunc, row refreshRow) {
	fault := row.fault
	h := &scenario.RefreshHost{Host: scenario.NewHost(t), Fault: fault, Signers: map[string]*ecdsa.PrivateKey{}, RefreshToken: "original", Identifiers: row.identifiers}
	c := scenario.OpClient{T: t, Call: bind(t, map[string]abi.HostFunc{"host": h.Call})}
	invoke, must, handle := c.Invoke, c.Must, c.Handle
	empty := struct{}{}
	ports := map[string]string{"repository": "host", "keys": "host", "http": "host", "roots": "host", "wallet_attester": "host", "key_attester": "host", "log": "host"}
	walletRef := handle(must(0, "open", map[string]any{"repository_version": abi.RepositoryWireVersion, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": "host"}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
	t.Cleanup(func() {
		if _, err := invoke(context.Background(), walletRef, "release", empty); err != nil {
			t.Error(err)
		}
	})
	initial := handle(must(walletRef, "oid4vci.receive_offer", map[string]any{"offer_url": `openid-credential-offer://?credential_offer={"credential_issuer":"https://issuer.example","credential_configuration_ids":["degree"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"code"}}}`}))
	must(initial, "flow.request_token", map[string]any{"tx_code": ""})
	must(initial, "flow.request_credentials", empty)
	var stored []struct {
		ID      credential.ID               `json:"id"`
		Record  credential.Record           `json:"record"`
		Parsed  credential.ParsedCredential `json:"parsed"`
		Display []credential.Display        `json:"display"`
	}
	listed := must(walletRef, "credentials.list", empty)
	if err := abi.Unmarshal(listed[0], &stored); err != nil || len(stored) != len(row.identifiers) {
		t.Fatalf("initial issuance stored %s: %v", listed[0], err)
	}
	members := make([]credential.DatasetID, len(stored))
	for n, s := range stored {
		members[n] = s.Record.Dataset
	}
	slices.Sort(members)
	dataset := stored[0].Record.Dataset
	lookup := func(dataset credential.DatasetID) wallet.Grant {
		t.Helper()
		out := must(walletRef, "issuances.lookup_refresh_grant", map[string]any{"dataset": dataset})
		var grant wallet.Grant
		var live bool
		if err := abi.Unmarshal(out[0], &grant); err != nil {
			t.Fatal(err)
		}
		if err := abi.Unmarshal(out[1], &live); err != nil || !live {
			t.Fatal("refresh grant missing", err)
		}
		return grant
	}
	original := lookup(dataset)
	if !slices.Equal(original.Datasets, members) {
		t.Fatalf("issued grant membership %v, want %v", original.Datasets, members)
	}

	h.RefreshToken, h.Armed, h.GrantWrites = "rotated", true, 0
	ctx, cancel := context.WithCancel(t.Context())
	h.Cancel = cancel
	out, refreshErr := invoke(ctx, walletRef, "oid4vci.begin_refresh", map[string]any{"dataset": dataset})
	cancel()
	pending := fault == scenario.GrantUncommitted || fault == scenario.GrantCallCancelled
	if want := map[scenario.GrantFault]string{scenario.GrantUncommitted: "unavailable", scenario.GrantCallCancelled: "call_cancelled"}[fault]; want == "" && refreshErr != nil || want != "" && !hasCode(refreshErr, want) {
		t.Fatalf("refresh wire error = %v, want code %q", refreshErr, want)
	}
	tokens, credentials := h.Tokens, h.Credentials
	saved := must(handle(out), "flow.checkpoint", empty)
	var checkpoint []byte
	if err := abi.Unmarshal(saved[0], &checkpoint); err != nil {
		t.Fatal(err)
	}
	persisted := lookup(dataset)
	if fault == scenario.GrantUncommitted {
		if persisted.Version != original.Version || !bytes.Equal(persisted.Value, original.Value) || h.Committed != 0 {
			t.Fatal("uncommitted refresh grant write changed storage")
		}
	} else if persisted.Version <= original.Version || bytes.Equal(persisted.Value, original.Value) || h.Committed != 1 {
		t.Fatalf("committed refresh grant write missing: version %d -> %d, commits %d", original.Version, persisted.Version, h.Committed)
	}

	resumed := handle(must(walletRef, "oid4vci.restore", map[string]any{"raw": checkpoint}))
	must(resumed, "flow.request_credentials", empty)
	if pending {
		if h.Credentials != credentials {
			t.Fatal("pending grant write sent a credential request before it settled")
		}
		must(resumed, "flow.request_credentials", empty)
	}
	current := lookup(dataset)
	if h.Tokens != tokens || h.Credentials != credentials+1 {
		t.Errorf("continuation sent %d token and %d credential requests, want 0 and 1", h.Tokens-tokens, h.Credentials-credentials)
	}
	if h.Committed != 1 {
		t.Errorf("refresh grant committed %d times, want 1", h.Committed)
	}
	if fault != scenario.GrantUncommitted && current.Version != persisted.Version {
		t.Errorf("continuation moved the persisted grant version %d to %d", persisted.Version, current.Version)
	}
	if current.Version <= original.Version || bytes.Equal(current.Value, original.Value) || current.ID != original.ID || current.KeyID != original.KeyID {
		t.Error("continuation did not keep the rotated grant")
	}
	if !slices.Equal(current.Datasets, members) {
		t.Errorf("grant membership changed: %v -> %v", members, current.Datasets)
	}
	for _, member := range members {
		if got := lookup(member); got.ID != current.ID || got.Version != current.Version || !bytes.Equal(got.Value, current.Value) {
			t.Errorf("Dataset %s sees grant %s version %d, want %s version %d", member, got.ID, got.Version, current.ID, current.Version)
		}
	}
	if writes := map[scenario.GrantFault]int{scenario.GrantWritten: 1, scenario.GrantUncommitted: 2, scenario.GrantUnacknowledged: 1, scenario.GrantCallCancelled: 2}[fault]; h.GrantWrites != writes {
		t.Fatalf("refresh grant writes = %d, want %d", h.GrantWrites, writes)
	}
}

func hasCode(err error, code string) bool {
	var refusal *abi.Error
	return errors.As(err, &refusal) && slices.Contains(refusal.Codes, code)
}
