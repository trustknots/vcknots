package repository

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
)

func TestTerminalCodecAndAcknowledgment(t *testing.T) {
	end := wallet.IssuanceEnd{ID: "issuance", Mode: issuance.EndModeFail, State: issuance.StateFailed, Dataset: "dataset", Failure: issuance.EndFailureObservedFailure, HolderKeys: []string{"holder"}, GrantKeys: []string{"retired"}}
	raw, err := MarshalEnd(end)
	if err != nil {
		t.Fatal(err)
	}
	state := State{Version: 99, Ends: map[issuance.ID]wallet.IssuanceEnd{end.ID: end}, GrantKeys: map[string]bool{"retired": true}}
	change, err := AcknowledgeIssuanceKeyDeletions(state, wallet.IssuanceKeyDeletions{ID: end.ID, HolderKeys: end.HolderKeys, GrantKeys: end.GrantKeys})
	if err != nil {
		t.Fatal(err)
	}
	updated := change.Ends[end.ID]
	if len(updated.HolderKeys) != 0 || len(updated.GrantKeys) != 1 || updated.GrantKeys[0] != "retired" || change.Version != 99 || change.GrantKeys["retired"] {
		t.Fatal("ack erased required metadata", change)
	}
	state.Ends = change.Ends
	state.GrantKeys = nil
	observed, ok := LookupIssuanceEnd(state, end.ID)
	if !ok || len(observed.HolderKeys)+len(observed.GrantKeys) != 0 {
		t.Fatal("ack is not clean", observed)
	}
	for _, mutation := range []func(map[string]any){
		func(row map[string]any) { delete(row, "by_user") },
		func(row map[string]any) { row["holder_keys"] = nil },
		func(row map[string]any) { row["by_user"] = nil },
		func(row map[string]any) { row["mode"] = "unknown" },
		func(row map[string]any) { row["state"] = "started" },
		func(row map[string]any) { row["by_user"] = true },
		func(row map[string]any) { row["failure"] = "none" },
		func(row map[string]any) { row["id"] = "different" },
		func(row map[string]any) { row["grant_keys"] = []string{"b", "a"} },
		func(row map[string]any) { row["credential_ids"] = []string{"unexpected"} },
		func(row map[string]any) { row["new_decision"] = true },
	} {
		var row map[string]any
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		mutation(row)
		invalid, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := UnmarshalEnd(end.ID, invalid); !errors.Is(err, credential.ErrSchema) {
			t.Fatalf("invalid terminal row admitted %s: %v", invalid, err)
		}
	}
	duplicate := bytes.Replace(raw, []byte(`"by_user":false`), []byte(`"by_user":false,"by_user":false`), 1)
	if _, err := UnmarshalEnd(end.ID, duplicate); !errors.Is(err, credential.ErrSchema) {
		t.Fatal("duplicate metadata admitted", err)
	}
}
