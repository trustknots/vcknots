package issuance_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
)

func TestTerminalDecisionSnapshot(t *testing.T) {
	is := begin(t, k1, k2)
	digest, err := is.Policy().Digest()
	if err != nil {
		t.Fatal(err)
	}
	rec := is.Record()
	rec.Issued = []issuance.IssuedCredential{{ID: "stored", BoundKey: k1.ID, PolicyDigest: digest}}
	before := rec
	for _, mode := range []issuance.EndMode{issuance.EndModeReconcile, issuance.EndModeFail, issuance.EndModeFailByUser} {
		decision, err := issuance.AcceptEnd(rec, nil, mode, mode != issuance.EndModeReconcile)
		if err != nil || decision.Record.State != issuance.StateFailed || len(decision.Remove) != 0 || len(decision.HolderKeys) != 2 {
			t.Fatal("missing snapshot", decision, err)
		}
		if mode == issuance.EndModeReconcile && decision.Failure != issuance.EndFailureMissingBatch {
			t.Fatal(decision)
		}
	}
	stored := credential.Record{Raw: []byte("foreign"), Dataset: "other", BoundKey: k1.ID, PolicyDigest: digest}
	decision, err := issuance.AcceptEnd(rec, []credential.Record{stored}, issuance.EndModeFail, true)
	if err != nil || len(decision.HolderKeys) != 1 || decision.HolderKeys[0] != k2.ID || len(decision.Remove) != 0 {
		t.Fatal("foreign live key removed", decision, err)
	}
	if !reflect.DeepEqual(before, rec) {
		t.Fatal("pure decision changed saved input")
	}
	if _, err := issuance.AcceptEnd(rec, nil, issuance.EndModeFail, false); err == nil {
		t.Fatal("failure admitted without a reason")
	}
	terminal := rec
	terminal.State = issuance.StateCompleted
	if _, err := issuance.AcceptEnd(terminal, nil, issuance.EndModeFail, true); !errors.Is(err, issuance.ErrTransition) {
		t.Fatal("domain admitted terminal command", err)
	}
}
