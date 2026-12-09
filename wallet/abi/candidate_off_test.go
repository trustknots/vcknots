//go:build !vcknots_admission_candidate

package abi

import (
	"errors"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
)

// An ordinary build opens no candidate revision, even for a host that
// serves one.
func TestOrdinaryBuildHasNoCandidate(t *testing.T) {
	if table := NewOpTable(nil); table.candidate != "" {
		t.Fatalf("an ordinary table may open revision %s", table.candidate)
	}
	if _, _, _, err := candidateTable(t, fixtureCandidate, admissionFixtureVersion, admissionFixtureVersion); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("open = %v", err)
	}
	// Even a table told to open the candidate has no proxy for it.
	if _, _, _, err := candidateTable(t, admissionFixtureVersion, admissionFixtureVersion, admissionFixtureVersion); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("forced candidate open = %v", err)
	}
	if len(candidateOpEntries) != 0 {
		t.Fatalf("an ordinary build compiles %d candidate operations", len(candidateOpEntries))
	}
	table, ref, namespace, err := candidateTable(t, "", RepositoryWireVersion, RepositoryWireVersion)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"issuances.allocate_admission", "oid4vci.receive_offer_admitted", "flow.admission"} {
		if _, err := callOp(t, table, ref, op, map[string]any{"admission": map[string]any{"namespace": namespace, "id": "a/1"}}); !errors.Is(err, credential.ErrMalformed) || !strings.Contains(err.Error(), "unknown op") {
			t.Fatalf("%s on an ordinary build = %v", op, err)
		}
	}
}
