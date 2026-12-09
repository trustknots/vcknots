//go:build vcknots_admission_candidate

package abi

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// Only a table built for the candidate opens its revision, only a host that
// reports it serves one, and only a Wallet opened at it has its operations.
func TestCandidateRevisionOpensOnlyWhereBuilt(t *testing.T) {
	allocate := func(namespace string) map[string]any {
		return map[string]any{"request": creationToWire(storage.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), NotAfter: repotest.AdmissionEpoch.Add(time.Minute), Kind: storage.AdmissionInitial})}
	}
	t.Run("an ordinary table refuses the candidate revision", func(t *testing.T) {
		if _, _, _, err := candidateTable(t, "", admissionFixtureVersion, admissionFixtureVersion); !errors.Is(err, credential.ErrSchema) {
			t.Fatalf("open = %v", err)
		}
	})
	t.Run("a candidate table refuses another revision", func(t *testing.T) {
		if _, _, _, err := candidateTable(t, admissionFixtureVersion, "2.0.0-indexed.1", admissionFixtureVersion); !errors.Is(err, credential.ErrSchema) {
			t.Fatalf("open = %v", err)
		}
	})
	t.Run("a candidate table opens no other candidate revision", func(t *testing.T) {
		if _, _, _, err := candidateTable(t, admissionFixtureVersion, "2.0.0-indexed.1", "2.0.0-indexed.1"); !errors.Is(err, credential.ErrSchema) {
			t.Fatalf("open = %v", err)
		}
	})
	t.Run("a candidate open refuses a host without the capability", func(t *testing.T) {
		if _, _, _, err := candidateTable(t, admissionFixtureVersion, admissionFixtureVersion, RepositoryWireVersion); err == nil {
			t.Fatal("an ordinary host opened at the candidate revision")
		}
	})
	t.Run("an ordinary Wallet has no candidate operation", func(t *testing.T) {
		table, ref, namespace, err := candidateTable(t, admissionFixtureVersion, RepositoryWireVersion, RepositoryWireVersion)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := callOp(t, table, ref, "issuances.allocate_admission", allocate(namespace)); !errors.Is(err, credential.ErrMalformed) {
			t.Fatalf("candidate op on an ordinary Wallet = %v", err)
		}
	})
	t.Run("a candidate Wallet decides admissions through its host", func(t *testing.T) {
		table, ref, namespace, err := candidateTable(t, admissionFixtureVersion, admissionFixtureVersion, admissionFixtureVersion)
		if err != nil {
			t.Fatal(err)
		}
		out, err := callOp(t, table, ref, "issuances.allocate_admission", allocate(namespace))
		if err != nil {
			t.Fatal(err)
		}
		var result wireAdmissionResult
		if err := decodeAdmission(out[0], &result); err != nil || result.Status != "active" || result.Admission.Ref.Namespace != namespace {
			t.Fatalf("allocation = %+v, %v", result, err)
		}
		out, err = callOp(t, table, ref, "issuances.get_admission", map[string]any{"admission": result.Admission.Ref})
		if err != nil {
			t.Fatal(err)
		}
		var seen wireAdmissionObservation
		if err := decodeAdmission(out[0], &seen); err != nil || seen.Admission.Ref != result.Admission.Ref || !seen.RecoveryPending {
			t.Fatalf("lookup = %+v, %v", seen, err)
		}
		if err := table.release(ref); err != nil {
			t.Fatal(err)
		}
		if _, err := callOp(t, table, ref, "issuances.get_admission", map[string]any{"admission": result.Admission.Ref}); err == nil {
			t.Fatal("a released Wallet still answers")
		}
	})
}

// The exported fixture entries compose as a host test would: the shared
// contract runs through NewCandidateRepository against CandidateRepositoryHost.
func TestCandidateFixtureEntriesKeepTheContract(t *testing.T) {
	repotest.TestAdmission(t, func(t *testing.T, clock func() time.Time) storage.AdmissionRepository {
		host, err := CandidateRepositoryHost(mem.New(mem.WithClock(clock)), func(repo storage.Repository) func(context.Context, string, []byte) (any, error) {
			return ordinaryFor(t, repo)
		})
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := NewCandidateRepository(host)
		if err != nil {
			t.Fatal(err)
		}
		return proxy
	})
}
