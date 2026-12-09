//go:build !wasip1

package bolt

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// newAdmissionFixture creates a successor image in a fresh directory.
func newAdmissionFixture(t *testing.T, clock func() time.Time) admissionRoute {
	t.Helper()
	r, err := createSuccessor(t.Context(), filepath.Join(t.TempDir(), "successor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDB(t, r.db) })
	return admissionRoute{Repository: r, clock: clock}
}

func TestAdmissionContract(t *testing.T) {
	repotest.TestAdmission(t, func(t *testing.T, clock func() time.Time) storage.AdmissionRepository {
		return newAdmissionFixture(t, clock)
	})
}

// The ordinary Repository contract holds on a successor image too, so the
// Wallet can use one store for admitted and ordinary writes.
func TestSuccessorRepositoryContract(t *testing.T) {
	repotest.TestRepository(t, newAdmissionFixture(t, time.Now).Repository)
}

// Only the successor fixture advertises the admission capability: a
// repository from Open does not implement it, whatever image it holds.
func TestAdmissionCapabilityOnlyOnSuccessor(t *testing.T) {
	repo, err := Open(filepath.Join(t.TempDir(), "current.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDB(t, repo.db) })
	var ordinary storage.Repository = repo
	if _, ok := ordinary.(storage.AdmissionRepository); ok {
		t.Fatal("a repository from Open advertises admission")
	}
	var successor storage.Repository = newAdmissionFixture(t, time.Now)
	if _, ok := successor.(storage.AdmissionRepository); !ok {
		t.Fatal("the successor fixture does not advertise admission")
	}
}
