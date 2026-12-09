//go:build vcknots_admission_candidate && !wasip1

package reftest

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/abi"
)

// ProtectedRefreshConfig prepares a disposable indexed store and its external identity.
func ProtectedRefreshConfig[R writerStore](ctx context.Context, dir string, stores WriterStores[R]) (map[string]any, error) {
	source, target := filepath.Join(dir, "source.db"), filepath.Join(dir, "target.db")
	repo, err := stores.Create(ctx, source, time.Now)
	if err != nil {
		return nil, err
	}
	namespace, err := repo.AdmissionNamespace(ctx)
	if err := errors.Join(err, repo.Close()); err != nil {
		return nil, err
	}
	if err := stores.Seal(source, target); err != nil {
		return nil, err
	}
	const generation = 1
	if err := stores.Activate(ctx, target, namespace, generation); err != nil {
		return nil, err
	}
	config := referenceConfig(abi.CandidateRevision, map[string]any{"kind": "bolt", "path": target}, map[string]any{"kind": "host"})
	config["namespace"], config["writer_generation"] = namespace, generation
	return config, nil
}

// TestProtectedOpRefreshSnapshot runs the guest capture contract over an indexed reference.
func TestProtectedOpRefreshSnapshot[R writerStore](t *testing.T, bind func(*testing.T, map[string]abi.HostFunc) abi.OpCallFunc, entry ReferenceCallFunc, stores WriterStores[R]) {
	t.Helper()
	config, err := ProtectedRefreshConfig(t.Context(), t.TempDir(), stores)
	if err != nil {
		t.Fatal(err)
	}
	testOpRefreshSnapshot(t, bind, entry, "reference.open_protected", config, time.Now().UTC())
}

// TestProtectedReferenceRefreshProperty runs the shared schedule over a protected proxy.
func TestProtectedReferenceRefreshProperty[R writerStore](t *testing.T, entry ReferenceCallFunc, stores WriterStores[R]) {
	t.Helper()
	testReferenceRefreshProperty(t, entry, "reference.open_protected", func() (map[string]any, error) {
		return ProtectedRefreshConfig(t.Context(), t.TempDir(), stores)
	})
}
