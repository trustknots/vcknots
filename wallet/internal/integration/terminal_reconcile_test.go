package integration_test

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

// ordinaryRepository is a Repository that cannot list terminal decisions.
type ordinaryRepository struct{ wallet.Repository }

// terminalImage is one process image over a bbolt file and a key journal,
// sharing nothing in memory with an earlier image.
type terminalImage struct {
	repo *bolt.Repository
	keys *cleanupKeys
	w    *wallet.Wallet
}

func openTerminalImage(t *testing.T, dir string, ordinary bool) terminalImage {
	t.Helper()
	repo, err := bolt.Open(filepath.Join(dir, "wallet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// A test that stopped early leaves its image open; Close is idempotent.
		if err := repo.Close(); err != nil {
			t.Error(err)
		}
	})
	o, _, _ := scenario.Options(t)
	keys := &cleanupKeys{AllocatingStore: keyjournal.New(filepath.Join(dir, "keys.json")), refuse: map[string]bool{}}
	o.Keys, o.Repository = keys, repo
	if ordinary {
		o.Repository = ordinaryRepository{repo}
	}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return terminalImage{repo: repo, keys: keys, w: w}
}

func (n terminalImage) close(t *testing.T) {
	t.Helper()
	if err := n.repo.Close(); err != nil {
		t.Fatal(err)
	}
}

func (n terminalImage) pendingEnds(t *testing.T) []issuance.ID {
	t.Helper()
	ids, err := n.repo.ListPendingIssuanceEnds(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

// failedWithLostHandle records a failed issuance whose holder release the
// key store refused, then drops the issuance handle with its process image.
func failedWithLostHandle(t *testing.T, dir string) (issuance.ID, key.Ref) {
	t.Helper()
	n := openTerminalImage(t, dir, false)
	is, err := n.w.Issuances().Begin("https://issuer.example", []string{"type"})
	if err != nil {
		t.Fatal(err)
	}
	refs, err := n.w.Issuances().BindKeys(t.Context(), is, key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	n.keys.refuse["issuance/"+string(is.ID())+"/holder"] = true
	if _, err := n.w.Issuances().Fail(t.Context(), is, errors.New("give up")); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("Fail with a refused release = %v", err)
	}
	if ends := n.pendingEnds(t); !slices.Equal(ends, []issuance.ID{is.ID()}) {
		t.Fatalf("pending ends after the refused release = %q", ends)
	}
	n.close(t)
	return is.ID(), refs[0]
}

// After a restart that lost the issuance handle, ReconcileKeyCleanup
// finishes the key work of a persisted terminal decision when the
// Repository lists those decisions. A Repository that cannot list them
// keeps the earlier behaviour: the aborted allocation is released and the
// decision keeps its record.
func TestReconcileKeyCleanupFinishesTerminalDecisions(t *testing.T) {
	t.Run("listing repository", func(t *testing.T) {
		dir := t.TempDir()
		id, holder := failedWithLostHandle(t, dir)
		n := openTerminalImage(t, dir, false)
		if err := n.w.ReconcileKeyCleanup(t.Context()); err != nil {
			t.Fatal(err)
		}
		if ends := n.pendingEnds(t); len(ends) != 0 {
			t.Fatalf("pending ends after reconcile = %q; %s stays", ends, id)
		}
		if _, err := n.keys.Sign(t.Context(), holder.ID, key.AlgorithmES256, []byte("probe")); !errors.Is(err, key.ErrInvalidated) {
			t.Fatalf("holder key after reconcile signs: %v", err)
		}
		removals := n.keys.removals
		n.close(t)

		again := openTerminalImage(t, dir, false)
		if err := again.w.ReconcileKeyCleanup(t.Context()); err != nil || again.keys.removals != 0 {
			t.Fatalf("reconcile after reopening = %v with %d removals (first pass %d)", err, again.keys.removals, removals)
		}
	})
	t.Run("ordinary repository", func(t *testing.T) {
		dir := t.TempDir()
		id, holder := failedWithLostHandle(t, dir)
		n := openTerminalImage(t, dir, true)
		if err := n.w.ReconcileKeyCleanup(t.Context()); err != nil {
			t.Fatal(err)
		}
		if ends := n.pendingEnds(t); !slices.Equal(ends, []issuance.ID{id}) {
			t.Fatalf("an ordinary Repository's reconcile changed terminal decisions: %q", ends)
		}
		if releases, err := n.repo.ListKeyReleases(t.Context()); err != nil || len(releases) != 0 {
			t.Fatalf("releases after an ordinary reconcile = %q, %v", releases, err)
		}
		if _, err := n.keys.Sign(t.Context(), holder.ID, key.AlgorithmES256, []byte("probe")); !errors.Is(err, key.ErrInvalidated) {
			t.Fatalf("released holder key signs: %v", err)
		}
		n.close(t)

		// A later listing pass finds the release already made: it
		// acknowledges the decision with no further key store call.
		listing := openTerminalImage(t, dir, false)
		if err := listing.w.ReconcileKeyCleanup(t.Context()); err != nil {
			t.Fatal(err)
		}
		if ends := listing.pendingEnds(t); len(ends) != 0 || listing.keys.removals != 0 {
			t.Fatalf("listing pass after an ordinary one: ends %q, %d removals", ends, listing.keys.removals)
		}
	})
}
