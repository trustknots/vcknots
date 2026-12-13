//go:build vcknots_admission_candidate

package abitest

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

const pendingEndsMethod = "repository.list_pending_issuance_ends"

// TestOpTerminalRecovery drives wallet.reconcile_key_cleanup through bind
// after a guest lost the handle of a failed issuance whose key release the
// host refused. Each image is a new guest Wallet over the same host store
// and key journal. At the candidate revision the guest lists the terminal
// decisions over repository.list_pending_issuance_ends, between the shared
// queue and the allocation releases, and finishes their key work; a pass
// whose deadline expires starts no later stage and the next image finishes it. At
// the ordinary revision the guest never asks for the listing. The binding
// must be built with the vcknots_admission_candidate tag.
func TestOpTerminalRecovery(t *testing.T, bind OpBindingFunc) {
	t.Helper()
	fixtures := scenario.NewHost(t)
	type image struct {
		recoveryImage
		methods *[]string
		refuse  map[string]error
		// at runs before the host answers the method it names.
		at map[string]func()
	}
	images, tokens := 0, 0
	start := func(t *testing.T, dir string, repo *mem.Repository, version string) image {
		t.Helper()
		candidate, err := abi.CandidateRepositoryHost(repo, func(r storage.Repository) func(context.Context, string, []byte) (any, error) {
			return func(ctx context.Context, method string, input []byte) (any, error) {
				return scenario.RepositoryOutput(ctx, r, method, input)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		fixtures.Repository = repo
		h := &recoveryHost{Host: fixtures, keys: keyjournal.New(filepath.Join(dir, "keys.json")), close: func() error { return nil }, drops: map[string]drop{}, lost: map[string]any{}, calls: map[string]int{}, tokens: &tokens}
		n := image{methods: new([]string), refuse: map[string]error{}, at: map[string]func(){}}
		host := func(ctx context.Context, method string, data []byte) ([]byte, error) {
			*n.methods = append(*n.methods, method)
			if hook := n.at[method]; hook != nil {
				hook()
			}
			// The guest states each call's own deadline in its request; the
			// host answers an acknowledgment the guest sends after its
			// caller's deadline.
			ctx = context.WithoutCancel(ctx)
			if err := n.refuse[method]; err != nil {
				return abi.Marshal(abi.Response{Error: abi.NewError(err)})
			}
			if version == abi.CandidateRevision && strings.HasPrefix(method, "repository.") {
				return candidate(ctx, method, data)
			}
			return h.host(ctx, method, data)
		}
		images++
		port := fmt.Sprintf("terminal-%d", images)
		call := bind(t, map[string]abi.HostFunc{port: host})
		n.recoveryImage = recoveryImage{t: t, host: h, client: scenario.OpClient{T: t, Call: call}}
		ports := map[string]string{"repository": port, "keys": port, "http": port, "roots": port, "wallet_attester": port, "key_attester": port, "type_metadata": port, "log": port}
		n.wallet = n.handle(n.must(0, "open", map[string]any{"repository_version": version, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": port}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
		return n
	}
	// failed leaves a failed issuance whose holder release the host refused,
	// then releases the guest Wallet with the issuance handle.
	failed := func(t *testing.T, dir string, repo *mem.Repository, version string) (issuance.ID, string) {
		t.Helper()
		n := start(t, dir, repo, version)
		is := n.handle(n.must(n.wallet, "issuances.begin", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}}))
		var refs []key.Ref
		out := n.must(n.wallet, "issuances.bind_keys", map[string]any{"issuance": is, "spec": key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding}})
		if err := abi.Unmarshal(out[0], &refs); err != nil || len(refs) != 1 {
			t.Fatalf("bind_keys = %s, %v", out, err)
		}
		n.refuse["key_store.release"] = wallet.ErrUnavailable
		if _, err := n.invoke(t.Context(), n.wallet, "issuances.fail", map[string]any{"issuance": is, "reason": abi.NewError(credential.ErrExpired)}); !errors.Is(err, wallet.ErrUnavailable) {
			t.Fatalf("fail with a refused release = %v", err)
		}
		ends, err := repo.ListPendingIssuanceEnds(t.Context())
		if err != nil || len(ends) != 1 {
			t.Fatalf("pending ends after the refused release = %q, %v", ends, err)
		}
		n.stop()
		return ends[0], refs[0].ID
	}
	// stages returns the discovery listings and key removals of one pass in
	// the order they reached the host.
	stages := func(methods []string) []string {
		var seen []string
		for _, m := range methods {
			switch m {
			case "repository.list_pending_key_deletions", pendingEndsMethod, "repository.list_key_releases", "key_store.delete", "key_store.retire", "key_store.release":
				if len(seen) == 0 || seen[len(seen)-1] != m {
					seen = append(seen, m)
				}
			}
		}
		return seen
	}
	pending := func(t *testing.T, repo *mem.Repository) ([]issuance.ID, []key.AllocationID) {
		t.Helper()
		ends, err := repo.ListPendingIssuanceEnds(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		releases, err := repo.ListKeyReleases(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return ends, releases
	}

	t.Run("candidate revision finishes a terminal decision after the handle is lost", func(t *testing.T) {
		dir, repo := t.TempDir(), mem.New()
		id, holder := failed(t, dir, repo, abi.CandidateRevision)
		n := start(t, dir, repo, abi.CandidateRevision)
		n.must(n.wallet, "wallet.reconcile_key_cleanup", struct{}{})
		want := []string{"repository.list_pending_key_deletions", pendingEndsMethod, "key_store.release", "repository.list_key_releases"}
		if got := stages(*n.methods); !slices.Equal(got, want) {
			t.Fatalf("reconcile stages = %q; want %q", got, want)
		}
		if ends, releases := pending(t, repo); len(ends)+len(releases) != 0 {
			t.Fatalf("after reconcile: ends %q (was %s), releases %q", ends, id, releases)
		}
		if _, err := n.host.keys.Sign(t.Context(), holder, key.AlgorithmES256, []byte("probe")); !errors.Is(err, key.ErrInvalidated) {
			t.Fatalf("holder key after reconcile signs: %v", err)
		}
		n.stop()

		again := start(t, dir, repo, abi.CandidateRevision)
		again.must(again.wallet, "wallet.reconcile_key_cleanup", struct{}{})
		if got := stages(*again.methods); !slices.Equal(got, []string{"repository.list_pending_key_deletions", pendingEndsMethod, "repository.list_key_releases"}) {
			t.Fatalf("clean pass = %q", got)
		}
		again.stop()
	})

	t.Run("an expired pass starts no later stage and the next image finishes", func(t *testing.T) {
		dir, repo := t.TempDir(), mem.New()
		id, _ := failed(t, dir, repo, abi.CandidateRevision)
		n := start(t, dir, repo, abi.CandidateRevision)
		// The call's deadline, the cancellation every binding carries,
		// passes while the terminal stage's release is in flight.
		deadline := time.Now().Add(time.Second)
		ctx, cancel := context.WithDeadline(t.Context(), deadline)
		defer cancel()
		n.at["key_store.release"] = func() { time.Sleep(time.Until(deadline) + 50*time.Millisecond) }
		_, err := n.invoke(ctx, n.wallet, "wallet.reconcile_key_cleanup", struct{}{})
		if err == nil || ctx.Err() == nil {
			t.Fatalf("expired reconcile = %v", err)
		}
		if got := stages(*n.methods); slices.Contains(got, "repository.list_key_releases") {
			t.Fatalf("expired reconcile started the allocation stage: %q", got)
		}
		// The release that was in flight may or may not have been
		// acknowledged; either way the decision stays until its keys are.
		if ends, _ := pending(t, repo); len(ends) > 1 || len(ends) == 1 && ends[0] != id {
			t.Fatalf("expired reconcile left ends %q", ends)
		}
		n.stop()

		next := start(t, dir, repo, abi.CandidateRevision)
		next.must(next.wallet, "wallet.reconcile_key_cleanup", struct{}{})
		if ends, releases := pending(t, repo); len(ends)+len(releases) != 0 {
			t.Fatalf("after the next image: ends %q, releases %q", ends, releases)
		}
		next.stop()
	})

	t.Run("ordinary revision never lists terminal decisions", func(t *testing.T) {
		dir, repo := t.TempDir(), mem.New()
		id, _ := failed(t, dir, repo, abi.RepositoryWireVersion)
		n := start(t, dir, repo, abi.RepositoryWireVersion)
		n.must(n.wallet, "wallet.reconcile_key_cleanup", struct{}{})
		if slices.Contains(*n.methods, pendingEndsMethod) {
			t.Fatalf("an ordinary Wallet asked for %s: %q", pendingEndsMethod, *n.methods)
		}
		if ends, releases := pending(t, repo); !slices.Equal(ends, []issuance.ID{id}) || len(releases) != 0 {
			t.Fatalf("ordinary reconcile: ends %q, releases %q; want the decision kept and the allocation released", ends, releases)
		}
		n.stop()
	})

	t.Run("a refused listing is an error, never an empty list", func(t *testing.T) {
		dir, repo := t.TempDir(), mem.New()
		id, _ := failed(t, dir, repo, abi.CandidateRevision)
		for _, refusal := range []error{
			fmt.Errorf("abi: unknown candidate admission method %q", pendingEndsMethod),
			wallet.ErrUnavailable,
		} {
			n := start(t, dir, repo, abi.CandidateRevision)
			n.refuse[pendingEndsMethod] = refusal
			if _, err := n.invoke(t.Context(), n.wallet, "wallet.reconcile_key_cleanup", struct{}{}); err == nil {
				t.Fatalf("reconcile with the listing refused by %v succeeded", refusal)
			}
			if got := stages(*n.methods); !slices.Contains(got, "repository.list_key_releases") {
				t.Fatalf("a refused listing stopped the allocation stage: %q", got)
			}
			if ends, _ := pending(t, repo); !slices.Equal(ends, []issuance.ID{id}) {
				t.Fatalf("a refused listing changed ends: %q", ends)
			}
			n.stop()
		}
	})
}
