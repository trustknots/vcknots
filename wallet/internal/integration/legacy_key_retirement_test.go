package integration_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

// retirementKeys counts Delete calls and can fail them, before or after the
// deletion takes effect.
type retirementKeys struct {
	key.AllocatingStore
	deletes             [][]string
	failDelete, loseDel int
}

func (s *retirementKeys) Delete(ctx context.Context, ids ...string) error {
	s.deletes = append(s.deletes, ids)
	if s.failDelete > 0 {
		s.failDelete--
		return wallet.ErrUnavailable
	}
	err := s.AllocatingStore.Delete(ctx, ids...)
	if err == nil && s.loseDel > 0 {
		s.loseDel--
		return wallet.ErrUnavailable
	}
	return err
}

// retirementRepository can lose the reply of a committed retirement decision
// or of a committed acknowledgement.
type retirementRepository struct {
	wallet.Repository
	loseDecision, loseAck int
}

func (r *retirementRepository) RetireUnallocatedKey(ctx context.Context, id string) error {
	err := r.Repository.RetireUnallocatedKey(ctx, id)
	if err == nil && r.loseDecision > 0 {
		r.loseDecision--
		return wallet.ErrUnavailable
	}
	return err
}

func (r *retirementRepository) AcknowledgeKeyDeletion(ctx context.Context, id string) error {
	err := r.Repository.AcknowledgeKeyDeletion(ctx, id)
	if err == nil && r.loseAck > 0 {
		r.loseAck--
		return wallet.ErrUnavailable
	}
	return err
}

type retirementFixture struct {
	w    *wallet.Wallet
	keys *retirementKeys
	repo *retirementRepository
	key  key.Ref
}

// newRetirementFixture creates one key without an allocation, as a version 1
// to 6 checkpoint names it.
func newRetirementFixture(t *testing.T) retirementFixture {
	t.Helper()
	o, _, _ := scenario.Options(t)
	keys := &retirementKeys{AllocatingStore: o.Keys}
	repo := &retirementRepository{Repository: o.Repository}
	o.Keys, o.Repository = keys, repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseDPoP})
	if err != nil {
		t.Fatal(err)
	}
	return retirementFixture{w: w, keys: keys, repo: repo, key: refs[0]}
}

func (x retirementFixture) queued(t *testing.T) bool {
	t.Helper()
	grantKeys, _ := pendingCleanup(t, x.repo.Repository)
	return slices.Contains(grantKeys, x.key.ID)
}

// A refused Repository decision removes no key and queues nothing.
func TestUnallocatedKeyRefusalHasNoEffect(t *testing.T) {
	for name, hold := range map[string]func(*testing.T, retirementFixture){
		"bound to a credential": func(t *testing.T, x retirementFixture) {
			raw := scenario.Sign(t, scenario.Payload{Name: "legacy", Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: x.key.Public}})
			if _, err := x.w.Credentials().Receive(t.Context(), raw, "signed", credential.Expectation{Dataset: "legacy", BoundKeys: []key.Ref{x.key}}); err != nil {
				t.Fatal(err)
			}
		},
		"recorded by an allocation": func(t *testing.T, x retirementFixture) {
			a := wallet.KeyAllocation{ID: "flow/dpop", Owner: "flow", Spec: key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseDPoP}}
			if _, err := x.repo.BeginKeyAllocation(t.Context(), a); err != nil {
				t.Fatal(err)
			}
			if _, err := x.repo.RecordAllocatedKeys(t.Context(), a.ID, []string{x.key.ID}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := newRetirementFixture(t)
			hold(t, x)
			if err := x.w.Issuances().DeleteUnallocatedGrantKey(t.Context(), x.key.ID); !errors.Is(err, wallet.ErrConflict) {
				t.Fatalf("DeleteUnallocatedGrantKey = %v; want ErrConflict", err)
			}
			if len(x.keys.deletes) != 0 || x.queued(t) {
				t.Fatalf("a refused decision deleted %v or queued the key", x.keys.deletes)
			}
			usable(t, x.keys, x.key)
		})
	}
}

// Without a key store the Wallet refuses before it records any decision.
func TestUnallocatedKeyRetirementRequiresKeyStore(t *testing.T) {
	o, _, _ := scenario.Options(t)
	repo := o.Repository
	o.Keys = nil
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Issuances().DeleteUnallocatedGrantKey(t.Context(), "legacy"); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("DeleteUnallocatedGrantKey without a key store = %v; want ErrConfig", err)
	}
	if grantKeys, _ := pendingCleanup(t, repo); len(grantKeys) != 0 {
		t.Fatalf("the refusal queued %v", grantKeys)
	}
}

// A lost decision reply deletes nothing; a retry with the same ID finds the
// key queued and deletes it once.
func TestUnallocatedKeyLostDecisionRetried(t *testing.T) {
	x := newRetirementFixture(t)
	x.repo.loseDecision = 1
	if err := x.w.Issuances().DeleteUnallocatedGrantKey(t.Context(), x.key.ID); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("DeleteUnallocatedGrantKey with a lost decision = %v", err)
	}
	if len(x.keys.deletes) != 0 || !x.queued(t) {
		t.Fatalf("after a lost decision: deletes %v, queued %t; want none and queued", x.keys.deletes, x.queued(t))
	}
	usable(t, x.keys, x.key)
	if err := x.w.Issuances().DeleteUnallocatedGrantKey(t.Context(), x.key.ID); err != nil {
		t.Fatal(err)
	}
	released(t, x.keys, []key.Ref{x.key})
	if len(x.keys.deletes) != 1 || x.queued(t) {
		t.Fatalf("retry: deletes %v, queued %t; want one and none", x.keys.deletes, x.queued(t))
	}
}

// A lost acknowledgement reply returns an error although the key is gone;
// the retry decides again and its repeated Delete changes nothing.
func TestUnallocatedKeyLostAcknowledgementRetried(t *testing.T) {
	x := newRetirementFixture(t)
	x.repo.loseAck = 1
	if err := x.w.Issuances().DeleteUnallocatedGrantKey(t.Context(), x.key.ID); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("DeleteUnallocatedGrantKey with a lost acknowledgement = %v", err)
	}
	released(t, x.keys, []key.Ref{x.key})
	// The acknowledgement committed: nothing is left to reconcile.
	if x.queued(t) {
		t.Fatal("a committed acknowledgement left the key queued")
	}
	if err := x.w.Issuances().DeleteUnallocatedGrantKey(t.Context(), x.key.ID); err != nil {
		t.Fatal(err)
	}
	if x.queued(t) {
		t.Fatal("the retry left the key queued")
	}
}

// A failed or excluded deletion leaves the decision queued; reconciliation
// by a reopened Wallet finishes it without the caller, and the caller's
// later retry succeeds.
func TestUnallocatedKeyRetirementRecoveredIndependently(t *testing.T) {
	for name, block := range map[string]func(*testing.T, retirementFixture) func(){
		"failed deletion": func(t *testing.T, x retirementFixture) func() {
			x.keys.failDelete = 1
			return func() {}
		},
		"key in use": func(t *testing.T, x retirementFixture) func() {
			done, err := x.repo.ReserveKeyUse(t.Context(), x.key.ID)
			if err != nil {
				t.Fatal(err)
			}
			return done
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := newRetirementFixture(t)
			unblock := block(t, x)
			if err := x.w.Issuances().DeleteUnallocatedGrantKey(t.Context(), x.key.ID); err == nil {
				t.Fatal("DeleteUnallocatedGrantKey succeeded without deleting the key")
			}
			unblock()
			if !x.queued(t) {
				t.Fatal("the decision was not kept for reconciliation")
			}
			o, _, _ := scenario.Options(t)
			o.Keys, o.Repository = x.keys, x.repo.Repository
			reopened, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			if err := reopened.ReconcileKeyCleanup(t.Context()); err != nil {
				t.Fatal(err)
			}
			released(t, x.keys, []key.Ref{x.key})
			if x.queued(t) {
				t.Fatal("reconciliation left the key queued")
			}
			if err := x.w.Issuances().DeleteUnallocatedGrantKey(t.Context(), x.key.ID); err != nil {
				t.Fatalf("retry after reconciliation = %v", err)
			}
		})
	}
}

// A deletion whose reply is lost leaves the caller uncertain and the decision
// queued in the bbolt file. The foreground call acts on its own key only.
// After the file is closed and opened again, reconciliation acknowledges the
// deleted key and finishes unrelated queued work.
func TestUnallocatedKeyRetirementSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.db")
	repo, err := bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	o, _, _ := scenario.Options(t)
	keys := &retirementKeys{AllocatingStore: o.Keys, loseDel: 1}
	o.Keys, o.Repository = keys, repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseDPoP})
	if err != nil {
		t.Fatal(err)
	}
	target, unrelated := refs[0], refs[1]
	if err := repo.RetireUnallocatedKey(t.Context(), unrelated.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.Issuances().DeleteUnallocatedGrantKey(t.Context(), target.ID); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("DeleteUnallocatedGrantKey with a lost deletion reply = %v", err)
	}
	if len(keys.deletes) != 1 || !slices.Equal(keys.deletes[0], []string{target.ID}) {
		t.Fatalf("the foreground call deleted %v; want only %s", keys.deletes, target.ID)
	}
	released(t, keys, []key.Ref{target})
	usable(t, keys, unrelated)
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	})
	queued, _ := pendingCleanup(t, reopened)
	if !slices.Contains(queued, target.ID) || !slices.Contains(queued, unrelated.ID) {
		t.Fatalf("queue after reopen = %v; want both keys", queued)
	}
	o.Repository = reopened
	restarted, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.ReconcileKeyCleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if queued, _ := pendingCleanup(t, reopened); len(queued) != 0 {
		t.Fatalf("queue after reconciliation = %v; want none", queued)
	}
	released(t, keys, []key.Ref{target, unrelated})
}
