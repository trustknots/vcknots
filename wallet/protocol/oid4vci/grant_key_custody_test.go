package oid4vci

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// lostReplyStore creates the batch, then reports a failure for the first lose
// grant key allocations, as a remote store whose reply was lost.
type lostReplyStore struct {
	key.AllocatingStore
	lose    int
	created map[string]bool
}

func (s *lostReplyStore) Allocate(ctx context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	refs, err := s.AllocatingStore.Allocate(ctx, id, spec)
	for _, ref := range refs {
		s.created[ref.ID] = true
	}
	if err == nil && isGrantKeyAllocation(id) && s.lose > 0 {
		s.lose--
		return nil, wallet.ErrUnavailable
	}
	return refs, err
}

func TestGrantKeyAllocationRetryAfterLostReplyReusesKey(t *testing.T) {
	x := newIssuanceFixture(t)
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.token["token_type"] = "DPoP"
	store := &lostReplyStore{AllocatingStore: x.keys.AllocatingStore, lose: 1, created: map[string]bool{}}
	x.useGrantKeyStore(store)
	f, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RequestToken(t.Context(), ""); !errors.Is(err, wallet.ErrUnavailable) || len(x.tokenForms) != 0 {
		t.Fatalf("lost reply: %v, token requests %d", err, len(x.tokenForms))
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if f, err = x.client.Restore(raw); err != nil {
		t.Fatal(err)
	}
	if err := f.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if len(store.created) != 1 || !store.created[f.dpop.ID] || len(f.requestedKeys) != 0 {
		t.Fatalf("retry created keys %v, holds %q, requested %v", store.created, f.dpop.ID, f.requestedKeys)
	}
}

// missingAllocationRepository answers that no allocation is recorded, as a
// store whose record cannot be read back.
type missingAllocationRepository struct{ wallet.Repository }

func (missingAllocationRepository) LookupKeyAllocation(context.Context, key.AllocationID) (storage.KeyAllocation, bool, error) {
	return storage.KeyAllocation{}, false, nil
}

func (missingAllocationRepository) KeyAllocationOf(context.Context, string) (storage.KeyAllocation, bool, error) {
	return storage.KeyAllocation{}, false, nil
}

// Unused DPoP keys are released through their allocations.
func TestUnusedGrantKeyCleanupFollowsCustodyRecord(t *testing.T) {
	for _, name := range []string{"allocated", "missing record"} {
		t.Run(name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"], x.token["refresh_token"] = "DPoP", "unused-refresh"
			f := x.authorized()
			x.useGrantKeyStore(grantKeyDeletionFailure{AllocatingStore: x.keys.AllocatingStore})
			x.refusal = "invalid_credential_request"
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
				t.Fatal(err)
			}
			x.useGrantKeyStore(x.keys)
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			unused := *f.dpop
			allocation, _, err := grantKeyAllocationOf(t, x, unused.ID)
			if err != nil {
				t.Fatal(err)
			}
			if name == "missing record" {
				o := x.walletOptions
				o.Repository = missingAllocationRepository{x.repo}
				w, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				replaceIssuances(x.client, w.Issuances())
			}
			restored, err := x.client.Restore(raw)
			if err != nil {
				t.Fatal(err)
			}
			err = restored.RequestCredentials(t.Context())
			_, signErr := x.keys.Sign(t.Context(), unused.ID, unused.Algorithm, []byte("probe"))
			after, _, lookupErr := grantKeyAllocationOf(t, x, f.dpop.ID)
			if lookupErr != nil {
				t.Fatal(lookupErr)
			}
			if name == "missing record" {
				if !errors.Is(err, storage.ErrNotFound) || signErr != nil || after.State != allocation.State {
					t.Fatalf("missing record changed custody: %v, sign %v, state %v", err, signErr, after.State)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !errors.Is(signErr, key.ErrInvalidated) || restored.dpop != nil {
				t.Fatalf("unused key kept: %v, sign %v", err, signErr)
			}
			if after.State != wallet.KeyAllocationReleased {
				t.Fatalf("allocation not released: %v", after.State)
			}
		})
	}
}

func grantKeyAllocationOf(t *testing.T, x *issuanceFixture, keyID string) (storage.KeyAllocation, bool, error) {
	t.Helper()
	repo, ok := x.repo.(interface {
		KeyAllocationOf(context.Context, string) (storage.KeyAllocation, bool, error)
	})
	if !ok {
		t.Fatal("fixture repository records no allocations")
	}
	return repo.KeyAllocationOf(t.Context(), keyID)
}

// Refresh exchanges the token with the grant's existing keys: neither success
// nor refusal allocates a grant key.
func TestRefreshAllocatesNoGrantKey(t *testing.T) {
	for _, refused := range []bool{false, true} {
		x := newIssuanceFixture(t)
		x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
		x.token["token_type"] = "DPoP"
		_, dataset := refreshDataset(t, x)
		before := grantKeySpecs(x)
		if refused {
			x.tokenRefusal = "invalid_grant"
		}
		f, err := x.client.BeginRefresh(t.Context(), dataset)
		if refused != (err != nil) {
			t.Fatalf("refused=%t: %v", refused, err)
		}
		if !refused {
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if after := grantKeySpecs(x); after != before {
			t.Fatalf("refused=%t: refresh allocated %d grant keys", refused, after-before)
		}
	}
}

func grantKeySpecs(x *issuanceFixture) int {
	n := 0
	for _, spec := range x.keys.specs {
		if spec.Use == key.UseDPoP || spec.Use == key.UseClientInstance {
			n++
		}
	}
	return n
}

// aliasStore answers every allocation after the first with the first
// allocation's keys, as a store that breaks the allocation contract.
type aliasStore struct {
	key.AllocatingStore
	first []key.Ref
}

func (s *aliasStore) Allocate(ctx context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	refs, err := s.AllocatingStore.Allocate(ctx, id, spec)
	if err != nil || !isGrantKeyAllocation(id) {
		return refs, err
	}
	if s.first == nil {
		s.first = refs
		return refs, nil
	}
	return s.first, nil
}

// A key another allocation holds is a conflict: the Wallet aborts the new
// allocation and leaves the other allocation's key in use.
func TestGrantKeyAllocationRefusesForeignKey(t *testing.T) {
	x := newIssuanceFixture(t)
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.token["token_type"] = "DPoP"
	store := &aliasStore{AllocatingStore: x.keys.AllocatingStore}
	x.useGrantKeyStore(store)
	first, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	if err := first.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	second, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	if err := second.RequestToken(t.Context(), ""); !errors.Is(err, storage.ErrConflict) || second.dpop != nil {
		t.Fatalf("foreign key accepted: %v", err)
	}
	if _, err := x.keys.Sign(t.Context(), first.dpop.ID, first.dpop.Algorithm, []byte("probe")); err != nil {
		t.Fatalf("other allocation's key was removed: %v", err)
	}
	held, ok, err := grantKeyAllocationOf(t, x, first.dpop.ID)
	if err != nil || !ok || held.State != wallet.KeyAllocationPending || !strings.HasPrefix(string(held.ID), "issuance-flow/"+first.id+"/") {
		t.Fatalf("other allocation changed: %+v, %t, %v", held, ok, err)
	}
	repo, ok := x.repo.(interface {
		LookupKeyAllocation(context.Context, key.AllocationID) (storage.KeyAllocation, bool, error)
	})
	if !ok {
		t.Fatal("fixture repository records no allocations")
	}
	aborted, ok, err := repo.LookupKeyAllocation(t.Context(), key.AllocationID("issuance-flow/"+second.id+"/dpop"))
	if err != nil || !ok || aborted.State != wallet.KeyAllocationReleased {
		t.Fatalf("conflicting allocation not released: %+v, %t, %v", aborted, ok, err)
	}
}

// A checkpoint keeps its encoded flow ID and exact grant version.
func TestCheckpointKeepsFlowIDAndExactGrantVersion(t *testing.T) {
	x := newIssuanceFixture(t)
	f := x.authorized()
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	encoded := func(grantVersion uint64) []byte {
		var rec checkpoint
		if err := jsonv1.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		rec.GrantVersion = grantVersion
		out, err := jsonv1.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	restore := func(raw []byte) *Flow {
		t.Helper()
		restored, err := x.client.Restore(raw)
		if err != nil {
			t.Fatal(err)
		}
		return restored
	}
	exact := encoded(1<<53 + 1)
	if !strings.Contains(string(exact), "9007199254740993") {
		t.Fatalf("fixture lost the exact GrantVersion: %s", exact)
	}
	reencoded := jsontext.Value(slices.Clone(exact))
	if err := reencoded.Format(jsontext.ReorderRawObjects(true), jsontext.Multiline(true), jsontext.EscapeForHTML(false)); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(reencoded, exact) {
		t.Fatal("re-encoding changed nothing")
	}
	for _, saved := range [][]byte{exact, reencoded} {
		restored := restore(saved)
		if restored.id != f.id || restored.grantVersion != 1<<53+1 {
			t.Fatalf("restore changed identity or grant version: %q, %d", restored.id, restored.grantVersion)
		}
	}
	if restore(encoded(1<<53)).grantVersion != 1<<53 {
		t.Fatal("rounded grant version was not preserved")
	}
}
