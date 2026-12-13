package integration_test

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/internal/testkit"

	"github.com/trustknots/vcknots/wallet/storage/bolt"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

func testTerminalAfterRefusedBatch(t *testing.T, conflict bool, op string) {
	t.Helper()
	o, _, _ := scenario.Options(t)
	repo := &batchRepository{Repository: o.Repository}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, refs, batch := issuanceBatch(t, w, 2)
	raw, index := batch.Credentials[0], 0
	cause := wallet.ErrConflict
	if !conflict {
		index = 1
		cause = issuance.ErrBoundKey
		raw = scenario.Sign(t, scenario.Payload{Name: "C", Types: is.Types(), Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: refs[index].Public}})
	}
	foreign, err := receiveFor(t, o, is, raw, "signed", credential.Expectation{Dataset: "other", Types: is.Types(), BoundKeys: refs, Issuance: credential.IssuanceSnapshot{CredentialIssuer: is.CredentialIssuer()}})
	if err != nil {
		t.Fatal(err)
	}
	repo.listError = true
	_, err = w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if !errors.Is(err, cause) || is.State() != issuance.StateStarted {
		t.Fatalf("setup=%v,%v", err, is.State())
	}
	repo.listError = false
	reason := errors.New("give up")
	before := repo.ends
	switch op {
	case "Receive":
		events, receiveErr := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
		if !errors.Is(receiveErr, cause) || len(events.Events) != 0 {
			t.Fatalf("retry=%v,%v", events, receiveErr)
		}
	case "Complete":
		event, completeErr := w.Issuances().Complete(t.Context(), is)
		want := wallet.ErrNotFound
		if conflict {
			want = wallet.ErrConflict
		}
		if !errors.Is(completeErr, want) || event.ID != "" {
			t.Fatalf("Complete=%+v,%v", event, completeErr)
		}
	default:
		var event issuance.Failed
		if op == "FailByUser" {
			event, err = w.Issuances().FailByUser(t.Context(), is, reason)
		} else {
			event, err = w.Issuances().Fail(t.Context(), is, reason)
		}
		if err != nil || !errors.Is(event.Reason, reason) || event.ByUser != (op == "FailByUser") {
			t.Fatalf("%s=%+v,%v", op, event, err)
		}
	}
	if is.State() != issuance.StateFailed {
		t.Fatalf("%s left issuance %v", op, is.State())
	}
	if repo.ends-before != 1 {
		t.Fatalf("%s terminal snapshots=%d, want1", op, repo.ends-before)
	}
	if _, err := repo.Repository.Get(t.Context(), foreign.ID); err != nil {
		t.Fatalf("foreign record deleted: %v", err)
	}
	for n, ref := range refs {
		_, err := o.Keys.Sign(t.Context(), ref.ID, ref.Algorithm, nil)
		if n == index && err != nil || n != index && !errors.Is(err, key.ErrInvalidated) {
			t.Fatalf("K: key %d=%v, want live=%t", n, err, n == index)
		}
	}
}

func TestTerminalAfterTakenKeyKeepsLiveKey(t *testing.T) {
	for _, op := range []string{"Fail", "FailByUser", "Receive"} {
		t.Run(op, func(t *testing.T) { testTerminalAfterRefusedBatch(t, false, op) })
	}
}

func TestTerminalAfterConflictKeepsForeignRecord(t *testing.T) {
	for _, op := range []string{"Fail", "FailByUser", "Receive"} {
		t.Run(op, func(t *testing.T) { testTerminalAfterRefusedBatch(t, true, op) })
	}
}

func TestCompleteAfterRefusedBatch(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		t.Run(map[bool]string{false: "taken key", true: "foreign ID"}[conflict], func(t *testing.T) { testTerminalAfterRefusedBatch(t, conflict, "Complete") })
	}
}

func TestReceiveRetryUsesObservedCause(t *testing.T) {
	for _, succeeds := range []bool{false, true} {
		t.Run(map[bool]string{false: "unavailable", true: "stored on retry"}[succeeds], func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			repo := &batchRepository{Repository: o.Repository, outcome: wallet.ErrUnavailable, listError: true}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs, batch := issuanceBatch(t, w, 2)
			if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); !errors.Is(err, wallet.ErrUnavailable) || is.State() != issuance.StateStarted {
				t.Fatalf("unknown=%v,%v", err, is.State())
			}
			repo.listError = false
			if succeeds {
				repo.outcome = nil
			}
			events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
			if succeeds {
				if err != nil || len(events.Events) != 2 || is.State() != issuance.StateCompleted {
					t.Fatalf("retry=%v,%v,%v", events, err, is.State())
				}
				assertKeys(t, o.Keys, refs, 2)
			} else {
				if !errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, wallet.ErrConflict) || len(events.Events) != 0 || is.State() != issuance.StateStarted {
					t.Fatalf("retry cause=%v,%v,%v", events, err, is.State())
				}
				assertKeys(t, o.Keys, refs, 2)
			}
			if repo.adds != 2 {
				t.Fatalf("retry Add=%d", repo.adds)
			}
		})
	}
}

func TestFailUnknownDeleteKeepsKeys(t *testing.T) {
	o, _, _ := scenario.Options(t)
	repo := &endReplyRepository{Repository: o.Repository, lose: true}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, refs := pendingIssuance(t, o, w)
	reason := errors.New("abort")
	if _, err := w.Issuances().Fail(t.Context(), is, reason); err == nil || is.State() != issuance.StateStarted {
		t.Fatalf("unknown terminal transaction=%v,%v", err, is.State())
	}
	assertKeys(t, o.Keys, refs, 2)
	if event, err := w.Issuances().Fail(t.Context(), is, reason); !errors.Is(err, reason) || event.ID != "" || is.State() != issuance.StateFailed {
		t.Fatalf("retry Fail=%v,%v", err, is.State())
	}
	assertKeys(t, o.Keys, refs, 0)
}

func TestReceiveGrantLookupCause(t *testing.T) {
	o, _, _ := scenario.Options(t)
	cause := errors.New("grant backend")
	repo := &batchRepository{Repository: o.Repository, lookupError: cause}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, refs, batch := issuanceBatch(t, w, 1)
	if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); !errors.Is(err, cause) || !strings.Contains(err.Error(), "lookup issuance grant") {
		t.Fatalf("grant lookup=%v", err)
	}
	if repo.adds != 0 || is.State() != issuance.StateStarted {
		t.Fatalf("lookup failure Add=%d,state=%v", repo.adds, is.State())
	}
	assertKeys(t, o.Keys, refs, 1)
}

func TestFailWithoutReasonPreservesBatch(t *testing.T) {
	for _, byUser := range []bool{false, true} {
		t.Run(map[bool]string{false: "Fail", true: "FailByUser"}[byUser], func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs := pendingIssuance(t, o, w)
			if byUser {
				_, err = w.Issuances().FailByUser(t.Context(), is, nil)
			} else {
				_, err = w.Issuances().Fail(t.Context(), is, nil)
			}
			if err == nil || is.State() != issuance.StateStarted {
				t.Fatalf("nil reason=%v,%v", err, is.State())
			}
			records, err := o.Repository.List(t.Context())
			if err != nil || len(records) != 1 {
				t.Fatalf("nil reason deleted records=%v,%v", records, err)
			}
			assertKeys(t, o.Keys, refs, 2)
		})
	}
}

func TestReceiveRetryRequiresSameBatch(t *testing.T) {
	for _, change := range []string{"raw", "identifier", "count"} {
		t.Run(change, func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			repo := &batchRepository{Repository: o.Repository, outcome: wallet.ErrUnavailable, listError: true}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs, batch := issuanceBatch(t, w, 2)
			if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); !errors.Is(err, wallet.ErrUnavailable) {
				t.Fatal(err)
			}
			other := batch
			other.Credentials = append([][]byte(nil), batch.Credentials...)
			switch change {
			case "raw":
				other.Credentials[0] = scenario.Sign(t, scenario.Payload{Name: "other", Types: is.Types(), Holder: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: refs[0].Public}})
			case "identifier":
				other.CredentialIdentifier = "other"
			case "count":
				other.Credentials = other.Credentials[:1]
			}
			repo.listError = false
			repo.outcome = nil
			if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, other); err == nil || repo.adds != 1 || is.State() != issuance.StateStarted {
				t.Fatalf("changed retry=%v,Add=%d,state=%v", err, repo.adds, is.State())
			}
			assertKeys(t, o.Keys, refs, 2)
			if _, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch); err != nil || is.State() != issuance.StateCompleted {
				t.Fatalf("original retry=%v,%v", err, is.State())
			}
		})
	}
}

func TestExplicitAbortKeepsItsReason(t *testing.T) {
	o, _, _ := scenario.Options(t)
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, refs, _ := issuanceBatch(t, w, 1)
	event, err := w.Issuances().Fail(t.Context(), is, wallet.ErrUnavailable)
	if err != nil || !errors.Is(event.Reason, wallet.ErrUnavailable) || is.State() != issuance.StateFailed {
		t.Fatalf("event=%+v err=%v state=%v", event, err, is.State())
	}
	assertKeys(t, o.Keys, refs, 0)
}

func TestDefinitiveAddEndsIssuance(t *testing.T) {
	o, _, _ := scenario.Options(t)
	cause := errors.New("definitive refusal")
	repo := &batchRepository{Repository: o.Repository, outcome: cause}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, refs, batch := issuanceBatch(t, w, 1)
	_, err = w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if err != cause || errors.Is(err, wallet.ErrUnavailable) || is.State() != issuance.StateFailed { //nolint:errorlint // The original error instance must be returned unchanged.
		t.Fatalf("err=%v state=%v", err, is.State())
	}
	assertKeys(t, o.Keys, refs, 0)
}

func TestConfigurationCauseDoesNotRetry(t *testing.T) {
	o, _, _ := scenario.Options(t)
	cause := errors.Join(wallet.ErrConfig, wallet.ErrUnavailable)
	repo := &batchRepository{Repository: o.Repository, outcome: cause}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, refs, batch := issuanceBatch(t, w, 1)
	_, err = w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if !errors.Is(err, wallet.ErrConfig) || is.State() != issuance.StateFailed {
		t.Fatalf("err=%v state=%v", err, is.State())
	}
	assertKeys(t, o.Keys, refs, 0)
}

type endReplyRepository struct {
	wallet.Repository
	lose bool
}

type invalidatedHolderStore struct {
	key.AllocatingStore
	invalidated, failing string
	cause                error
}

// invalidatedHolderStore models a platform that already lost one member and
// may fail to release the allocation.
func (s *invalidatedHolderStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	if id == s.invalidated {
		return nil, key.ErrInvalidated
	}
	return s.AllocatingStore.Sign(ctx, id, alg, message)
}

func (s *invalidatedHolderStore) Release(ctx context.Context, id key.AllocationID) error {
	if s.failing != "" {
		return s.cause
	}
	return s.AllocatingStore.Release(ctx, id)
}

func TestTerminalMultipleHolderInvalidation(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "invalidated", true: "unknown then retry"}[fail], func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			keys := &invalidatedHolderStore{AllocatingStore: o.Keys, cause: errors.New("platform unavailable")}
			o.Keys = keys
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs, _ := issuanceBatch(t, w, 2)
			keys.invalidated = refs[0].ID
			if fail {
				keys.failing = refs[1].ID
			}
			reason := errors.New("issuer refused")
			_, err = w.Issuances().Fail(t.Context(), is, reason)
			if fail {
				end, ok, lookupErr := o.Repository.LookupIssuanceEnd(t.Context(), is.ID())
				if !errors.Is(err, keys.cause) || !errors.Is(err, reason) || lookupErr != nil || !ok || len(end.HolderKeys) != 2 || is.State() != issuance.StateStarted {
					t.Fatal("unknown holder deletion acknowledged required work", end, err, lookupErr)
				}
				keys.failing = ""
				_, err = w.Issuances().Fail(t.Context(), is, reason)
			}
			end, ok, lookupErr := o.Repository.LookupIssuanceEnd(t.Context(), is.ID())
			if err != nil && !errors.Is(err, reason) || lookupErr != nil || !ok || len(end.HolderKeys) != 0 || is.State() != issuance.StateFailed {
				t.Fatal("invalidated holder prevented remaining cleanup", end, err, lookupErr)
			}
			assertKeys(t, keys.AllocatingStore, refs, 0)
		})
	}
}

func (r *endReplyRepository) PutIssuanceEnd(ctx context.Context, input wallet.IssuanceEndRequest) (wallet.IssuanceEnd, error) {
	end, err := r.Repository.PutIssuanceEnd(ctx, input)
	if err == nil && r.lose {
		r.lose = false
		return wallet.IssuanceEnd{}, wallet.ErrUnavailable
	}
	return end, err
}

func TestTerminalFencesPausedReceive(t *testing.T) {
	for _, backend := range []string{"mem", "bolt"} {
		t.Run(backend, func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			if backend == "bolt" {
				b, err := bolt.Open(filepath.Join(t.TempDir(), "wallet.db"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := b.Close(); err != nil {
						t.Error(err)
					}
				})
				o.Repository = b
			}
			repo := &batchRepository{Repository: o.Repository}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs, batch := issuanceBatch(t, w, 2)
			repo.beforeAdd = func(ctx context.Context) error {
				repo.beforeAdd = nil
				stale, err := issuance.Restore(is.Record())
				if err != nil {
					return err
				}
				_, err = w.Issuances().Fail(ctx, stale, errors.New("failed while Add paused"))
				return err
			}
			result, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
			if !errors.Is(err, issuance.ErrTransition) || len(result.Events) != 0 {
				t.Fatal("stale Add resurrected issuance", result, err)
			}
			records, err := repo.Repository.List(t.Context())
			if err != nil || len(records) != 0 {
				t.Fatal("fenced records", records, err)
			}
			assertKeys(t, o.Keys, refs, 0)
		})
	}
}

func TestCompletedDecisionRefusesStaleFailure(t *testing.T) {
	for _, mode := range []string{"Fail", "FailByUser"} {
		t.Run(mode, func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			keys := &useCaseKeys{AllocatingStore: o.Keys}
			o.Keys = keys
			repo := &batchRepository{Repository: o.Repository}
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs := pendingIssuance(t, o, w)
			stale, err := issuance.Restore(is.Record())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Issuances().Complete(t.Context(), is); err != nil {
				t.Fatal(err)
			}
			before, err := repo.Repository.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			keyCalls, deleteCalls := keys.deleteCalls, repo.deletes
			reason := errors.New("stale failure")
			var failed issuance.Failed
			if mode == "Fail" {
				failed, err = w.Issuances().Fail(t.Context(), stale, reason)
			} else {
				failed, err = w.Issuances().FailByUser(t.Context(), stale, reason)
			}
			if !errors.Is(err, issuance.ErrTransition) || failed.ID != "" || keys.deleteCalls != keyCalls || repo.deletes != deleteCalls {
				t.Fatal("stale failure performed effects", failed, err)
			}
			after, err := repo.Repository.List(t.Context())
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("stale failure changed completed records", err)
			}
			assertKeys(t, o.Keys, refs, 1)
		})
	}
}

func TestUnavailableReceiveDoesNotExposeTerminal(t *testing.T) {
	o, _, _ := scenario.Options(t)
	repo := &batchRepository{Repository: o.Repository, outcome: wallet.ErrUnavailable}
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, _, batch := issuanceBatch(t, w, 1)
	repo.beforeAdd = func(ctx context.Context) error {
		repo.beforeAdd = nil
		copy, err := issuance.Restore(is.Record())
		if err != nil {
			return err
		}
		_, err = w.Issuances().Fail(ctx, copy, errors.New("concurrent failure"))
		return err
	}
	result, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
	if !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, issuance.ErrTransition) || result.Terminal != nil || result.Failed != nil || len(result.Events) != 0 || is.State() != issuance.StateStarted {
		t.Fatal("unavailable result exposed trusted terminal facts", result, err)
	}
}

func TestStoredFailureResultAfterRestore(t *testing.T) {
	for _, failure := range []issuance.EndFailure{issuance.EndFailureMissingBatch, issuance.EndFailureDifferentRecord, issuance.EndFailureObservedFailure} {
		t.Run(string(failure), func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			keys := &useCaseKeys{AllocatingStore: o.Keys, failDelete: 1}
			o.Keys = keys
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, _ := pendingIssuance(t, o, w)
			saved := is.Record()
			stored, err := o.Repository.Get(t.Context(), saved.Issued[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := o.Repository.Delete(t.Context(), saved.Issued[0].ID, stored.AddedVersion); err != nil {
				t.Fatal(err)
			}
			want := error(wallet.ErrNotFound)
			if failure == issuance.EndFailureDifferentRecord {
				stored.Dataset = "foreign"
				if _, err := o.Repository.Add(t.Context(), []credential.Record{stored}, wallet.GrantWrite{}, ""); err != nil {
					t.Fatal(err)
				}
				want = wallet.ErrConflict
			} else if failure == issuance.EndFailureObservedFailure {
				want = issuance.ErrTransition
			}
			end, err := o.Repository.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: saved, Mode: issuance.EndModeReconcile, HasCause: failure == issuance.EndFailureObservedFailure})
			if err != nil || end.Failure != failure || len(end.HolderKeys) == 0 {
				t.Fatalf("pending decision: %+v, %v", end, err)
			}
			result, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, wallet.Batch{})
			if !errors.Is(err, wallet.ErrUnavailable) || result.Terminal != nil || result.Failed != nil || len(result.Events) != 0 || !reflect.DeepEqual(saved, is.Record()) {
				t.Fatalf("unknown cleanup: %+v, %v", result, err)
			}
			is, err = issuance.Restore(saved)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				result, err = w.Issuances().ReceiveIssuedBatch(t.Context(), is, wallet.Batch{})
				if !errors.Is(err, want) || errors.Is(err, wallet.ErrUnavailable) || result.Terminal == nil || result.Terminal.NewDecision || result.Terminal.Failure != failure || len(result.Terminal.HolderKeys)+len(result.Terminal.GrantKeys) != 0 || result.Failed != nil || len(result.Events) != 0 || is.State() != issuance.StateFailed {
					t.Fatalf("observed failure: %+v, %v", result, err)
				}
			}
			if keys.deleteCalls != 1+len(end.HolderKeys) {
				t.Fatalf("clean observation repeated key deletion: %d", keys.deleteCalls)
			}
		})
	}
}

func TestMaintenanceTerminalRefusalsKeepHeldKeys(t *testing.T) {
	for _, operation := range []string{"lookup", "commit"} {
		t.Run(operation, func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			path := filepath.Join(t.TempDir(), "store.db")
			repo, err := bolt.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := repo.Close(); err != nil {
					t.Error(err)
				}
			}()
			o.Repository = repo
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs := pendingIssuance(t, o, w)
			saved := is.Record()
			stored, err := repo.Get(t.Context(), saved.Issued[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			restore := corruptBoltBytes(t, path, []byte(`"Raw":"`+base64.StdEncoding.EncodeToString(stored.Raw)), func() bool {
				_, err := repo.Get(t.Context(), saved.Issued[0].ID)
				return errors.Is(err, credential.ErrSchema)
			})
			defer restore()
			if operation == "lookup" {
				result, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, wallet.Batch{})
				if !errors.Is(err, credential.ErrSchema) || result.Terminal != nil || result.Failed != nil || len(result.Events) != 0 || !reflect.DeepEqual(saved, is.Record()) {
					t.Fatal(result, err)
				}
			} else {
				failed, err := w.Issuances().Fail(t.Context(), is, errors.New("synthetic abort"))
				if !errors.Is(err, credential.ErrSchema) || failed.ID != "" || !reflect.DeepEqual(saved, is.Record()) {
					t.Fatal(failed, err)
				}
			}
			assertKeys(t, o.Keys, refs, len(refs))
		})
	}
}

type corruptAfterTerminalDelete struct {
	key.AllocatingStore
	t        *testing.T
	path     string
	needle   []byte
	restore  func()
	detected func() bool
}

func (s *corruptAfterTerminalDelete) Delete(ctx context.Context, ids ...string) error {
	return s.after(s.AllocatingStore.Delete(ctx, ids...))
}

func (s *corruptAfterTerminalDelete) Release(ctx context.Context, id key.AllocationID) error {
	return s.after(s.AllocatingStore.Release(ctx, id))
}

func (s *corruptAfterTerminalDelete) Retire(ctx context.Context, id key.AllocationID, keyID string) error {
	return s.after(s.AllocatingStore.Retire(ctx, id, keyID))
}

func (s *corruptAfterTerminalDelete) after(err error) error {
	if err == nil && s.restore == nil {
		s.restore = corruptBoltBytes(s.t, s.path, s.needle, s.detected)
	}
	return err
}

func TestMaintenanceTerminalAckAfterExternalDelete(t *testing.T) {
	o, _, _ := scenario.Options(t)
	path := filepath.Join(t.TempDir(), "store.db")
	repo, err := bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := repo.Close(); err != nil {
			t.Error(err)
		}
	}()
	o.Repository = repo
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, refs := pendingIssuance(t, o, w)
	// Fail removes this issuance; a separate healthy payload remains for the ack failure.
	f := testkit.RequireType[*scenario.SignedFormat](t, o.Formats[0])
	r := testkit.RequireType[*scenario.IssuerResolver](t, o.KeyResolvers[0])
	other := scenario.SeedCredential(t, o, f, r, scenario.Payload{Name: "unrelated"})
	stored, err := repo.Get(t.Context(), other.ID())
	if err != nil {
		t.Fatal(err)
	}
	keys := &corruptAfterTerminalDelete{detected: func() bool { _, err := repo.Get(t.Context(), other.ID()); return errors.Is(err, credential.ErrSchema) }, AllocatingStore: o.Keys, t: t, path: path, needle: []byte(`"Raw":"` + base64.StdEncoding.EncodeToString(stored.Raw))}
	o.Keys = keys
	w, err = wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	failed, err := w.Issuances().Fail(t.Context(), is, errors.New("synthetic abort"))
	if !errors.Is(err, credential.ErrSchema) || failed.ID != "" || is.State() != issuance.StateStarted || keys.restore == nil {
		t.Fatal(failed, err)
	}
	assertKeys(t, keys.AllocatingStore, refs, 0)
	keys.restore()
	end, ok, err := repo.LookupIssuanceEnd(t.Context(), is.ID())
	if err != nil || !ok || len(end.HolderKeys) == 0 {
		t.Fatal("failed ack was not retryable", end, ok, err)
	}
	keys.needle = nil // Already injected and restored; retry must only acknowledge idempotent deletion.
	if _, err := w.Issuances().Fail(t.Context(), is, errors.New("retry abort")); errors.Is(err, credential.ErrSchema) || is.State() != issuance.StateFailed {
		t.Fatal(err, is.State())
	}
	if end, _, err := repo.LookupIssuanceEnd(t.Context(), is.ID()); err != nil || len(end.HolderKeys) != 0 {
		t.Fatal(end, err)
	}
}
