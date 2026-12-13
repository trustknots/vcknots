package integration_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

type keyStoreWithSignHook struct {
	key.AllocatingStore
	beforeSign func(context.Context) error
}

func (s keyStoreWithSignHook) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	if err := s.beforeSign(ctx); err != nil {
		return nil, err
	}
	return s.AllocatingStore.Sign(ctx, id, alg, message)
}

type holderProofKeyStore struct {
	key.AllocatingStore
	sign func(context.Context, string, key.Algorithm, []byte) ([]byte, error)
}

func (s holderProofKeyStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	return s.sign(ctx, id, alg, message)
}

func TestHolderProofChecksBoundKeySignature(t *testing.T) {
	o, _, _ := scenario.Options(t)
	rawKeys := o.Keys
	sign := rawKeys.Sign
	o.Keys = holderProofKeyStore{AllocatingStore: rawKeys, sign: func(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
		return sign(ctx, id, alg, message)
	}}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, refs, _ := issuanceBatch(t, w, 2)
	ctx := t.Context()
	message := []byte("holder proof")
	signature, err := w.Issuances().SignHolderProof(ctx, is, refs[0].ID, message)
	if err != nil {
		t.Fatal(err)
	}
	if err := refs[0].VerifySignature(message, signature); err != nil {
		t.Fatal(err)
	}

	otherSignature, err := rawKeys.Sign(ctx, refs[1].ID, refs[1].Algorithm, message)
	if err != nil {
		t.Fatal(err)
	}
	sign = func(context.Context, string, key.Algorithm, []byte) ([]byte, error) {
		return otherSignature, nil
	}
	if signature, err := w.Issuances().SignHolderProof(ctx, is, refs[0].ID, message); signature != nil || err == nil {
		t.Fatalf("wrong-key signature returned %d bytes, err = %v", len(signature), err)
	}

	cause := fmt.Errorf("signing refused: %w", key.ErrCancelled)
	sign = func(context.Context, string, key.Algorithm, []byte) ([]byte, error) {
		return nil, cause
	}
	if signature, err := w.Issuances().SignHolderProof(ctx, is, refs[0].ID, message); signature != nil || !errors.Is(err, cause) {
		t.Fatalf("failed signing returned %d bytes, err = %v", len(signature), err)
	}
}

func TestHolderProofSigningDefersTerminalKeyCleanup(t *testing.T) {
	o, _, _ := scenario.Options(t)
	rawKeys := o.Keys
	var w *wallet.Wallet
	var refusal *issuance.Issuance
	reason := errors.New("issuer refused")
	o.Keys = keyStoreWithSignHook{AllocatingStore: rawKeys, beforeSign: func(ctx context.Context) error {
		_, err := w.Issuances().Fail(ctx, refusal, reason)
		if err == nil {
			return errors.New("terminal cleanup deleted a key during holder proof signing")
		}
		if !errors.Is(err, wallet.ErrConflict) {
			return fmt.Errorf("cleanup should wait for the holder proof: %w", err)
		}
		return nil
	}}
	var err error
	w, err = wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	current, refs, _ := issuanceBatch(t, w, 1)
	refusal, err = issuance.Restore(current.Record())
	if err != nil {
		t.Fatal(err)
	}
	ref := refs[0]
	ctx := t.Context()
	if _, err := w.Issuances().SignHolderProof(ctx, current, ref.ID, []byte("holder proof")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Issuances().Fail(ctx, refusal, reason); !errors.Is(err, reason) || refusal.State() != issuance.StateFailed {
		t.Fatalf("retry did not finish cleanup: %v, state %v", err, refusal.State())
	}
	if _, err := rawKeys.Sign(ctx, ref.ID, ref.Algorithm, []byte("retirement probe")); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("key remains usable after cleanup: %v", err)
	}
}

func TestUnusedKeysDeleted(t *testing.T) {
	for _, byUser := range []bool{false, true} {
		t.Run(map[bool]string{false: "Fail", true: "FailByUser"}[byUser], func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			keys := &useCaseKeys{AllocatingStore: o.Keys, failDelete: 1}
			o.Keys = keys
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs, _ := issuanceBatch(t, w, 2)
			reason := errors.New("issuer refused")
			call := func() (issuance.Failed, error) {
				if byUser {
					return w.Issuances().FailByUser(t.Context(), is, reason)
				}
				return w.Issuances().Fail(t.Context(), is, reason)
			}
			if event, err := call(); !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, reason) || event.ID != "" || is.State() != issuance.StateStarted {
				t.Fatalf("failed cleanup = %v,%v", err, is.State())
			}
			reason = errors.New("current retry reason")
			event, err := call()
			if !errors.Is(err, reason) || event.ID != "" || is.State() != issuance.StateFailed {
				t.Fatalf("Fail = %+v,%v,%v", event, err, is.State())
			}
			assertKeys(t, o.Keys, refs, 0)
			// Nothing adopted the batch, so its terminal decision aborted and released it whole.
			if len(keys.retired) != 0 || keys.releases != 1 {
				t.Fatalf("unadopted batch retired %v and released %d times", keys.retired, keys.releases)
			}
			calls := keys.deleteCalls
			if event, err := call(); !errors.Is(err, issuance.ErrTransition) || event.ID != "" || keys.deleteCalls != calls {
				t.Fatalf("clean terminal retry = %+v,%v; Delete=%d", event, err, keys.deleteCalls)
			}
		})
	}
}

func pendingIssuance(t *testing.T, o wallet.Options, w *wallet.Wallet) (*issuance.Issuance, []key.Ref) {
	t.Helper()
	is, refs, batch := issuanceBatch(t, w, 2)
	batch.Credentials = batch.Credentials[:1]
	event, err := receiveFor(t, o, is, batch.Credentials[0], batch.Format, credential.Expectation{Dataset: is.Dataset(batch.CredentialIdentifier), Types: is.Types(), BoundKeys: refs, Issuance: credential.IssuanceSnapshot{CredentialIssuer: is.CredentialIssuer()}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := w.Credentials().Get(t.Context(), event.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := is.Add(batch.CredentialIdentifier, []credential.Credential{c}); err != nil {
		t.Fatal(err)
	}
	return is, refs
}

func TestCompleteAndFailRetry(t *testing.T) {
	for _, op := range []string{"Complete", "Fail", "FailByUser"} {
		t.Run(op, func(t *testing.T) {
			o, _, _ := scenario.Options(t)
			keys := &useCaseKeys{AllocatingStore: o.Keys}
			o.Keys = keys
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, refs := pendingIssuance(t, o, w)
			keys.failDelete = 1
			call := func() error {
				switch op {
				case "Complete":
					event, err := w.Issuances().Complete(t.Context(), is)
					if event.ID != "" {
						t.Fatalf("pending completion replayed event: %+v", event)
					}
					return err
				case "Fail":
					_, err := w.Issuances().Fail(t.Context(), is, errors.New("failed"))
					return err
				default:
					_, err := w.Issuances().FailByUser(t.Context(), is, errors.New("user"))
					return err
				}
			}
			if err := call(); !errors.Is(err, wallet.ErrUnavailable) || is.State() != issuance.StateStarted {
				t.Fatalf("cleanup failure = %v,%v", err, is.State())
			}
			if err := call(); op == "Complete" && err != nil || op != "Complete" && (err == nil || errors.Is(err, wallet.ErrUnavailable)) {
				t.Fatal(err)
			}
			live := 0
			state := issuance.StateFailed
			if op == "Complete" {
				live = 1
				state = issuance.StateCompleted
			}
			if is.State() != state {
				t.Fatalf("state = %v", is.State())
			}
			assertKeys(t, o.Keys, refs, live)
			// The stored credential adopted the batch: only its unused member retires.
			if op == "Complete" && (!slices.Equal(keys.retired, []string{refs[1].ID}) || keys.releases != 0) {
				t.Fatalf("partial adoption retired %v and released %d times", keys.retired, keys.releases)
			}
			records, err := o.Repository.List(t.Context())
			if err != nil || len(records) != live {
				t.Fatalf("stored = %d,%v", len(records), err)
			}
			calls := keys.deleteCalls
			if err := call(); !errors.Is(err, issuance.ErrTransition) || keys.deleteCalls != calls {
				t.Fatalf("clean retry=%v; Delete=%d", err, keys.deleteCalls)
			}
		})
	}
}

func TestBindKeysBeforeDeferral(t *testing.T) {
	o, _, _ := scenario.Options(t)
	keys := &useCaseKeys{AllocatingStore: o.Keys}
	o.Keys = keys
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, err := w.Issuances().Begin("https://issuer.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Issuances().Defer(is, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Issuances().BindKeys(t.Context(), is, key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseCredentialBinding}); !errors.Is(err, issuance.ErrTransition) || keys.generates != 0 {
		t.Fatalf("deferred BindKeys = %v,Generate=%d", err, keys.generates)
	}
}

type cancellingRepository struct {
	wallet.Repository
	cancel context.CancelFunc
}

func (r cancellingRepository) List(ctx context.Context) ([]credential.Record, error) {
	records, err := r.Repository.List(ctx)
	r.cancel()
	return records, err
}

func TestCredentialsListCancellation(t *testing.T) {
	o, f, r := scenario.Options(t)
	scenario.SeedCredential(t, o, f, r, scenario.Payload{Name: "Ada"})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	o.Repository = cancellingRepository{Repository: o.Repository, cancel: cancel}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Credentials().List(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled List = %v", err)
	}
}

func TestFailKeepsReimportedInstance(t *testing.T) {
	o, _, _ := scenario.Options(t)
	repo := o.Repository
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, err := w.Issuances().Begin("https://issuer.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	event, err := w.Credentials().Receive(t.Context(), scenario.Sign(t, scenario.Payload{Name: "Ada"}), "signed", credential.Expectation{Dataset: is.Dataset(""), Issuance: credential.IssuanceSnapshot{CredentialIssuer: is.CredentialIssuer()}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := w.Credentials().Get(t.Context(), event.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := is.Add("", []credential.Credential{c}); err != nil {
		t.Fatal(err)
	}
	stale, err := issuance.Restore(is.Record())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Issuances().Complete(t.Context(), is); err != nil {
		t.Fatal(err)
	}
	stored, err := repo.Get(t.Context(), event.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Delete(t.Context(), event.ID, stored.AddedVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Add(t.Context(), []credential.Record{stored}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Issuances().Fail(t.Context(), stale, errors.New("failed")); !errors.Is(err, issuance.ErrTransition) {
		t.Fatalf("Fail reimport = %v", err)
	}
	if _, err := repo.Get(t.Context(), event.ID); err != nil {
		t.Fatalf("Fail deleted reimported instance: %v", err)
	}
}
