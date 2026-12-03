package integration_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

func TestUnusedKeysDeleted(t *testing.T) {
	for _, byUser := range []bool{false, true} {
		t.Run(map[bool]string{false: "Fail", true: "FailByUser"}[byUser], func(t *testing.T) {
			o, _, _ := testOptions(t)
			keys := &useCaseKeys{Store: o.Keys, failDelete: 1}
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
	event, err := w.Credentials().Receive(t.Context(), batch.Credentials[0], batch.Format, credential.Expectation{Dataset: is.Dataset(batch.CredentialIdentifier), Types: is.Types(), BoundKeys: refs, Issuance: credential.IssuanceSnapshot{CredentialIssuer: is.CredentialIssuer()}})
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
			o, _, _ := testOptions(t)
			keys := &useCaseKeys{Store: o.Keys}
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
	o, _, _ := testOptions(t)
	keys := &useCaseKeys{Store: o.Keys}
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
	o, f, r := testOptions(t)
	seedCredential(t, o, f, r, signedPayload{Name: "Ada"})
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
	o, _, _ := testOptions(t)
	repo := o.Repository
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	is, err := w.Issuances().Begin("https://issuer.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	event, err := w.Credentials().Receive(t.Context(), signedRaw(t, signedPayload{Name: "Ada"}), "signed", credential.Expectation{Dataset: is.Dataset(""), Issuance: credential.IssuanceSnapshot{CredentialIssuer: is.CredentialIssuer()}})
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
