package oid4vci

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

type deferredFixture struct {
	*issuanceFixture
	now        time.Time
	polls      int
	pending    int
	credential []byte
}

func TestDeferredLocalFailureKeepsPollableTransaction(t *testing.T) {
	d := newDeferredFixture(t)
	f := d.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.now = f.NextAttemptAt()
	d.client.http.Timeout = 0
	if err := f.RequestDeferredCredential(context.Background()); !errors.Is(err, wallet.ErrConfig) || f.issuance.State() != issuance.StateDeferred || d.polls != 0 {
		t.Fatalf("local failure: %v state=%v requests=%d", err, f.issuance.State(), d.polls)
	}
	d.client.http.Timeout = time.Second
	if err := f.RequestDeferredCredential(t.Context()); err != nil || d.stored() != 1 {
		t.Fatalf("local retry: %v stored=%d", err, d.stored())
	}
}

func TestDeferredCancellationCanRetry(t *testing.T) {
	d := newDeferredFixture(t)
	d.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	d.token["token_type"] = "DPoP"
	f := d.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.now = f.NextAttemptAt()
	store := &lockedCapabilitiesStore{Store: d.keys.Store, signErr: key.ErrCancelled}
	d.useGrantKeyStore(store)
	if err := f.RequestDeferredCredential(t.Context()); !errors.Is(err, key.ErrCancelled) || f.issuance.State() != issuance.StateDeferred || f.stage != authorized || d.polls != 0 {
		t.Fatalf("deferred cancellation: %v state=%v stage=%v polls=%d", err, f.issuance.State(), f.stage, d.polls)
	}
	store.signErr = nil
	if err := f.RequestDeferredCredential(t.Context()); err != nil || d.stored() != 1 || d.polls != 1 {
		t.Fatalf("deferred retry: %v stored=%d polls=%d", err, d.stored(), d.polls)
	}
}

func TestDeferredUnknownOutcomeCannotResend(t *testing.T) {
	d := newDeferredFixture(t)
	f := d.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.now = f.NextAttemptAt()
	d.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/deferred" {
			d.polls++
			panic(http.ErrAbortHandler)
		}
		d.serve(w, r)
	})
	if err := f.RequestDeferredCredential(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || f.stage != outcomeUnknown {
		t.Fatalf("lost response: %v stage=%v", err, f.stage)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	f, err = d.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RequestDeferredCredential(t.Context()); !errors.Is(err, ErrState) || d.polls != 1 || d.stored() != 0 {
		t.Fatalf("unknown resend: %v requests=%d stored=%d", err, d.polls, d.stored())
	}
}

func TestDeferredStorageRetryDoesNotPollAgain(t *testing.T) {
	d := newDeferredFixture(t)
	d.walletOptions.Repository = &retryAddRepository{Repository: d.repo, fail: true}
	w, err := wallet.New(d.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	d.client.issuances = w.Issuances()
	f := d.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.now = f.NextAttemptAt()
	if err := f.RequestDeferredCredential(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || f.stage != authorized || d.stored() != 0 {
		t.Fatalf("store outage: %v stage=%v stored=%d", err, f.stage, d.stored())
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	f, err = d.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RequestCredentials(t.Context()); err != nil || d.polls != 1 || d.credentialCalls != 1 || d.stored() != 1 {
		t.Fatalf("store retry: %v polls=%d requests=%d stored=%d", err, d.polls, d.credentialCalls, d.stored())
	}
}

func newDeferredFixture(t *testing.T) *deferredFixture {
	t.Helper()
	d := &deferredFixture{issuanceFixture: newIssuanceFixture(t), now: fixture.Now}
	d.metadata["deferred_credential_endpoint"] = d.server.URL + "/deferred"
	d.walletOptions.Now = func() time.Time { return d.now }
	w, err := wallet.New(d.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	d.client.issuances = w.Issuances()
	d.client.options.Now = d.walletOptions.Now
	d.server.Config.Handler = http.HandlerFunc(d.serve)
	return d
}

func (d *deferredFixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/credential":
		recorder := httptest.NewRecorder()
		d.issuanceFixture.serve(recorder, r)
		d.credential = recorder.Body.Bytes()
		w.WriteHeader(http.StatusAccepted)
		d.write(w, map[string]any{"transaction_id": "transaction", "interval": 10})
	case "/deferred":
		d.polls++
		if r.Header.Get("Authorization") != fixture.As[string](d.token["token_type"])+" secret" {
			d.t.Errorf("deferred Authorization = %q", r.Header.Get("Authorization"))
		}
		d.verifyDPoP(r, true)
		var body map[string]any
		if err := json.UnmarshalRead(r.Body, &body); err != nil || body["transaction_id"] != "transaction" || len(body) > 2 {
			d.t.Errorf("deferred request = %v, %v", body, err)
		}
		if d.polls <= d.pending {
			w.WriteHeader(http.StatusAccepted)
			d.write(w, map[string]any{"transaction_id": "transaction", "interval": 20})
		} else if _, err := w.Write(d.credential); err != nil {
			d.t.Error(err)
		}
	default:
		d.issuanceFixture.serve(w, r)
	}
}

func TestDeferredCheckpointResume(t *testing.T) {
	d := newDeferredFixture(t)
	d.pending = 1
	f := d.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil || f.issuance.State() != issuance.StateDeferred || f.transactionID != "transaction" || d.stored() != 0 {
		t.Fatalf("defer: %v, state=%v transaction=%q stored=%d", err, f.issuance.State(), f.transactionID, d.stored())
	}
	for attempt, interval := range []time.Duration{10 * time.Second, 20 * time.Second} {
		at := d.now.Add(interval)
		if !f.NextAttemptAt().Equal(at) {
			t.Fatalf("next = %v, want %v", f.NextAttemptAt(), at)
		}
		raw, err := f.Checkpoint()
		if err != nil {
			t.Fatal(err)
		}
		f, err = d.client.Restore(raw)
		if err != nil {
			t.Fatal(err)
		}
		d.now = at.Add(-time.Nanosecond)
		if err := f.RequestDeferredCredential(t.Context()); !errors.Is(err, issuance.ErrTooEarly) || d.polls != attempt || f.issuance.State() != issuance.StateDeferred {
			t.Fatalf("early poll: %v, requests=%d state=%v", err, d.polls, f.issuance.State())
		}
		d.now = at
		if err := f.RequestDeferredCredential(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if d.stored() != 1 || d.credentialCalls != 1 || len(d.keys.specs) != 1 || f.transactionID != "" || f.stage != ended {
		t.Fatalf("stored=%d issued=%d key calls=%d transaction=%q stage=%v", d.stored(), d.credentialCalls, len(d.keys.specs), f.transactionID, f.stage)
	}
	if err := f.RequestDeferredCredential(t.Context()); !errors.Is(err, ErrState) || d.polls != 2 {
		t.Fatalf("terminal resend: %v, requests=%d", err, d.polls)
	}
}

func TestDeferredResponseRefusals(t *testing.T) {
	for _, response := range []map[string]any{
		{"transaction_id": "other", "interval": 10},
		{"transaction_id": "", "interval": 10},
		{"transaction_id": "transaction"},
		{"transaction_id": "transaction", "interval": 0},
		{"transaction_id": "transaction", "interval": int64(1 << 62)},
		{"transaction_id": "transaction", "interval": 10, "credentials": []any{}},
		{"transaction_id": "transaction", "interval": 10, "credentials": nil},
		{"transaction_id": nil, "credentials": []any{}},
		{"transaction_id": "transaction", "interval": nil},
	} {
		t.Run("invalid", func(t *testing.T) {
			d := newDeferredFixture(t)
			f := d.authorized()
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			d.now = f.NextAttemptAt()
			interceptAttestationRequests(d.issuanceFixture, func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/deferred" {
					return false
				}
				w.WriteHeader(http.StatusAccepted)
				d.write(w, response)
				return true
			})
			if err := f.RequestDeferredCredential(t.Context()); !errors.Is(err, ErrMalformed) || d.stored() != 0 || f.issuance.State() != issuance.StateFailed {
				t.Fatalf("invalid deferred response: %v stored=%d state=%v", err, d.stored(), f.issuance.State())
			}
		})
	}
}

func TestDeferredCompletionRetriesDPoPCleanup(t *testing.T) {
	d := newDeferredFixture(t)
	d.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	d.token["token_type"] = "DPoP"
	f := d.authorized()
	ref := *f.dpop
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.now = f.NextAttemptAt()
	store := &privateStore{Store: d.keys, deleteErr: key.ErrCancelled}
	d.useGrantKeyStore(store)
	if err := f.RequestDeferredCredential(t.Context()); !errors.Is(err, key.ErrCancelled) || d.stored() != 1 {
		t.Fatalf("deferred completion: stored=%d err=%v", d.stored(), err)
	}
	f = restoreTerminalFlow(t, f)
	store.deleteErr = nil
	if err := f.RequestDeferredCredential(t.Context()); err != nil || d.polls != 1 {
		t.Fatalf("cleanup retried deferred request: polls=%d err=%v", d.polls, err)
	}
	if _, err := d.keys.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("retired")); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("retired key: %v", err)
	}
}
