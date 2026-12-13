package oid4vci

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// effects counts what an admitted Flow does outside its process: requests
// sent, signatures made and keys allocated.
type effects struct {
	mu                        sync.Mutex
	requests, signs, allocate int
}

func (e *effects) count(n *int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	*n++
}

func (e *effects) snapshot() [3]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return [3]int{e.requests, e.signs, e.allocate}
}

type countingTransport struct {
	http.RoundTripper
	effects *effects
}

func (c countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.effects.count(&c.effects.requests)
	return c.RoundTripper.RoundTrip(r)
}

type countingKeys struct {
	key.AllocatingStore
	effects *effects
	// onAlgorithms runs when the Wallet reads the holder algorithms, which
	// it does after beginning a child and before binding its keys.
	onAlgorithms *func()
}

func (c countingKeys) Algorithms(ctx context.Context) ([]key.Algorithm, error) {
	if f := *c.onAlgorithms; f != nil {
		f()
	}
	return c.AllocatingStore.Algorithms(ctx)
}

func (c countingKeys) Sign(ctx context.Context, id string, algorithm key.Algorithm, data []byte) ([]byte, error) {
	c.effects.count(&c.effects.signs)
	return c.AllocatingStore.Sign(ctx, id, algorithm, data)
}

func (c countingKeys) Allocate(ctx context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	c.effects.count(&c.effects.allocate)
	return c.AllocatingStore.Allocate(ctx, id, spec)
}

func (c countingKeys) Generate(ctx context.Context, spec key.Spec) ([]key.Ref, error) {
	c.effects.count(&c.effects.allocate)
	return c.AllocatingStore.Generate(ctx, spec)
}

type admissionClock struct {
	mu  sync.Mutex
	now time.Time
	// onRead, when set, runs before each read with the reads so far.
	onRead func(reads int)
	reads  int
}

func (c *admissionClock) Now() time.Time {
	c.mu.Lock()
	onRead := c.onRead
	c.reads++
	reads := c.reads
	c.mu.Unlock()
	if onRead != nil {
		onRead(reads)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *admissionClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

type admittedFixture struct {
	*issuanceFixture
	wallet    *wallet.Wallet
	clock     *admissionClock
	effects   *effects
	admission storage.Admission
	// atExpiry is the effect count when the clock reached the deadline.
	atExpiry     *[3]int
	onAlgorithms func()
	// deferred is the issuer of a fixture whose credentials are deferred.
	deferred *deferredFixture
}

// newAdmittedFixture rebuilds the issuance fixture on a Repository that
// decides admissions and allocates one initial admission.
func newAdmittedFixture(t *testing.T, prepare ...func(*admittedFixture)) *admittedFixture {
	t.Helper()
	x := newIssuanceFixture(t)
	// The Repository and the Wallet start at the same instant, so a deferred
	// poll's next attempt reads the same on both clocks.
	epoch := fixture.Now.UTC().Round(0)
	clock := &admissionClock{now: epoch}
	counts := &effects{}
	admitted := &admittedFixture{issuanceFixture: x, clock: clock, effects: counts}
	x.repo = mem.New(mem.WithClock(clock.Now))
	x.keys.AllocatingStore = countingKeys{AllocatingStore: x.keys.AllocatingStore, effects: counts, onAlgorithms: &admitted.onAlgorithms}
	x.walletOptions.Repository = x.repo
	x.walletOptions.AdmissionLifetime = 2 * time.Hour
	for _, p := range prepare {
		p(admitted)
	}
	w, err := wallet.New(x.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	hc := x.server.Client()
	hc.Timeout = time.Second
	hc.Transport = countingTransport{RoundTripper: hc.Transport, effects: counts}
	now := x.walletOptions.Now
	x.client, err = New(w, Options{HTTPClient: hc, Keys: x.keys, Now: now, RedirectURI: "https://wallet.example/callback"})
	if err != nil {
		t.Fatal(err)
	}
	repo, ok := x.repo.(wallet.AdmissionRepository)
	if !ok {
		t.Fatal("mem does not decide admissions")
	}
	namespace, err := repo.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	created, err := w.Issuances().AllocateAdmission(t.Context(), wallet.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), NotAfter: epoch.Add(time.Hour), Kind: storage.AdmissionInitial})
	if err != nil {
		t.Fatal(err)
	}
	admitted.wallet, admitted.admission = w, created.Admission
	return admitted
}

func (x *admittedFixture) offerURL() string {
	offer := fmt.Sprintf(`{"credential_issuer":%q,"credential_configuration_ids":["degree"],"grants":{%q:{"pre-authorized_code":"one-use"}}}`, x.server.URL, preAuthorizedCode)
	return "openid-credential-offer://?credential_offer=" + url.QueryEscape(offer)
}

func (x *admittedFixture) receiveAdmitted() *Flow {
	x.t.Helper()
	f, err := x.client.ReceiveOfferAdmitted(x.t.Context(), x.offerURL(), x.admission.Ref)
	if err != nil {
		x.t.Fatal(err)
	}
	return f
}

// expire moves the Repository clock to the deadline, so the next check
// commits the expiry, and remembers the effects made until then.
func (x *admittedFixture) expire() {
	counted := x.effects.snapshot()
	x.atExpiry = &counted
	x.clock.Set(x.admission.Deadline)
}

// expireAfter serves each request and expires the admission once a request
// to path was answered.
func (x *admittedFixture) expireAfter(path string) {
	x.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		x.serve(w, r)
		if r.URL.Path == path && x.atExpiry == nil {
			x.expire()
		}
	})
}

func (x *admittedFixture) authorizedAdmitted() *Flow {
	x.t.Helper()
	f := x.receiveAdmitted()
	if err := f.RequestToken(x.t.Context(), ""); err != nil {
		x.t.Fatal(err)
	}
	return f
}

// An admitted Flow issues through its admission: the child begins under it,
// the batch carries it and the Add leaves its receipt.
func TestAdmittedFlowIssuesUnderItsAdmission(t *testing.T) {
	x := newAdmittedFixture(t)
	f := x.receiveAdmitted()
	if admitted, ok := f.Admission(); !ok || admitted.Ref != x.admission.Ref || !admitted.Deadline.Equal(x.admission.Deadline) {
		t.Fatalf("Flow admission = %+v, %t", admitted, ok)
	}
	if err := f.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	child, ok := f.issuance.Admission()
	if !ok || child.Ref != x.admission.Ref || f.issuance.State() != issuance.StateCompleted {
		t.Fatalf("child admission = %+v, %t, state %v", child, ok, f.issuance.State())
	}
	receipt, ok, err := x.wallet.Issuances().LookupAddReceipt(t.Context(), x.admission.Ref, f.issuance.ID())
	if err != nil || !ok || len(receipt.Credentials) != x.stored() {
		t.Fatalf("receipt = %+v, %t, %v; stored %d", receipt, ok, err, x.stored())
	}
	raw, err := f.Checkpoint()
	if err != nil || !bytes.Contains(raw, []byte(`"version":"1.0.0"`)) {
		t.Fatalf("Checkpoint of an admitted Flow = %s, %v", raw, err)
	}
}

// After the deadline no step of an admitted Flow sends, signs or allocates,
// a retry the issuer asked for included. Each case expires the admission
// right before the effect it names.
func TestAdmittedFlowMakesNoEffectAfterTheDeadline(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(*admittedFixture)
		run   func(*admittedFixture) error
	}{
		{name: "offer metadata", run: func(x *admittedFixture) error {
			x.expire()
			_, err := x.client.ReceiveOfferAdmitted(x.t.Context(), x.offerURL(), x.admission.Ref)
			return err
		}},
		{name: "authorization server metadata", run: func(x *admittedFixture) error {
			x.expireAfter("/.well-known/openid-credential-issuer")
			_, err := x.client.ReceiveOfferAdmitted(x.t.Context(), x.offerURL(), x.admission.Ref)
			return err
		}},
		{name: "token", run: func(x *admittedFixture) error {
			f := x.receiveAdmitted()
			x.expire()
			return f.RequestToken(x.t.Context(), "")
		}},
		{name: "DPoP key", setup: func(x *admittedFixture) {
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"] = "DPoP"
		}, run: func(x *admittedFixture) error {
			f := x.receiveAdmitted()
			x.expire()
			return f.RequestToken(x.t.Context(), "")
		}},
		{name: "authorization URL", setup: func(x *admittedFixture) {
			x.authorization["authorization_endpoint"] = x.server.URL + "/authorize"
			x.authorization["grant_types_supported"] = []string{authorizationCode}
		}, run: func(x *admittedFixture) error {
			offer := fmt.Sprintf(`{"credential_issuer":%q,"credential_configuration_ids":["degree"],"grants":{%q:{}}}`, x.server.URL, authorizationCode)
			f, err := x.client.ReceiveOfferAdmitted(x.t.Context(), "openid-credential-offer://?credential_offer="+url.QueryEscape(offer), x.admission.Ref)
			if err != nil {
				return err
			}
			x.expire()
			_, err = f.BeginAuthorization(x.t.Context())
			return err
		}},
		{name: "holder keys", run: func(x *admittedFixture) error {
			f := x.authorizedAdmitted()
			x.expire()
			return f.RequestCredentials(x.t.Context())
		}},
		{name: "holder keys of a begun child", run: func(x *admittedFixture) error {
			f := x.authorizedAdmitted()
			x.onAlgorithms = func() {
				if x.atExpiry == nil {
					x.expire()
				}
			}
			return f.RequestCredentials(x.t.Context())
		}},
		{name: "proof after the nonce", run: func(x *admittedFixture) error {
			f := x.authorizedAdmitted()
			x.expireAfter("/nonce")
			return f.RequestCredentials(x.t.Context())
		}},
		{name: "invalid_nonce retry", setup: func(x *admittedFixture) { x.invalidNonces = 1 }, run: func(x *admittedFixture) error {
			f := x.authorizedAdmitted()
			x.expireAfter("/credential")
			return f.RequestCredentials(x.t.Context())
		}},
		{name: "DPoP nonce retry", setup: func(x *admittedFixture) {
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"] = "DPoP"
			x.credentialNonce = true
		}, run: func(x *admittedFixture) error {
			f := x.authorizedAdmitted()
			x.expireAfter("/credential")
			return f.RequestCredentials(x.t.Context())
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newAdmittedFixture(t)
			if c.setup != nil {
				c.setup(x)
			}
			if err := c.run(x); !errors.Is(err, storage.ErrAdmissionExpired) {
				t.Fatalf("step after the deadline = %v", err)
			}
			if x.atExpiry == nil {
				t.Fatal("the case never reached the deadline")
			}
			if got := x.effects.snapshot(); got != *x.atExpiry {
				t.Fatalf("effects after the deadline: requests/signs/allocations %v, at the deadline %v", got, *x.atExpiry)
			}
			if x.stored() != 0 {
				t.Fatalf("stored %d credentials after the deadline", x.stored())
			}
		})
	}
}

// An initial admission is required: a refresh admission or a Wallet without
// the capability does not start an admitted Flow, and nothing is fetched.
func TestAdmittedFlowNeedsAnInitialAdmission(t *testing.T) {
	x := newAdmittedFixture(t)
	other := x.admission.Ref
	other.ID = issuance.AdmissionID(9)
	if _, err := x.client.ReceiveOfferAdmitted(t.Context(), x.offerURL(), other); !errors.Is(err, storage.ErrAdmissionClosed) {
		t.Fatalf("unknown admission = %v", err)
	}
	plain := newIssuanceFixture(t)
	replaceIssuances(plain.client, grantKeyStoreOverride{plain.client.issuances, plain.keys})
	if _, err := plain.client.ReceiveOfferAdmitted(t.Context(), x.offerURL(), x.admission.Ref); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("operations without admissions = %v", err)
	}
	if got := x.effects.snapshot(); got != [3]int{} {
		t.Fatalf("refused starts made effects: %v", got)
	}
}

// targetLog records the target claims an admitted Flow is granted and the
// answers it binds, over the Wallet's own operations.
type targetLog struct {
	wallet.Issuances
	granted  []wallet.TargetSlot
	answered []wallet.TargetSlot
	outcomes []wallet.TargetOutcome
}

func (l *targetLog) ClaimTargetDispatch(ctx context.Context, ref issuance.AdmissionRef, at wallet.TargetAt, observed uint64, operation wallet.TargetOperation, dispatch string) (wallet.ClaimOutcome, wallet.TargetSlot, error) {
	outcome, slot, err := l.Issuances.ClaimTargetDispatch(ctx, ref, at, observed, operation, dispatch)
	if outcome == wallet.ClaimGranted {
		l.granted = append(l.granted, slot)
	}
	return outcome, slot, err
}

func (l *targetLog) RecordTargetOutcome(ctx context.Context, ref issuance.AdmissionRef, at wallet.TargetAt, attempt uint64, dispatch string, outcome wallet.TargetOutcome) (wallet.TargetSlot, error) {
	slot, err := l.Issuances.RecordTargetOutcome(ctx, ref, at, attempt, dispatch, outcome)
	if err == nil {
		l.answered, l.outcomes = append(l.answered, slot), append(l.outcomes, outcome)
	}
	return slot, err
}

func (x *admittedFixture) logTargets() *targetLog {
	log := &targetLog{Issuances: x.wallet.Issuances()}
	replaceIssuances(x.client, log)
	return log
}

// responseDigests remembers the digest of every credential response body.
func (x *admittedFixture) responseDigests() *[][sha256.Size]byte {
	digests := &[][sha256.Size]byte{}
	x.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder := httptest.NewRecorder()
		x.serve(recorder, r)
		for name, values := range recorder.Header() {
			w.Header()[name] = values
		}
		w.WriteHeader(recorder.Code)
		if r.URL.Path == "/credential" && recorder.Code == http.StatusOK {
			*digests = append(*digests, sha256.Sum256(recorder.Body.Bytes()))
		}
		if _, err := w.Write(recorder.Body.Bytes()); err != nil {
			x.t.Error(err)
		}
	})
	return digests
}

// Each credential POST of an admitted Flow, a retry included, sends under
// its own granted claim, and the stored attempt binds the response that
// holds the batch the Add then stores.
func TestAdmittedFlowClaimsEachSend(t *testing.T) {
	for _, c := range []struct {
		name     string
		setup    func(*admittedFixture)
		attempts int
	}{
		{name: "one request", attempts: 1},
		{name: "invalid_nonce retry", setup: func(x *admittedFixture) { x.invalidNonces = 1 }, attempts: 2},
		{name: "DPoP nonce retry", setup: func(x *admittedFixture) {
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"] = "DPoP"
			x.credentialNonce = true
		}, attempts: 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newAdmittedFixture(t)
			if c.setup != nil {
				c.setup(x)
			}
			log := x.logTargets()
			digests := x.responseDigests()
			f := x.authorizedAdmitted()
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			if x.credentialCalls != c.attempts || len(log.granted) != c.attempts {
				t.Fatalf("credential POSTs %d, granted claims %d; want %d each", x.credentialCalls, len(log.granted), c.attempts)
			}
			child := f.issuance.ID()
			for n, slot := range log.granted {
				if slot.Attempt != uint64(n+1) || slot.Child.ID != child || slot.Operation != wallet.OperationRequest {
					t.Fatalf("claim %d = %+v", n, slot)
				}
			}
			last := len(log.outcomes) - 1
			for n := range last {
				if log.outcomes[n].Kind != wallet.OutcomeRetry {
					t.Fatalf("answer %d = %+v; want a retry", n, log.outcomes[n])
				}
			}
			received := log.answered[last]
			if log.outcomes[last].Kind != wallet.OutcomeReceived || received.Phase != wallet.TargetReceived || received.Attempt != uint64(c.attempts) || len(*digests) != 1 {
				t.Fatalf("received = %+v; credential responses %d", received, len(*digests))
			}
			receipt, ok, err := x.wallet.Issuances().LookupAddReceipt(t.Context(), x.admission.Ref, child)
			if err != nil || !ok || len(receipt.Credentials) != len(f.issuance.Record().Issued) {
				t.Fatalf("receipt = %+v, %t, %v", receipt, ok, err)
			}
			// The answer names the normalized response the receipt's batch came from.
			response := storage.ReceivedResponse{Admission: x.admission.Ref, Child: child, Attempt: received.Attempt, Dispatch: received.Dispatch, Credentials: receipt.Credentials}
			if received.Response != response.Digest() {
				t.Fatalf("received response %x; the receipt's batch is %x", received.Response, response.Digest())
			}
			for n, issued := range f.issuance.Record().Issued {
				if receipt.Credentials[n] != issued.ID {
					t.Fatalf("receipt order %v; issued %v", receipt.Credentials, f.issuance.Record().Issued)
				}
			}
			done, err := x.wallet.Issuances().ReserveTarget(t.Context(), wallet.TargetRequest{Ref: x.admission.Ref, FlowID: f.id, Entry: wallet.EntryRequest, Observed: wallet.TargetAt{Position: 1}})
			if err != nil || done.Position != 1 || done.Reason != wallet.ReasonPlanDone || len(done.Plan) != 1 || done.Plan[0].Selector != "dataset" {
				t.Fatalf("after the Flow = %+v, %v", done, err)
			}
		})
	}
}

// Two targets get one child each, in plan order, each reserved for its own
// occurrence.
func TestAdmittedFlowReservesEachTarget(t *testing.T) {
	x := newAdmittedFixture(t)
	x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a", "b"}}}
	log := x.logTargets()
	f := x.authorizedAdmitted()
	for f.stage != ended {
		if err := f.RequestCredentials(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(log.granted) != 2 || log.granted[0].Child.ID == log.granted[1].Child.ID {
		t.Fatalf("claims = %+v", log.granted)
	}
	done, err := x.wallet.Issuances().ReserveTarget(t.Context(), wallet.TargetRequest{Ref: x.admission.Ref, FlowID: f.id, Entry: wallet.EntryRequest, Observed: wallet.TargetAt{Position: 2}})
	if err != nil || done.Position != 2 || len(done.Plan) != 2 || done.Plan[0].Selector != "a" || done.Plan[1].Selector != "b" {
		t.Fatalf("after the Flow = %+v, %v", done, err)
	}
	for _, slot := range log.granted {
		if _, ok, err := x.wallet.Issuances().LookupAddReceipt(t.Context(), x.admission.Ref, slot.Child.ID); err != nil || !ok {
			t.Fatalf("receipt of %s = %t, %v", slot.Child.ID, ok, err)
		}
	}
}

// A second Flow on the same admission cannot take an occurrence another
// child owns: it gets no claim, sends nothing and no receipt.
func TestAdmittedFlowCannotTakeAnotherChildsTarget(t *testing.T) {
	x := newAdmittedFixture(t)
	first := x.authorizedAdmitted()
	log := x.logTargets()
	second := x.authorizedAdmitted()
	x.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/credential" {
			t.Error("the competing Flow sent a credential request")
		}
		x.serve(w, r)
	})
	// The first Flow reserves the occurrence.
	replaceIssuances(first.client, x.wallet.Issuances())
	child, err := first.beginChild(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	before := x.effects.snapshot()
	if err := second.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrConflict) {
		t.Fatalf("competing Flow = %v", err)
	}
	if after := x.effects.snapshot(); after[2] != before[2] {
		t.Fatalf("the competing Flow allocated keys: %v then %v", before, after)
	}
	if len(log.granted) != 0 {
		t.Fatalf("the competing Flow was granted %+v", log.granted)
	}
	if _, ok, err := x.wallet.Issuances().LookupAddReceipt(t.Context(), x.admission.Ref, child.ID()); err != nil || ok {
		t.Fatalf("receipt = %t, %v", ok, err)
	}
}

// A deferred child polls under its own claim once the stored next attempt
// is due, and the poll's response binds the batch.
func TestAdmittedFlowPollsUnderAClaim(t *testing.T) {
	var d *deferredFixture
	x := newAdmittedFixture(t, func(x *admittedFixture) {
		d = &deferredFixture{issuanceFixture: x.issuanceFixture, now: fixture.Now.UTC().Round(0)}
		d.metadata["deferred_credential_endpoint"] = d.server.URL + "/deferred"
		x.walletOptions.Now = func() time.Time { return d.now }
		d.server.Config.Handler = http.HandlerFunc(d.serve)
	})
	log := x.logTargets()
	f := x.authorizedAdmitted()
	if err := f.RequestCredentials(t.Context()); err != nil || f.issuance.State() != issuance.StateDeferred {
		t.Fatalf("request = %v, state %v", err, f.issuance.State())
	}
	if len(log.outcomes) != 1 || log.outcomes[0].Kind != wallet.OutcomeDeferred || log.answered[0].Phase != wallet.TargetDeferred || !log.answered[0].NotBefore.Equal(f.NextAttemptAt()) {
		t.Fatalf("deferred answer = %+v, %+v", log.outcomes, log.answered)
	}
	due := f.NextAttemptAt()
	d.now = due
	x.clock.Set(due)
	if err := f.RequestDeferredCredential(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(log.granted) != 2 || log.granted[1].Operation != wallet.OperationPoll || log.granted[1].Attempt != 2 ||
		log.outcomes[1].Kind != wallet.OutcomeReceived || x.stored() != 1 {
		t.Fatalf("poll claims %+v, answers %+v, stored %d", log.granted, log.outcomes, x.stored())
	}
}

// A send whose answer never arrived is not repeated: the Repository keeps the
// attempt dispatched and grants no second claim for it.
func TestAdmittedFlowNeverRepeatsAnUnansweredSend(t *testing.T) {
	x := newAdmittedFixture(t)
	f := x.authorizedAdmitted()
	x.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/credential" {
			x.credentialCalls++
			panic(http.ErrAbortHandler)
		}
		x.serve(w, r)
	})
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("lost answer = %v", err)
	}
	f.stage = authorized
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrConflict) || x.credentialCalls != 1 {
		t.Fatalf("resend = %v after %d sends", err, x.credentialCalls)
	}
}

// refreshAdmission issues a Dataset with a refresh token under the initial
// admission and allocates a refresh admission for it.
func (x *admittedFixture) refreshAdmission() (credential.DatasetID, storage.Admission) {
	x.t.Helper()
	x.authorization["grant_types_supported"] = []string{preAuthorizedCode, refreshToken}
	x.authorization["token_endpoint_auth_methods_supported"] = []string{"none"}
	x.token["refresh_token"] = "original-refresh-secret"
	f := x.authorizedAdmitted()
	if err := f.RequestCredentials(x.t.Context()); err != nil {
		x.t.Fatal(err)
	}
	dataset := f.issuance.Dataset(f.targets[0].Identifier)
	created, err := x.wallet.Issuances().AllocateAdmission(x.t.Context(), wallet.CreationRequest{
		Namespace: x.admission.Ref.Namespace, RetryID: repotest.RetryID(2), NotAfter: x.clock.Now().Add(time.Hour), Kind: wallet.AdmissionRefresh, Dataset: dataset,
	})
	if err != nil {
		x.t.Fatal(err)
	}
	return dataset, created.Admission
}

// An admitted refresh rotates the grant through its admission's receipt at
// the version it captured, with its one child reserved and claimed.
func TestAdmittedRefreshSettlesAtItsCapturedVersion(t *testing.T) {
	x := newAdmittedFixture(t)
	dataset, refresh := x.refreshAdmission()
	x.token["refresh_token"] = "rotated-refresh-secret"
	log := x.logTargets()
	f, err := x.client.BeginRefreshAdmitted(t.Context(), refresh.Ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	grant, ok, err := x.wallet.Issuances().LookupRefreshGrant(t.Context(), dataset)
	if err != nil || !ok || grant.Version <= refresh.GrantVersion || grant.ID != refresh.GrantID {
		t.Fatalf("grant = %+v, %t, %v; captured %s at %d", grant, ok, err, refresh.GrantID, refresh.GrantVersion)
	}
	if len(log.granted) != 1 || log.granted[0].Child.ID != f.issuance.ID() || log.granted[0].Child.Refresh == nil {
		t.Fatalf("claims = %+v", log.granted)
	}
	if child, ok := f.issuance.Admission(); !ok || child.Ref != refresh.Ref {
		t.Fatalf("child admission = %+v, %t", child, ok)
	}
	// The rotation settled through the receipt: an exact retry of the same
	// rotation returns its version, and a different one conflicts.
	update := wallet.GrantUpdate{ID: refresh.GrantID, Expect: refresh.GrantVersion, ExpectDatasets: refresh.GrantDatasets, Value: []byte("other")}
	if _, err := x.wallet.Issuances().PutAdmittedRefreshGrant(t.Context(), refresh.Ref, update); !errors.Is(err, wallet.ErrConflict) {
		t.Fatalf("a different rotation under the same admission = %v", err)
	}
}

// An admitted refresh keeps a refused grant: invalid_grant does not delete
// it, so only an explicit deletion removes it.
func TestAdmittedRefreshKeepsARefusedGrant(t *testing.T) {
	x := newAdmittedFixture(t)
	dataset, refresh := x.refreshAdmission()
	x.tokenRefusal = "invalid_grant"
	if _, err := x.client.BeginRefreshAdmitted(t.Context(), refresh.Ref); !errors.Is(err, ErrRefused) || errors.Is(err, issuance.ErrTransition) {
		t.Fatalf("refused refresh = %v; want only the refusal", err)
	}
	grant, ok, err := x.wallet.Issuances().LookupRefreshGrant(t.Context(), dataset)
	if err != nil || !ok || grant.Version != refresh.GrantVersion {
		t.Fatalf("grant after the refusal = %+v, %t, %v", grant, ok, err)
	}
	is, _, err := x.wallet.Issuances().BeginRefresh(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	admitted, _, err := x.wallet.Issuances().BeginRefreshAdmitted(t.Context(), refresh.Ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.wallet.Issuances().DeleteRefreshGrant(t.Context(), admitted); !errors.Is(err, issuance.ErrTransition) {
		t.Fatalf("DeleteRefreshGrant of an admitted refresh = %v", err)
	}
	if err := x.wallet.Issuances().DeleteRefreshGrant(t.Context(), is); err != nil {
		t.Fatalf("explicit deletion = %v", err)
	}
}

// After its deadline an admitted refresh makes no request, and a refresh
// admission cannot start an offer, nor an initial one a refresh.
func TestAdmittedRefreshStopsAtTheDeadline(t *testing.T) {
	x := newAdmittedFixture(t)
	_, refresh := x.refreshAdmission()
	if _, err := x.client.BeginRefreshAdmitted(t.Context(), x.admission.Ref); !errors.Is(err, ErrState) {
		t.Fatalf("refresh under an initial admission = %v", err)
	}
	if _, err := x.client.ReceiveOfferAdmitted(t.Context(), x.offerURL(), refresh.Ref); !errors.Is(err, ErrState) {
		t.Fatalf("offer under a refresh admission = %v", err)
	}
	x.clock.Set(refresh.Deadline)
	before := x.effects.snapshot()
	if _, err := x.client.BeginRefreshAdmitted(t.Context(), refresh.Ref); !errors.Is(err, storage.ErrAdmissionExpired) {
		t.Fatalf("refresh after the deadline = %v", err)
	}
	if after := x.effects.snapshot(); after != before {
		t.Fatalf("effects after the deadline: %v then %v", before, after)
	}
}

// A refresh admission names the grant version it captured: once another
// rotation moved the grant, it no longer begins a refresh.
func TestAdmittedRefreshNeedsItsCapturedGrant(t *testing.T) {
	x := newAdmittedFixture(t)
	dataset, stale := x.refreshAdmission()
	created, err := x.wallet.Issuances().AllocateAdmission(t.Context(), wallet.CreationRequest{
		Namespace: x.admission.Ref.Namespace, RetryID: repotest.RetryID(3), NotAfter: x.clock.Now().Add(time.Hour), Kind: wallet.AdmissionRefresh, Dataset: dataset,
	})
	if err != nil {
		t.Fatal(err)
	}
	x.token["refresh_token"] = "rotated-refresh-secret"
	f, err := x.client.BeginRefreshAdmitted(t.Context(), created.Admission.Ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := x.effects.snapshot()
	if _, err := x.client.BeginRefreshAdmitted(t.Context(), stale.Ref); !errors.Is(err, wallet.ErrConflict) {
		t.Fatalf("refresh at a moved grant = %v", err)
	}
	if after := x.effects.snapshot(); after != before {
		t.Fatalf("effects: %v then %v", before, after)
	}
}

// A refresh admission that expires after the refresh began fetches no
// metadata and sends no token request.
func TestAdmittedRefreshChecksBeforeEachFetch(t *testing.T) {
	x := newAdmittedFixture(t)
	_, refresh := x.refreshAdmission()
	before := x.effects.snapshot()
	start := x.clock.reads
	// The start checks the admission twice; the next check is the fetch's.
	x.clock.onRead = func(reads int) {
		if reads == start+3 {
			x.clock.Set(refresh.Deadline)
		}
	}
	if _, err := x.client.BeginRefreshAdmitted(t.Context(), refresh.Ref); !errors.Is(err, storage.ErrAdmissionExpired) {
		t.Fatalf("refresh = %v", err)
	}
	if after := x.effects.snapshot(); after != before {
		t.Fatalf("effects after the deadline: %v then %v", before, after)
	}
}

// A refresh child takes its types from the stored credential, so the
// target its admission reserves states the same types.
func TestAdmittedRefreshOfATypedCredential(t *testing.T) {
	x := newAdmittedFixture(t)
	x.credentialTypes = []string{"degree"}
	dataset, refresh := x.refreshAdmission()
	x.token["refresh_token"] = "rotated-refresh-secret"
	f, err := x.client.BeginRefreshAdmitted(t.Context(), refresh.Ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	grant, ok, err := x.wallet.Issuances().LookupRefreshGrant(t.Context(), dataset)
	if err != nil || !ok || grant.Version <= refresh.GrantVersion {
		t.Fatalf("grant = %+v, %t, %v", grant, ok, err)
	}
}
