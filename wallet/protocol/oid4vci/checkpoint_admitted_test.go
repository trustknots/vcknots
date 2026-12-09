package oid4vci

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"math/rand/v2"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// receiver is a second Wallet and Client over the fixture's store, keys and
// issuer, as a process that restores saved bytes builds them. It counts every
// read of its own clock.
type receiver struct {
	client *Client
	now    *atomic.Int64
}

func (x *admittedFixture) receiver(repo wallet.Repository) receiver {
	x.t.Helper()
	now := &atomic.Int64{}
	options := x.walletOptions
	options.Repository = repo
	base := options.Now
	options.Now = func() time.Time { now.Add(1); return base() }
	w, err := wallet.New(options)
	if err != nil {
		x.t.Fatal(err)
	}
	hc := x.server.Client()
	hc.Timeout = time.Second
	hc.Transport = countingTransport{RoundTripper: hc.Transport, effects: x.effects}
	c, err := New(w, Options{HTTPClient: hc, Keys: x.keys, Now: options.Now, RedirectURI: "https://wallet.example/callback"})
	if err != nil {
		x.t.Fatal(err)
	}
	return receiver{client: c, now: now}
}

// restore rebuilds raw on the receiver and requires that it read no clock,
// sent nothing, signed nothing, allocated nothing and asked the Repository
// nothing: the Repository's admission decisions all read its clock.
func (x *admittedFixture) restore(r receiver, raw []byte) (*Flow, error) {
	x.t.Helper()
	algorithms := 0
	x.onAlgorithms = func() { algorithms++ }
	defer func() { x.onAlgorithms = nil }()
	effects, reads, now := x.effects.snapshot(), x.clockReads(), r.now.Load()
	f, err := r.client.Restore(raw)
	if after := x.effects.snapshot(); after != effects || x.clockReads() != reads || r.now.Load() != now || algorithms != 0 {
		x.t.Fatalf("Restore made effects %v -> %v, Repository clock reads %d -> %d, Wallet clock reads %d -> %d, key reads %d",
			effects, after, reads, x.clockReads(), now, r.now.Load(), algorithms)
	}
	return f, err
}

func (x *admittedFixture) clockReads() int {
	x.clock.mu.Lock()
	defer x.clock.mu.Unlock()
	return x.clock.reads
}

// noRepository refuses to be called: a Restore that reaches it panics.
type noRepository struct{ wallet.AdmissionRepository }

// ordinaryRepository is the fixture's store without its admission decisions.
type ordinaryRepository struct{ wallet.Repository }

// ordinaryOperations is a custom issuance provider without admission
// decisions, over the same Wallet.
type ordinaryOperations struct{ IssuanceOperations }

// failingAdd answers the first admitted Add after it is armed as unavailable
// without writing, so the Flow keeps its pending response.
type failingAdd struct {
	wallet.AdmissionRepository
	armed, lost bool
}

func (r *failingAdd) AddAdmitted(ctx context.Context, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (uint64, error) {
	if r.armed && !r.lost {
		r.lost = true
		return 0, wallet.ErrUnavailable
	}
	return r.AdmissionRepository.AddAdmitted(ctx, ref, records, grant, id)
}

func (r *failingAdd) LookupGrantMembers(ctx context.Context, dataset credential.DatasetID) (storage.Grant, []credential.Record, bool, error) {
	repo, ok := r.AdmissionRepository.(interface {
		LookupGrantMembers(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)
	})
	if !ok {
		return storage.Grant{}, nil, false, wallet.ErrConfig
	}
	return repo.LookupGrantMembers(ctx, dataset)
}

// savedState is one admitted Flow state a host can save.
type savedState struct {
	name string
	// save drives a fresh fixture to the state and returns its Flow.
	save func(t *testing.T, x *admittedFixture) *Flow
	// resume continues the restored Flow to its end on the receiver.
	resume func(t *testing.T, x *admittedFixture, f *Flow) error
}

func requestAll(t *testing.T, _ *admittedFixture, f *Flow) error {
	for f.stage != ended {
		if err := f.RequestCredentials(t.Context()); err != nil {
			return err
		}
	}
	return nil
}

func admittedStates() []savedState {
	return []savedState{
		{name: "offered", save: func(t *testing.T, x *admittedFixture) *Flow { return x.receiveAdmitted() }, resume: func(t *testing.T, x *admittedFixture, f *Flow) error {
			if err := f.RequestToken(t.Context(), ""); err != nil {
				return err
			}
			return requestAll(t, x, f)
		}},
		{name: "authorized", save: func(t *testing.T, x *admittedFixture) *Flow { return x.authorizedAdmitted() }, resume: requestAll},
		{name: "second target, unanswered", save: func(t *testing.T, x *admittedFixture) *Flow {
			x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a", "b"}}}
			f := x.authorizedAdmitted()
			x.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/credential" && x.credentialCalls == 1 {
					x.credentialCalls++
					panic(http.ErrAbortHandler)
				}
				x.serve(w, r)
			})
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || f.targetIndex != 1 || f.targetDispatch == "" {
				t.Fatalf("second target = %v at %d, dispatch %q", err, f.targetIndex, f.targetDispatch)
			}
			return f
		}},
		{name: "deferred", save: func(t *testing.T, x *admittedFixture) *Flow {
			f := x.authorizedAdmitted()
			if err := f.RequestCredentials(t.Context()); err != nil || f.issuance.State() != issuance.StateDeferred || f.transactionID == "" {
				t.Fatalf("request = %v, state %v", err, f.issuance.State())
			}
			return f
		}, resume: func(t *testing.T, x *admittedFixture, f *Flow) error {
			due := f.NextAttemptAt()
			x.deferred.now = due
			x.clock.Set(due)
			return f.RequestDeferredCredential(t.Context())
		}},
		{name: "pending response", save: func(t *testing.T, x *admittedFixture) *Flow {
			f := x.authorizedAdmitted()
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || f.pendingBatch == nil {
				t.Fatalf("lost Add = %v, pending %v", err, f.pendingBatch)
			}
			return f
		}, resume: requestAll},
		{name: "unanswered send", save: func(t *testing.T, x *admittedFixture) *Flow {
			f := x.authorizedAdmitted()
			x.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/credential" {
					x.credentialCalls++
					panic(http.ErrAbortHandler)
				}
				x.serve(w, r)
			})
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || f.targetDispatch == "" {
				t.Fatalf("lost answer = %v, dispatch %q", err, f.targetDispatch)
			}
			return f
		}, resume: nil},
	}
}

func admittedState(t *testing.T, name string) savedState {
	for _, state := range admittedStates() {
		if state.name == name {
			return state
		}
	}
	t.Fatalf("no state %q", name)
	return savedState{}
}

func newStateFixture(t *testing.T, state string) *admittedFixture {
	if state == "deferred" {
		var d *deferredFixture
		x := newAdmittedFixture(t, func(x *admittedFixture) {
			d = &deferredFixture{issuanceFixture: x.issuanceFixture, now: fixture.Now.UTC().Round(0)}
			d.metadata["deferred_credential_endpoint"] = d.server.URL + "/deferred"
			x.walletOptions.Now = func() time.Time { return d.now }
			d.server.Config.Handler = http.HandlerFunc(d.serve)
		})
		x.deferred = d
		return x
	}
	if state != "pending response" {
		return newAdmittedFixture(t)
	}
	var lossy *failingAdd
	x := newAdmittedFixture(t, func(x *admittedFixture) {
		repo, ok := x.repo.(wallet.AdmissionRepository)
		if !ok {
			t.Fatal("mem does not decide admissions")
		}
		lossy = &failingAdd{AdmissionRepository: repo, armed: true}
		x.walletOptions.Repository = lossy
	})
	x.repo = lossy.AdmissionRepository
	return x
}

func savedFacts(t *testing.T, f *Flow) map[string]any {
	t.Helper()
	facts := map[string]any{
		"id": f.id, "stage": f.stage, "targetIndex": f.targetIndex, "grantID": f.grantID, "grantVersion": f.grantVersion,
		"reservedGrant": f.reservedGrant, "targetAttempt": f.targetAttempt, "targetDispatch": f.targetDispatch,
		"transactionID": f.transactionID, "requestedKeys": f.requestedKeys,
	}
	if f.admission != nil {
		facts["admission"] = *f.admission
	}
	if f.issuance != nil {
		facts["child"] = f.issuance.Record()
	}
	if f.pendingBatch != nil {
		facts["batch"] = *f.pendingBatch
	}
	if f.dpop != nil {
		facts["dpop"] = *f.dpop
	}
	raw, err := json.Marshal(facts, json.Deterministic(true), durations)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// An admitted Flow preserves the admission in each state a host can save and the
// receiving Client rebuilds exactly that state with no clock, request,
// signature, key or Repository call; saving the rebuilt Flow gives the same
// bytes, and it continues on the receiver's own Repository.
func TestAdmittedCheckpointRestoresExactState(t *testing.T) {
	for _, state := range admittedStates() {
		t.Run(state.name, func(t *testing.T) {
			x := newStateFixture(t, state.name)
			f := state.save(t, x)
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			var header struct {
				Version string `json:"version"`
			}
			if err := json.Unmarshal(raw, &header); err != nil || header.Version != checkpointVersion {
				t.Fatalf("version = %q, %v", header.Version, err)
			}
			// A Wallet over a Repository that panics on any call still
			// restores: Restore never asks it.
			blind := x.receiver(noRepository{})
			if _, err := x.restore(blind, raw); err != nil {
				t.Fatalf("restore without Repository calls = %v", err)
			}
			r := x.receiver(x.repo)
			restored, err := x.restore(r, raw)
			if err != nil {
				t.Fatal(err)
			}
			if want, got := savedFacts(t, f), savedFacts(t, restored); !jsonEqual(t, want, got) {
				t.Fatalf("restored facts\n got %v\nwant %v", got, want)
			}
			again, err := restored.Checkpoint()
			if err != nil || !bytes.Equal(again, raw) {
				t.Fatalf("re-saved bytes differ: %v", err)
			}
			if restored.client != r.client {
				t.Fatal("the restored Flow does not use the receiving Client")
			}
			if state.resume == nil {
				return
			}
			if err := state.resume(t, x, restored); err != nil {
				t.Fatalf("resume on the receiver = %v", err)
			}
			if _, ok, err := x.wallet.Issuances().LookupAddReceipt(t.Context(), x.admission.Ref, restored.issuance.ID()); err != nil || !ok {
				t.Fatalf("receipt after resume = %t, %v", ok, err)
			}
		})
	}
}

var durations = json.WithMarshalers(json.MarshalFunc(func(d time.Duration) ([]byte, error) { return json.Marshal(int64(d)) }))

func jsonEqual(t *testing.T, a, b any) bool {
	t.Helper()
	x, err := json.Marshal(a, json.Deterministic(true), durations)
	if err != nil {
		t.Fatal(err)
	}
	y, err := json.Marshal(b, json.Deterministic(true), durations)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(x, y)
}

// A restored Flow asks the receiver's Repository before each effect: after
// the deadline, or with a send whose answer is unknown, it sends, signs and
// allocates nothing.
func TestRestoredAdmittedFlowStaysGated(t *testing.T) {
	for _, state := range []string{"offered", "authorized"} {
		t.Run("expired "+state, func(t *testing.T) {
			x := newAdmittedFixture(t)
			raw, err := admittedState(t, state).save(t, x).Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			f, err := x.restore(x.receiver(x.repo), raw)
			if err != nil {
				t.Fatal(err)
			}
			x.expire()
			if state == "offered" {
				err = f.RequestToken(t.Context(), "")
			} else {
				err = f.RequestCredentials(t.Context())
			}
			if !errors.Is(err, storage.ErrAdmissionExpired) {
				t.Fatalf("after the deadline = %v", err)
			}
			if got := x.effects.snapshot(); got != *x.atExpiry {
				t.Fatalf("effects %v after the deadline; %v before", got, *x.atExpiry)
			}
		})
	}
	t.Run("unanswered send", func(t *testing.T) {
		x := newAdmittedFixture(t)
		f := admittedState(t, "unanswered send").save(t, x)
		raw, err := f.Checkpoint()
		if err != nil {
			t.Fatal(err)
		}
		restored, err := x.restore(x.receiver(x.repo), raw)
		if err != nil {
			t.Fatal(err)
		}
		// The restored Flow as saved: its public entry sends nothing.
		sent := x.credentialCalls
		if err := restored.RequestCredentials(t.Context()); err == nil || x.credentialCalls != sent {
			t.Fatalf("request after restore = %v, %d sends", err, x.credentialCalls-sent)
		}
		// The fence itself: a Flow forced back to authorized still gets no
		// claim from the receiver's Repository.
		restored.stage = authorized
		if err := restored.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrConflict) || x.credentialCalls != sent {
			t.Fatalf("forced resend after restore = %v, %d sends", err, x.credentialCalls-sent)
		}
	})
	t.Run("refresh pending response", func(t *testing.T) {
		x, raw, f := pendingRefresh(t)
		r := x.receiver(x.repo)
		restored, err := x.restore(r, raw)
		if err != nil {
			t.Fatal(err)
		}
		if want, got := savedFacts(t, f), savedFacts(t, restored); !jsonEqual(t, want, got) {
			t.Fatalf("restored facts\n got %v\nwant %v", got, want)
		}
		if again, err := restored.Checkpoint(); err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("re-saved bytes differ: %v", err)
		}
		if err := restored.RequestCredentials(t.Context()); err != nil {
			t.Fatalf("resume on the receiver = %v", err)
		}
		if _, ok, err := x.wallet.Issuances().LookupAddReceipt(t.Context(), restored.admission.Ref, restored.issuance.ID()); err != nil || !ok {
			t.Fatalf("receipt after resume = %t, %v", ok, err)
		}
	})
	t.Run("refresh", func(t *testing.T) {
		x := newAdmittedFixture(t)
		_, refresh := x.refreshAdmission()
		x.token["refresh_token"] = "rotated-refresh-secret"
		f, err := x.client.BeginRefreshAdmitted(t.Context(), refresh.Ref)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := f.Checkpoint()
		if err != nil {
			t.Fatal(err)
		}
		restored, err := x.restore(x.receiver(x.repo), raw)
		if err != nil {
			t.Fatal(err)
		}
		if admitted, ok := restored.Admission(); !ok || admitted.Ref != refresh.Ref || restored.reservedGrant != "" {
			t.Fatalf("refresh admission = %+v, %t, reserved %q", admitted, ok, restored.reservedGrant)
		}
		if err := restored.RequestCredentials(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

// Without admission decisions the receiver refuses: a provider that has none
// refuses the bytes, and a Wallet whose Repository has none restores them
// but refuses the first effect without making it.
func TestAdmittedCheckpointNeedsAdmissionDecisions(t *testing.T) {
	x := newAdmittedFixture(t)
	raw, err := x.authorizedAdmitted().Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	r := x.receiver(x.repo)
	custom, err := NewWithIssuances(ordinaryOperations{r.client.issuances}, r.client.options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.restore(receiver{client: custom, now: r.now}, raw); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("restore on a provider without admissions = %v", err)
	}
	ordinary := x.receiver(ordinaryRepository{x.repo})
	f, err := x.restore(ordinary, raw)
	if err != nil {
		t.Fatal(err)
	}
	before := x.effects.snapshot()
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrConfig) || x.effects.snapshot() != before {
		t.Fatalf("first effect without admissions = %v; effects %v -> %v", err, before, x.effects.snapshot())
	}
}

// mutate rewrites the member at path of raw; a nil value deletes it.
func mutate(t *testing.T, raw []byte, value any, path ...string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	m := doc
	for _, name := range path[:len(path)-1] {
		next, ok := m[name].(map[string]any)
		if !ok {
			t.Fatalf("no object at %s in %v", name, path)
		}
		m = next
	}
	if value == nil {
		delete(m, path[len(path)-1])
	} else {
		m[path[len(path)-1]] = value
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// pendingRefresh saves an admitted refresh whose Add was lost, so its
// pending batch carries the rotated grant under the captured grant ID.
func pendingRefresh(t *testing.T) (*admittedFixture, []byte, *Flow) {
	t.Helper()
	var lossy *failingAdd
	x := newAdmittedFixture(t, func(x *admittedFixture) {
		repo, ok := x.repo.(wallet.AdmissionRepository)
		if !ok {
			t.Fatal("mem does not decide admissions")
		}
		lossy = &failingAdd{AdmissionRepository: repo}
		x.walletOptions.Repository = lossy
	})
	_, refresh := x.refreshAdmission()
	x.token["refresh_token"] = "rotated-refresh-secret"
	f, err := x.client.BeginRefreshAdmitted(t.Context(), refresh.Ref)
	if err != nil {
		t.Fatal(err)
	}
	lossy.armed = true
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || f.pendingBatch == nil || f.pendingBatch.Grant == nil {
		t.Fatalf("lost refresh Add = %v, pending %+v", err, f.pendingBatch)
	}
	if f.pendingBatch.GrantID != refresh.GrantID || f.grantID != refresh.GrantID {
		t.Fatalf("pending grant %q, Flow grant %q; captured %q", f.pendingBatch.GrantID, f.grantID, refresh.GrantID)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	return x, raw, f
}

// A pending refresh batch with a grant names exactly the grant the child
// captured, and so does the Flow.
func TestAdmittedRefreshCheckpointKeepsItsGrant(t *testing.T) {
	x, raw, _ := pendingRefresh(t)
	r := x.receiver(x.repo)
	for _, c := range []struct {
		name string
		raw  []byte
	}{
		{"batch of another grant", mutate(t, raw, "other-grant", "PendingBatch", "GrantID")},
		{"batch without its grant ID", mutate(t, raw, "", "PendingBatch", "GrantID")},
		{"Flow of another grant", mutate(t, raw, "other-grant", "GrantID")},
		{"Flow without its grant ID", mutate(t, raw, "", "GrantID")},
		{"child of another grant", mutate(t, raw, "other-grant", "Issuance", "Refresh", "GrantID")},
		{"Flow and batch of another grant", mutate(t, mutate(t, raw, "other-grant", "GrantID"), "other-grant", "PendingBatch", "GrantID")},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := x.restore(r, c.raw); !errors.Is(err, ErrMalformed) {
				t.Fatalf("restore = %v", err)
			}
		})
	}
}

// Every fact that names an admission must name the Flow's own, with its
// deadline; an ordinary revision never carries one, and neither revision
// reads the other's shape.
func TestAdmittedCheckpointRefusesConflictingFacts(t *testing.T) {
	x := newStateFixture(t, "pending response")
	// The pending batch carries the reserved grant.
	x.authorization["grant_types_supported"] = []string{preAuthorizedCode, refreshToken}
	x.authorization["token_endpoint_auth_methods_supported"] = []string{"none"}
	x.token["refresh_token"] = "original-refresh-secret"
	f := admittedState(t, "pending response").save(t, x)
	if f.pendingBatch.GrantID == "" || f.pendingBatch.GrantID != x.admission.GrantID {
		t.Fatalf("pending grant %q; reserved %q", f.pendingBatch.GrantID, x.admission.GrantID)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	other := issuance.AdmissionRef{Namespace: x.admission.Ref.Namespace, ID: issuance.AdmissionID(99)}
	later := x.admission.Deadline.Add(time.Nanosecond).Format(time.RFC3339Nano)
	r := x.receiver(x.repo)
	for _, c := range []struct {
		name string
		raw  []byte
		want error
	}{
		{"child of another admission", mutate(t, raw, other.ID, "Issuance", "Admission", "Ref", "ID"), ErrMalformed},
		{"child with another deadline", mutate(t, raw, later, "Issuance", "Admission", "Deadline"), ErrMalformed},
		{"child without the admission", mutate(t, raw, nil, "Issuance", "Admission"), ErrMalformed},
		{"batch of another admission", mutate(t, raw, other.ID, "PendingBatch", "Admission", "ID"), ErrMalformed},
		{"batch without the admission", mutate(t, raw, nil, "PendingBatch", "Admission"), ErrMalformed},
		{"Flow of another admission", mutate(t, raw, other.ID, "Admission", "Ref", "ID"), ErrMalformed},
		{"Flow with another deadline", mutate(t, raw, later, "Admission", "Deadline"), ErrMalformed},
		{"deadline outside UTC", mutate(t, raw, x.admission.Deadline.In(time.FixedZone("x", 3600)).Format(time.RFC3339Nano), "Admission", "Deadline"), ErrMalformed},
		{"malformed admission ID", mutate(t, raw, "a/01", "Admission", "Ref", "ID"), ErrMalformed},
		{"no reserved grant", mutate(t, raw, "", "ReservedGrant"), ErrMalformed},
		{"another reserved grant", mutate(t, raw, "other-grant", "ReservedGrant"), ErrMalformed},
		{"batch without its grant ID", mutate(t, raw, "", "PendingBatch", "GrantID"), ErrMalformed},
		{"Flow without its grant ID", mutate(t, raw, "", "GrantID"), ErrMalformed},
		{"dispatch without an attempt", mutate(t, mutate(t, raw, "send", "TargetDispatch"), 0, "TargetAttempt"), ErrMalformed},
		{"missing admission", mutate(t, raw, nil, "Admission"), ErrMalformed},
		{"missing attempt", mutate(t, raw, nil, "TargetAttempt"), ErrMalformed},
		{"unknown member", mutate(t, raw, "x", "Unknown"), ErrMalformed},
		{"development checkpoint", mutate(t, raw, 8, "version"), ErrMalformed},
		{"unknown version", mutate(t, raw, "2.0.0", "version"), credential.ErrSchema},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := x.restore(r, c.raw); !errors.Is(err, c.want) {
				t.Fatalf("restore = %v; want %v", err, c.want)
			}
		})
	}
	// Without a pending grant the Flow still names only the reserved grant.
	y := newAdmittedFixture(t)
	authorized, err := y.authorizedAdmitted().Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := y.restore(y.receiver(y.repo), mutate(t, authorized, "other-grant", "GrantID")); !errors.Is(err, ErrMalformed) {
		t.Fatalf("Flow of another grant without a pending grant = %v", err)
	}
	// An equivalent encoding of the same state is the same Flow.
	var doc jsontext.Value = bytes.Clone(raw)
	if err := doc.Indent(jsontext.WithIndent("  ")); err != nil {
		t.Fatal(err)
	}
	if restored, err := x.restore(r, doc); err != nil || !jsonEqual(t, savedFacts(t, restored), savedFacts(t, f)) {
		t.Fatalf("indented restore = %v", err)
	}
}

// An ordinary Flow cannot carry an admitted child, batch, or terminal record.
func TestOrdinaryCheckpointCarriesNoAdmission(t *testing.T) {
	x := newIssuanceFixture(t)
	f := x.authorized()
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	var header struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &header); err != nil || header.Version != checkpointVersion {
		t.Fatalf("ordinary version = %q, %v", header.Version, err)
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	ended, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	admitted := map[string]any{"Ref": map[string]any{"Namespace": "0123456789abcdef0123456789abcdef", "ID": "a/1"}, "Deadline": fixture.Now.UTC().Format(time.RFC3339Nano)}
	for _, c := range []struct {
		name string
		raw  []byte
	}{
		{"admitted child", mutate(t, ended, admitted, "Issuance", "Admission")},
		{"admission on an ordinary checkpoint", mutate(t, raw, admitted, "Admission")},
		{"attempt without admission", mutate(t, raw, 0, "TargetAttempt")},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := x.client.Restore(c.raw); !errors.Is(err, ErrMalformed) {
				t.Fatalf("restore = %v", err)
			}
		})
	}
}

func TestAdmittedCheckpointRequiresItsModeAndAdmissionFields(t *testing.T) {
	x := newAdmittedFixture(t)
	f := x.receiveAdmitted()
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	stripped := raw
	for _, name := range []string{"Admission", "ReservedGrant", "TargetAttempt", "TargetDispatch"} {
		stripped = mutate(t, stripped, nil, name)
	}
	r := x.receiver(noRepository{})
	for _, row := range []struct {
		name string
		bad  []byte
	}{
		{"missing admission fields", stripped},
		{"missing mode", mutate(t, raw, nil, "Mode")},
		{"ordinary mode with admission", mutate(t, raw, checkpointOrdinary, "Mode")},
		{"unknown mode", mutate(t, stripped, "other", "Mode")},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := x.restore(r, row.bad); !errors.Is(err, ErrMalformed) {
				t.Fatalf("Restore = %v, want malformed checkpoint", err)
			}
		})
	}
}

// Generated admission facts: a restore accepts exactly the refs and
// deadlines equal to the Flow's own, compared here by value.
func TestAdmittedCheckpointAgreesByValue(t *testing.T) {
	x := newStateFixture(t, "pending response")
	f := admittedState(t, "pending response").save(t, x)
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	r := x.receiver(x.repo)
	own := x.admission
	ownSeq, err := issuance.AdmissionSequence(own.Ref.ID)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 64 {
		seq := ownSeq + uint64(rng.IntN(3)) - 1
		if seq == 0 {
			seq = ownSeq
		}
		deadline := own.Deadline.Add(time.Duration(rng.IntN(3)-1) * time.Nanosecond)
		var mutated []byte
		if rng.IntN(2) == 0 {
			mutated = mutate(t, raw, issuance.AdmissionID(seq), "Issuance", "Admission", "Ref", "ID")
			mutated = mutate(t, mutated, deadline.Format(time.RFC3339Nano), "Issuance", "Admission", "Deadline")
		} else {
			// A batch names only the ref.
			mutated = mutate(t, raw, issuance.AdmissionID(seq), "PendingBatch", "Admission", "ID")
			deadline = own.Deadline
		}
		agree := seq == ownSeq && deadline.Equal(own.Deadline)
		_, err := x.restore(r, mutated)
		if agree != (err == nil) || !agree && !errors.Is(err, ErrMalformed) {
			t.Fatalf("%d, %v: restore = %v; agree %t", seq, deadline, err, agree)
		}
	}
}
