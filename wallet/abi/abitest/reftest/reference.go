//go:build vcknots_admission_candidate

// Package reftest checks reference transports, writer handover and refresh.
package reftest

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// ReferenceCallFunc is a binding's reference entry: wallet_reference_call of
// the C library, or reference_call of a WASM instance that holds no Wallet.
type ReferenceCallFunc func(ctx context.Context, ref uint64, method string, request []byte) ([]byte, error)

// referenceClient opens and drives references through one entry.
type referenceClient struct {
	t     *testing.T
	entry ReferenceCallFunc
}

func (r referenceClient) call(ref uint64, method string, input any) (json.RawMessage, error) {
	r.t.Helper()
	return r.callAt(r.t.Context(), ref, method, input, 0)
}

// callAt sends input with deadlineMS (0 for none) and returns the output or
// the refusal of a response that must carry exactly one of them.
func (r referenceClient) callAt(ctx context.Context, ref uint64, method string, input any, deadlineMS int64) (json.RawMessage, error) {
	r.t.Helper()
	data, err := json.Marshal(input)
	if err != nil {
		r.t.Fatal(err)
	}
	request, err := abi.Marshal(abi.Request{Input: data, DeadlineMS: deadlineMS})
	if err != nil {
		r.t.Fatal(err)
	}
	return r.send(ctx, ref, method, request)
}

func (r referenceClient) send(ctx context.Context, ref uint64, method string, request []byte) (json.RawMessage, error) {
	r.t.Helper()
	answer, err := r.entry(ctx, ref, method, request)
	if err != nil {
		r.t.Fatal(err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(answer, &members); err != nil || len(members) != 1 || members["output"] == nil && members["error"] == nil {
		r.t.Fatalf("%s answered %s, not exactly one of output and error", method, answer)
	}
	var response abi.Response
	if err := abi.Unmarshal(answer, &response); err != nil {
		r.t.Fatal(err)
	}
	if response.Error != nil {
		return nil, response.Error
	}
	return json.RawMessage(response.Output), nil
}

func (r referenceClient) must(ref uint64, method string, input any) json.RawMessage {
	r.t.Helper()
	out, err := r.call(ref, method, input)
	if err != nil {
		r.t.Fatalf("%s: %v", method, err)
	}
	return out
}

// open opens a reference the test releases at cleanup unless it released it.
func (r referenceClient) open(config map[string]any) uint64 {
	r.t.Helper()
	return r.openWith("reference.open", config)
}

func (r referenceClient) openWith(method string, config map[string]any) uint64 {
	r.t.Helper()
	var handle struct {
		Reference uint64 `json:"reference"`
	}
	if err := json.Unmarshal(r.must(0, method, config), &handle); err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() {
		if _, err := r.callAt(context.WithoutCancel(r.t.Context()), handle.Reference, "reference.release", struct{}{}, 0); err != nil && !errors.Is(err, abi.ErrReference) {
			r.t.Error(err)
		}
	})
	return handle.Reference
}

// port is the Repository callback a host registers for its Wallet: it sends
// every repository.* call to the reference and counts it.
func (r referenceClient) port(ref uint64, calls map[string]int) abi.HostFunc {
	return func(ctx context.Context, method string, data []byte) ([]byte, error) {
		calls[method]++
		return r.entry(ctx, ref, method, data)
	}
}

func referenceConfig(version string, store map[string]any, clock map[string]any) map[string]any {
	return map[string]any{"repository_version": version, "store": store, "writer_generation": 0, "clock": clock}
}

// TestOpReference drives a Wallet through bind whose Repository port the host
// forwards to a reference opened through entry, so one Go store owns every
// repository.* transaction of the Wallet. entry must reach a table that holds
// no Wallet: the C library's own entry, or another WASM instance. durable
// adds a bolt reference reopened after release.
func TestOpReference(t *testing.T, bind func(*testing.T, map[string]abi.HostFunc) abi.OpCallFunc, entry func(*testing.T) ReferenceCallFunc, durable bool) {
	t.Helper()
	start := time.Now().UTC().Truncate(time.Second)
	fixture := map[string]any{"kind": "fixture", "now": start.Format(time.RFC3339Nano)}
	memory := map[string]any{"kind": "memory"}
	offer := `openid-credential-offer://?credential_offer={"credential_issuer":"https://issuer.example","credential_configuration_ids":["degree"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"code"}}}`
	empty := struct{}{}

	// open opens a Wallet at version over the reference ref.
	open := func(t *testing.T, r referenceClient, ref uint64, version string) (scenario.OpClient, *scenario.RefreshHost, uint64, map[string]int) {
		t.Helper()
		h := &scenario.RefreshHost{Host: scenario.NewHost(t), Signers: map[string]*ecdsa.PrivateKey{}, RefreshToken: "original", Identifiers: []string{"dataset"}}
		calls := map[string]int{}
		repository := r.port(ref, calls)
		h.Repository = abi.NewRepository(repository)
		host := func(ctx context.Context, method string, data []byte) ([]byte, error) {
			if strings.HasPrefix(method, "repository.") {
				return repository(ctx, method, data)
			}
			return h.Call(ctx, method, data)
		}
		c := scenario.OpClient{T: t, Call: bind(t, map[string]abi.HostFunc{"host": host})}
		ports := map[string]string{"repository": "host", "keys": "host", "http": "host", "roots": "host", "wallet_attester": "host", "key_attester": "host", "log": "host"}
		walletRef := c.Handle(c.Must(0, "open", map[string]any{"repository_version": version, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": "host"}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
		return c, h, walletRef, calls
	}
	release := func(t *testing.T, c scenario.OpClient, walletRef uint64) {
		t.Helper()
		c.Must(walletRef, "release", empty)
	}
	allocate := func(t *testing.T, c scenario.OpClient, walletRef uint64, namespace string, n byte, kind string, dataset credential.DatasetID) map[string]any {
		t.Helper()
		request := map[string]any{"namespace": namespace, "retry_id": repotest.RetryID(n), "not_after": start.Add(time.Hour).Format(time.RFC3339Nano), "kind": kind, "dataset": dataset}
		var result struct {
			Admission map[string]any `json:"admission"`
			Status    string         `json:"status"`
		}
		if err := abi.Unmarshal(c.Must(walletRef, "issuances.allocate_admission", map[string]any{"request": request})[0], &result); err != nil || result.Status != "active" {
			t.Fatalf("allocation = %+v, %v", result, err)
		}
		return result.Admission["ref"].(map[string]any) //nolint:errcheck // A decoded allocation carries its ref object.
	}
	issueAdmitted := func(t *testing.T, c scenario.OpClient, walletRef uint64, namespace string) map[string]any {
		t.Helper()
		ref := allocate(t, c, walletRef, namespace, 1, "initial", "")
		flow := c.Handle(c.Must(walletRef, "oid4vci.receive_offer_admitted", map[string]any{"offer_url": offer, "admission": ref}))
		c.Must(flow, "flow.request_token", map[string]any{"tx_code": ""})
		c.Must(flow, "flow.request_credentials", empty)
		c.Must(flow, "release", empty)
		return ref
	}
	candidate := func(t *testing.T, r referenceClient, ref uint64) storage.AdmissionRepository {
		t.Helper()
		proxy, err := abi.NewCandidateRepository(r.port(ref, map[string]int{}))
		if err != nil {
			t.Fatal(err)
		}
		return proxy
	}

	t.Run("an ordinary Wallet keeps its state in the reference", func(t *testing.T) {
		r := referenceClient{t, entry(t)}
		ref := r.open(referenceConfig(abi.RepositoryWireVersion, memory, map[string]any{"kind": "host"}))
		c, _, walletRef, calls := open(t, r, ref, abi.RepositoryWireVersion)
		flow := c.Handle(c.Must(walletRef, "oid4vci.receive_offer", map[string]any{"offer_url": offer}))
		c.Must(flow, "flow.request_token", map[string]any{"tx_code": ""})
		c.Must(flow, "flow.request_credentials", empty)
		c.Must(flow, "release", empty)
		release(t, c, walletRef)
		stored, err := abi.NewRepository(r.port(ref, map[string]int{})).List(t.Context())
		if err != nil || len(stored) != 1 {
			t.Fatalf("the reference holds %d records, %v", len(stored), err)
		}
		if calls["repository.add"] == 0 {
			t.Fatalf("the Add never crossed the host callback: %v", calls)
		}
	})

	t.Run("an admitted issuance and refresh decide in the reference", func(t *testing.T) {
		r := referenceClient{t, entry(t)}
		ref := r.open(referenceConfig(abi.CandidateRevision, memory, fixture))
		proxy := candidate(t, r, ref)
		namespace, err := proxy.AdmissionNamespace(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		c, h, walletRef, calls := open(t, r, ref, abi.CandidateRevision)
		issueAdmitted(t, c, walletRef, namespace)
		stored, err := proxy.List(t.Context())
		if err != nil || len(stored) != 1 {
			t.Fatalf("stored = %d, %v", len(stored), err)
		}
		dataset := stored[0].Dataset
		before, ok, err := proxy.LookupGrant(t.Context(), dataset)
		if err != nil || !ok {
			t.Fatalf("grant = %v, %v", ok, err)
		}
		h.RefreshToken = "rotated"
		refresh := allocate(t, c, walletRef, namespace, 2, "refresh", dataset)
		next := c.Handle(c.Must(walletRef, "oid4vci.begin_refresh_admitted", map[string]any{"admission": refresh}))
		c.Must(next, "flow.request_credentials", empty)
		c.Must(next, "release", empty)
		release(t, c, walletRef)
		after, ok, err := proxy.LookupGrant(t.Context(), dataset)
		if err != nil || !ok || after.Version <= before.Version || after.ID != before.ID {
			t.Fatalf("grant after the admitted refresh = %+v, %t, %v; before %+v", after, ok, err, before)
		}
		for _, method := range []string{"repository.allocate_admission", "repository.reserve_target", "repository.claim_target_dispatch", "repository.add_admitted", "repository.put_admitted_refresh_grant"} {
			if calls[method] == 0 {
				t.Errorf("%s never crossed the host callback: %v", method, calls)
			}
		}
	})

	t.Run("an expired admission makes no request", func(t *testing.T) {
		r := referenceClient{t, entry(t)}
		ref := r.open(referenceConfig(abi.CandidateRevision, memory, fixture))
		namespace, err := candidate(t, r, ref).AdmissionNamespace(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		c, h, walletRef, _ := open(t, r, ref, abi.CandidateRevision)
		admission := allocate(t, c, walletRef, namespace, 3, "initial", "")
		r.must(ref, "reference.set_clock", map[string]any{"now": start.Add(storage.MaxAdmissionLifetime + time.Hour).Format(time.RFC3339Nano)})
		requests := h.Calls["http.round_trip"]
		_, err = c.Invoke(t.Context(), walletRef, "oid4vci.receive_offer_admitted", map[string]any{"offer_url": offer, "admission": admission})
		var refusal *abi.Error
		if !errors.As(err, &refusal) || !slices.Contains(refusal.Codes, "admission_expired") || h.Calls["http.round_trip"] != requests {
			t.Fatalf("expired admission = %v after %d requests", err, h.Calls["http.round_trip"]-requests)
		}
		release(t, c, walletRef)
	})

	if !durable {
		return
	}
	t.Run("a bolt reference reopens with its admitted state", func(t *testing.T) {
		r := referenceClient{t, entry(t)}
		path := filepath.Join(t.TempDir(), "wallet.db")
		ref := r.open(referenceConfig(abi.CandidateRevision, map[string]any{"kind": "bolt", "path": path, "create": true}, fixture))
		namespace, err := candidate(t, r, ref).AdmissionNamespace(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		// Each Wallet binds its ports in a subtest of its own, as a binding
		// registers them once per test.
		var admitted map[string]any
		t.Run("issue", func(t *testing.T) {
			c, _, walletRef, _ := open(t, r, ref, abi.CandidateRevision)
			admitted = issueAdmitted(t, c, walletRef, namespace)
			release(t, c, walletRef)
		})
		r.must(ref, "reference.release", empty)

		again := r.open(referenceConfig(abi.CandidateRevision, map[string]any{"kind": "bolt", "path": path}, fixture))
		proxy := candidate(t, r, again)
		if got, err := proxy.AdmissionNamespace(t.Context()); err != nil || got != namespace {
			t.Fatalf("namespace = %q, %v; want %q", got, err, namespace)
		}
		stored, err := proxy.List(t.Context())
		if err != nil || len(stored) != 1 {
			t.Fatalf("the reopened store holds %d records, %v", len(stored), err)
		}
		admission := issuance.AdmissionRef{Namespace: admitted["namespace"].(string), ID: admitted["id"].(string)} //nolint:errcheck // A decoded ref has string members.
		if observed, err := proxy.GetAdmission(t.Context(), admission); err != nil || observed.Admission.Ref != admission || observed.Status != storage.AdmissionActive {
			t.Fatalf("the reopened admission = %+v, %v", observed, err)
		}
		t.Run("a new Wallet opens over the reopened store", func(t *testing.T) {
			c, _, walletRef, _ := open(t, r, again, abi.CandidateRevision)
			release(t, c, walletRef)
		})
	})
}

// lockDeadline and lockFreedAfter are shorter than bbolt's own lock retry
// period, so the reference must wait for the lock itself.
const (
	lockDeadline   = 40 * time.Millisecond
	lockFreedAfter = 5 * time.Millisecond
)

// TestReferenceStops sends reference calls whose deadline_ms has passed
// through entry. Each is refused as unavailable with deadline_exceeded as its
// cause, in the Repository response shape, and has no effect: no file, no
// moved clock, no freed handle, no record. A release whose input is not an
// object is refused and keeps the handle too. A set_clock on a released
// handle is refused and never moves the reference opened next in its slot.
func TestReferenceStops(t *testing.T, entry func(*testing.T) ReferenceCallFunc, durable bool) {
	t.Helper()
	const past = int64(1)
	start := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	expired := func(t *testing.T, err error) {
		t.Helper()
		var refusal *abi.Error
		if !errors.As(err, &refusal) || !slices.Equal(refusal.Codes, []string{"unavailable", "deadline_exceeded"}) {
			t.Fatalf("a call past its deadline = %v", err)
		}
	}
	r := referenceClient{t, entry(t)}

	// A refusal before the deadline keeps its own cause.
	t.Run("an open refused before its deadline names no deadline", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing.db")
		_, err := r.callAt(t.Context(), 0, "reference.open", referenceConfig(abi.RepositoryWireVersion, map[string]any{"kind": "bolt", "path": missing}, map[string]any{"kind": "host"}), time.Now().Add(time.Minute).UnixMilli())
		var refusal *abi.Error
		if !errors.As(err, &refusal) || slices.Contains(refusal.Codes, "deadline_exceeded") || slices.Contains(refusal.Codes, "call_cancelled") {
			t.Fatalf("an open of a missing file before its deadline = %v", err)
		}
	})
	t.Run("an open past its deadline creates no file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "wallet.db")
		_, err := r.callAt(t.Context(), 0, "reference.open", referenceConfig(abi.RepositoryWireVersion, map[string]any{"kind": "bolt", "path": path, "create": true}, map[string]any{"kind": "host"}), past)
		expired(t, err)
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("the stopped open touched its file: %v", err)
		}
	})

	if durable {
		// A file another reference holds keeps its lock: an open that waits
		// for it ends at its deadline, well before the store's own wait,
		// and names the deadline as its cause.
		for _, version := range []string{abi.RepositoryWireVersion, abi.CandidateRevision} {
			store := func(path string, create bool) map[string]any {
				return map[string]any{"kind": "bolt", "path": path, "create": create}
			}
			clock := map[string]any{"kind": "host"}
			t.Run(fmt.Sprintf("rev %s: an open waiting on a file lock ends at its deadline", version), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "wallet.db")
				r.open(referenceConfig(version, store(path, true), clock))
				begun := time.Now()
				_, err := r.callAt(t.Context(), 0, "reference.open", referenceConfig(version, store(path, false), clock), begun.Add(lockDeadline).UnixMilli())
				expired(t, err)
				if waited := time.Since(begun); waited < lockDeadline-5*time.Millisecond || waited >= 900*time.Millisecond {
					t.Fatalf("the open held off for %v, not until its deadline of %v", waited, lockDeadline)
				}
			})
			t.Run(fmt.Sprintf("rev %s: an open whose file lock is freed before its deadline succeeds", version), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "wallet.db")
				holder := r.open(referenceConfig(version, store(path, true), clock))
				freed := make(chan error, 1)
				go func() {
					time.Sleep(lockFreedAfter)
					_, err := r.entry(context.WithoutCancel(t.Context()), holder, "reference.release", []byte(`{"input":{}}`))
					freed <- err
				}()
				_, err := r.callAt(t.Context(), 0, "reference.open", referenceConfig(version, store(path, false), clock), time.Now().Add(lockDeadline).UnixMilli())
				if err := <-freed; err != nil {
					t.Fatal(err)
				}
				if err != nil {
					t.Fatalf("an open whose lock was freed after %v of its %v = %v", lockFreedAfter, lockDeadline, err)
				}
			})
		}
	}

	ref := r.open(referenceConfig(abi.CandidateRevision, map[string]any{"kind": "memory"}, map[string]any{"kind": "fixture", "now": start.Format(time.RFC3339Nano)}))
	proxy, err := abi.NewCandidateRepository(r.port(ref, map[string]int{}))
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := proxy.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a set_clock past its deadline keeps the clock", func(t *testing.T) {
		_, err := r.callAt(t.Context(), ref, "reference.set_clock", map[string]any{"now": start.Add(time.Hour).Format(time.RFC3339Nano)}, past)
		expired(t, err)
		request := storage.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), Kind: storage.AdmissionInitial, NotAfter: start.Add(time.Hour)}
		allocated, err := proxy.AllocateAdmission(t.Context(), request, storage.AdmissionPolicy{Lifetime: 2 * time.Hour})
		if err != nil || !allocated.Admission.Origin.Equal(start) {
			t.Fatalf("allocation after a stopped set_clock = %+v, %v", allocated, err)
		}
	})

	t.Run("a Repository write past its deadline writes nothing", func(t *testing.T) {
		record := repotest.Record(t, "stopped")
		input, err := abi.Marshal(struct {
			IssuanceID issuance.ID         `json:"issuance_id"`
			Records    []credential.Record `json:"records"`
			Grant      wallet.GrantWrite   `json:"grant"`
		}{Records: []credential.Record{record}})
		if err != nil {
			t.Fatal(err)
		}
		request := func(deadlineMS int64) []byte {
			data, err := abi.Marshal(abi.RepositoryRequest{Request: abi.Request{Input: input, DeadlineMS: deadlineMS}, RepositoryVersion: abi.CandidateRevision})
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		_, err = r.send(t.Context(), ref, "repository.add", request(past))
		expired(t, err)
		if stored, err := proxy.List(t.Context()); err != nil || len(stored) != 0 {
			t.Fatalf("the stopped Add stored %d records, %v", len(stored), err)
		}
		if _, err := r.send(t.Context(), ref, "repository.add", request(0)); err != nil {
			t.Fatalf("the same Add without a deadline = %v", err)
		}
	})

	t.Run("a refused release keeps the handle", func(t *testing.T) {
		_, err := r.callAt(t.Context(), ref, "reference.release", struct{}{}, past)
		expired(t, err)
		for name, request := range map[string]string{"null": `{"input":null}`, "missing": `{}`, "array": `{"input":[]}`} {
			if _, err := r.send(t.Context(), ref, "reference.release", []byte(request)); !errors.Is(err, credential.ErrMalformed) {
				t.Fatalf("a release with %s input = %v", name, err)
			}
		}
		if got, err := proxy.AdmissionNamespace(t.Context()); err != nil || got != namespace {
			t.Fatalf("the reference after refused releases = %q, %v", got, err)
		}
	})

	t.Run("a released handle's set_clock misses the next reference", func(t *testing.T) {
		fixture := referenceConfig(abi.CandidateRevision, map[string]any{"kind": "memory"}, map[string]any{"kind": "fixture", "now": start.Format(time.RFC3339Nano)})
		old := r.open(fixture)
		r.must(old, "reference.release", struct{}{})
		next := r.open(fixture)
		if uint32(next) != uint32(old) || next == old {
			t.Fatalf("the next reference %#x does not reuse the slot of %#x", next, old)
		}
		if _, err := r.call(old, "reference.set_clock", map[string]any{"now": start.Add(time.Hour).Format(time.RFC3339Nano)}); !errors.Is(err, abi.ErrReference) {
			t.Fatalf("set_clock on the released handle = %v", err)
		}
		proxy, err := abi.NewCandidateRepository(r.port(next, map[string]int{}))
		if err != nil {
			t.Fatal(err)
		}
		namespace, err := proxy.AdmissionNamespace(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		request := storage.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), Kind: storage.AdmissionInitial, NotAfter: start.Add(time.Hour)}
		allocated, err := proxy.AllocateAdmission(t.Context(), request, storage.AdmissionPolicy{Lifetime: 2 * time.Hour})
		if err != nil || !allocated.Admission.Origin.Equal(start) {
			t.Fatalf("the next reference after a stale set_clock = %+v, %v", allocated, err)
		}
	})
}

// TestReferenceAnswerShape checks that answer, a reference entry's answer to
// a call it refused, carries exactly one member, error, as a Repository
// response does.
func TestReferenceAnswerShape(t *testing.T, answer []byte) {
	t.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal(answer, &members); err != nil || len(members) != 1 || members["error"] == nil {
		t.Fatalf("the entry answered %s, not one error", answer)
	}
	var response abi.Response
	if err := abi.Unmarshal(answer, &response); err != nil || response.Error == nil {
		t.Fatalf("the entry answered %s: %v", answer, err)
	}
}
