//go:build vcknots_admission_candidate

package abitest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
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
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

const restartOffer = `openid-credential-offer://?credential_offer={"credential_issuer":"https://issuer.example","credential_configuration_ids":["degree"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"code"}}}`

// TestPrecallRestart runs a candidate Flow against independently reopened stores.
func TestPrecallRestart[R restartRepository](t *testing.T, bind OpBindingFunc, create, open func(context.Context, string, func() time.Time) (R, error)) {
	openStore := func(t *testing.T, path string, existing bool) restartRepository {
		t.Helper()
		constructor := create
		if existing {
			constructor = open
		}
		repo, err := constructor(t.Context(), path, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		return repo
	}
	if phase := os.Getenv("VCKNOTS_PRECALL_PHASE"); phase != "" {
		runProcessRestart(t, bind, openStore, os.Getenv("VCKNOTS_PRECALL_DIR"), phase)
		return
	}
	if !testing.Short() {
		t.Run("process rollover", func(t *testing.T) { checkProcessRestart(t) })
	}
	for _, later := range []bool{false, true} {
		for _, stopAfter := range []string{
			"repository.reserve_target",
			"repository.begin_key_allocation",
			"key_store.allocate",
			"repository.claim_target_dispatch",
			"repository.add_admitted",
			"repository.advance_target",
			"poll claim",
			"pending Add",
			"pending response",
			"direct Add",
			"refresh Add",
			"unbound Add",
		} {
			if later && (stopAfter == "refresh Add" || stopAfter == "unbound Add" || stopAfter == "direct Add") {
				continue
			}
			t.Run(fmt.Sprintf("later=%t/%s", later, stopAfter), func(t *testing.T) {
				checkPrecallRestart(t, bind, openStore, later, stopAfter)
			})
		}
	}
}

func checkPrecallRestart(t *testing.T, bind OpBindingFunc, openStore restartOpen, later bool, stopAfter string) {
	ctx := t.Context()
	dir := t.TempDir()
	poll := stopAfter == "poll claim"
	uncommitted := stopAfter == "pending response"
	pending := uncommitted || stopAfter == "pending Add"
	refresh := stopAfter == "refresh Add"
	unbound := stopAfter == "unbound Add"
	terminal := refresh || unbound || pending || stopAfter == "repository.add_admitted" || stopAfter == "repository.advance_target"
	entry := "flow.request_credentials"
	if poll {
		entry = "flow.request_deferred_credential"
	}
	fixture := restartFixture{t: t, dir: dir, bind: bind, openStore: openStore, issuer: scenario.NewHost(t), later: later, poll: poll, terminal: terminal, refresh: refresh, unbound: unbound}
	start := fixture.start
	writer, repo, fault := start()
	namespace, err := repo.AdmissionNamespace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	created, err := repo.AllocateAdmission(ctx, storage.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), Kind: storage.AdmissionInitial, NotAfter: time.Now().Add(time.Hour).UTC()}, storage.AdmissionPolicy{})
	if err != nil || created.Status != storage.AdmissionActive {
		t.Fatalf("admission = %+v, %v", created, err)
	}
	ref := created.Admission.Ref
	if stopAfter == "direct Add" {
		checkDirectRestart(t, writer, repo, ref, fault, func() (recoveryImage, restartRepository) { next, reopened, _ := start(); return next, reopened }, dir)
		return
	}
	flow := writer.handle(writer.must(writer.wallet, "oid4vci.receive_offer_admitted", map[string]any{"offer_url": restartOffer, "admission": batchAdmissionInput(ref)}))
	writer.must(flow, "flow.request_token", map[string]any{"tx_code": ""})
	var hostKey [32]byte
	if _, err := rand.Read(hostKey[:]); err != nil {
		t.Fatal(err)
	}
	pair := filepath.Join(dir, "candidate.db") + " " + filepath.Join(dir, "keys.json")
	authenticate := func(raw []byte, pair string) []byte {
		mac := hmac.New(sha256.New, hostKey[:])
		mac.Write([]byte(ref.Namespace + " " + ref.ID + " " + pair))
		mac.Write(raw)
		return mac.Sum(nil)
	}
	if refresh {
		writer.must(flow, "flow.request_credentials", struct{}{})
		rows, err := repo.List(ctx)
		if err != nil || len(rows) != 2 {
			t.Fatalf("refresh seed rows: %d, %v", len(rows), err)
		}
		created, err = repo.AllocateAdmission(ctx, storage.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(2), Kind: storage.AdmissionRefresh, Dataset: rows[0].Dataset, NotAfter: time.Now().Add(time.Hour).UTC()}, storage.AdmissionPolicy{})
		if err != nil || created.Status != storage.AdmissionActive || created.Admission.GrantVersion == 0 {
			t.Fatalf("refresh admission: %+v, %v", created, err)
		}
		ref = created.Admission.Ref
		flow = writer.handle(writer.must(writer.wallet, "oid4vci.begin_refresh_admitted", map[string]any{"admission": batchAdmissionInput(ref)}))
	}
	var competing, competingTag []byte
	if !later && stopAfter == "repository.reserve_target" {
		competitor := writer.handle(writer.must(writer.wallet, "oid4vci.receive_offer_admitted", map[string]any{"offer_url": restartOffer, "admission": batchAdmissionInput(ref)}))
		writer.must(competitor, "flow.request_token", map[string]any{"tx_code": ""})
		competing, err = scenario.Decode[[]byte](writer.must(competitor, "flow.checkpoint", struct{}{})[0])
		if err != nil {
			t.Fatal(err)
		}
		competingTag = authenticate(competing, pair)
	}

	var historical, historicalTag []byte
	if later {
		writer.must(flow, "flow.request_credentials", struct{}{})
		historical, err = scenario.Decode[[]byte](writer.must(flow, "flow.checkpoint", struct{}{})[0])
		if err != nil {
			t.Fatal(err)
		}
		historicalTag = authenticate(historical, pair)
		writer.must(flow, "flow.request_deferred_credential", struct{}{})
	}
	if poll {
		writer.must(flow, "flow.request_credentials", struct{}{})
	}
	if pending {
		*fault = "before Add"
		if _, err := writer.invoke(ctx, flow, entry, struct{}{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("saving pending response: %v", err)
		}
	}
	raw, err := scenario.Decode[[]byte](writer.must(flow, "flow.checkpoint", struct{}{})[0])
	if err != nil {
		t.Fatal(err)
	}

	tag := authenticate(raw, pair)
	var saved struct {
		FlowID      string
		TargetIndex int
		Issuance    *issuance.Record
	}
	if err := json.Unmarshal(raw, &saved); err != nil || saved.FlowID == "" {
		t.Fatalf("saved Flow identity: %v", err)
	}
	query := storage.TargetRequest{Ref: ref, FlowID: saved.FlowID, Entry: storage.EntryRequest, Observed: storage.TargetAt{Position: saved.TargetIndex}}
	before := journalOf(t, dir)
	*fault = stopAfter
	if poll {
		*fault = "repository.claim_target_dispatch"
		query.Entry = storage.EntryDeferred
	}
	if pending || refresh || unbound {
		*fault = "repository.add_admitted"
	}
	if uncommitted {
		*fault = "before Add"
	}
	if out, err := writer.invoke(ctx, flow, entry, struct{}{}); !errors.Is(err, context.Canceled) || len(out) != 0 {
		t.Fatalf("fault at %s = %s, %v", stopAfter, out, err)
	}
	rowsBefore, err := repo.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := repo.ReserveTarget(ctx, query)
	if err != nil {
		t.Fatal(err)
	}
	wrongFlow := query
	wrongFlow.FlowID = "different-flow"

	var child issuance.ID
	if decision.Slot != nil {
		child = decision.Slot.Child.ID
	}
	holderID := key.AllocationID(storage.IssuanceKeyOwner(child) + "/holder")
	prepared, hadPrepare, err := repo.LookupKeyAllocation(ctx, holderID)
	if err != nil {
		t.Fatal(err)
	}
	if stopAfter == "repository.reserve_target" && (decision.Slot == nil || decision.Slot.Phase != storage.TargetReserved || hadPrepare) {
		t.Fatalf("reservation boundary: decision=%+v, prepared=%t", decision, hadPrepare)
	}
	if stopAfter == "repository.begin_key_allocation" && (!hadPrepare || prepared.State != storage.KeyAllocationPending || len(prepared.Keys) != 0) {
		t.Fatalf("Prepare boundary did not commit just the Spec: %+v, %t", prepared, hadPrepare)
	}

	// Keep public material only for the identity assertion after restart.
	originalPublic := maps.Clone(writer.host.Host.Keys)

	writer.stop()

	next, reopened, nextFault := start()
	defer next.stop()
	if hmac.Equal(tag, authenticate(raw, filepath.Join(dir, "candidate.db")+" "+filepath.Join(t.TempDir(), "other-keys.json"))) {
		t.Fatal("checkpoint authenticated against another fixture store pair")
	}
	if !hmac.Equal(tag, authenticate(raw, pair)) {
		t.Fatal("checkpoint authentication failed")
	}
	observation, err := reopened.GetAdmission(ctx, ref)
	if err != nil || observation.Admission.Ref != ref {
		t.Fatalf("reopened admission = %+v, %v", observation, err)
	}
	if _, err := reopened.ReserveTarget(ctx, wrongFlow); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("different Flow decision = %v", err)
	}

	wrongNamespace := query
	wrongNamespace.Ref.Namespace = strings.Repeat("0", len(ref.Namespace))
	if wrongNamespace.Ref.Namespace == ref.Namespace {
		wrongNamespace.Ref.Namespace = strings.Repeat("1", len(ref.Namespace))
	}
	if _, err := reopened.ReserveTarget(ctx, wrongNamespace); !errors.Is(err, storage.ErrAdmissionClosed) {
		t.Fatalf("cross-namespace resolution = %v", err)
	}

	if saved.Issuance != nil {
		for _, member := range saved.Issuance.BoundKeys {
			next.host.Host.Keys[member.ID] = member
		}
	}
	restored := next.handle(next.must(next.wallet, "oid4vci.restore", map[string]any{"raw": raw}))
	if historical != nil {
		if !hmac.Equal(historicalTag, authenticate(historical, pair)) {
			t.Fatal("historical checkpoint authentication failed")
		}
		previous := next.handle(next.must(next.wallet, "oid4vci.restore", map[string]any{"raw": historical}))
		counters := maps.Clone(next.host.calls)
		next.must(previous, "flow.request_deferred_credential", struct{}{})
		for _, effect := range []string{"http.round_trip", "https://issuer.example/deferred", "key_store.allocate", "key_store.sign", "repository.add_admitted", "repository.put_issuance_end_admitted", "repository.advance_target"} {
			if counters[effect] != next.host.calls[effect] {
				t.Fatalf("historical poll repeated %s: %v -> %v", effect, counters, next.host.calls)
			}
		}
	}
	committed := journalOf(t, dir)
	if !later && stopAfter == "repository.reserve_target" {
		if !hmac.Equal(competingTag, authenticate(competing, pair)) {
			t.Fatal("competing checkpoint authentication failed")
		}
		competitor := next.handle(next.must(next.wallet, "oid4vci.restore", map[string]any{"raw": competing}))
		if _, err := next.invoke(ctx, competitor, entry, struct{}{}); !errors.Is(err, wallet.ErrConflict) {
			t.Fatalf("a different authenticated Flow resumed the reserved child: %v", err)
		}

		*nextFault = "stale writer"
		_, err := next.invoke(ctx, restored, entry, struct{}{})
		*nextFault = ""
		if !errors.Is(err, storage.ErrStaleWriter) && (err == nil || !strings.Contains(err.Error(), "writer generation 1")) {
			t.Fatalf("stale writer received %v", err)
		}
		if next.host.calls["key_store.allocate"] != 0 || next.host.calls["key_store.sign"] != 0 || next.host.calls["https://issuer.example/credential"] != 0 || !reflect.DeepEqual(committed, journalOf(t, dir)) {
			t.Fatalf("stale writer caused an effect: %v", next.host.calls)
		}
	}
	reopenedDecision, err := reopened.ReserveTarget(ctx, query)
	if err != nil || !reflect.DeepEqual(decision, reopenedDecision) {
		t.Fatalf("Repository decision on reopen: before %+v, after %+v, %v", decision, reopenedDecision, err)
	}
	t.Logf("bbolt reopened at position %d (saved %d), child=%s action=%d disposition=%d reason=%d; journal allocations=%d", reopenedDecision.Position, saved.TargetIndex, child, reopenedDecision.Action, reopenedDecision.Disposition, reopenedDecision.Reason, len(committed.Allocations))
	_, resumeErr := next.invoke(ctx, restored, entry, struct{}{})
	after := journalOf(t, dir)
	wantAdds, wantNotifications := 0, 0
	if uncommitted {
		wantAdds = 1
		wantNotifications = 1
	}
	if next.host.calls["https://issuer.example/token"] != 0 || next.host.calls["https://issuer.example/notification"] != wantNotifications || next.host.calls["repository.add_admitted"] != wantAdds {
		t.Fatalf("resume repeated exchange or Add: %v", next.host.calls)
	}
	if !uncommitted && (terminal || poll || stopAfter == "repository.claim_target_dispatch") {
		for _, effect := range []string{"key_store.generate", "key_store.allocate", "key_store.sign", "key_store.release", "key_store.retire", "key_store.delete"} {
			if next.host.calls[effect] != 0 {
				t.Fatalf("resume repeated %s: %v", effect, next.host.calls)
			}
		}
	}
	if stopAfter == "repository.advance_target" && (next.host.calls["repository.put_issuance_end_admitted"] != 0 || next.host.calls["repository.advance_target"] != 0) {
		t.Fatalf("advanced occurrence repeated End or advance: %v", next.host.calls)
	}

	if terminal {
		rows, err := reopened.List(ctx)
		wantRows := 2 + 2*saved.TargetIndex
		if refresh {
			wantRows += 2
		}
		if unbound {
			wantRows = 1
		}
		if err != nil || resumeErr != nil || !uncommitted && !reflect.DeepEqual(rowsBefore, rows) ||
			len(rows) != wantRows || uncommitted && len(rowsBefore) != wantRows-2 || next.host.calls["https://issuer.example/credential"] != 0 ||
			next.host.calls["key_store.allocate"] != 0 || next.host.calls["key_store.sign"] != wantNotifications {
			t.Fatalf("terminal replay returned %v, rows %d -> %d, calls %v, list error %v", resumeErr, len(rowsBefore), len(rows), next.host.calls, err)
		}
		rowsBefore = rows
	} else if poll || stopAfter == "repository.claim_target_dispatch" {
		if resumeErr == nil || !strings.Contains(resumeErr.Error(), "dispatch outcome is unknown") {
			t.Fatalf("unknown dispatch did not hold: %v", resumeErr)
		}
		held, err := reopened.ReserveTarget(ctx, query)
		if err != nil || !reflect.DeepEqual(reopenedDecision, held) || held.Reason != storage.ReasonDispatchUnknown {
			t.Fatalf("unknown dispatch changed decision: %+v -> %+v, %v", reopenedDecision, held, err)
		}
		if next.host.calls["https://issuer.example/credential"] != 0 || next.host.calls["https://issuer.example/deferred"] != 0 || next.host.calls["key_store.allocate"] != 0 || next.host.calls["key_store.sign"] != 0 || !reflect.DeepEqual(after, committed) {
			t.Fatalf("unknown dispatch retried effects: %v", next.host.calls)
		}
	} else if resumeErr == nil || !strings.Contains(resumeErr.Error(), "synthetic issuer result unknown") || next.host.calls["https://issuer.example/credential"] != 1 || next.host.calls["key_store.allocate"] != 1 {
		t.Fatalf("resume = %v, calls %v; want one issuer attempt", resumeErr, next.host.calls)
	}
	difference := 1
	if poll || pending || unbound {
		difference = 0
	}
	if len(after.Allocations) != len(before.Allocations)+difference {
		t.Fatalf("allocations = %v, before %v", after.Allocations, before.Allocations)
	}
	if unbound {
		receipt, found, err := reopened.LookupAddReceipt(ctx, ref, child)
		if err != nil || !found || len(receipt.Credentials) != 1 {
			t.Fatalf("unbound receipt = %+v, %t, %v", receipt, found, err)
		}
		t.Logf("unbound Add receipt retained at dataset %s, calls=%v", receipt.Dataset, next.host.calls)
	}
	for id, batch := range after.Allocations {
		if _, existed := before.Allocations[id]; existed && (!poll && !pending || child == "" || id != key.AllocationID(storage.IssuanceKeyOwner(child)+"/holder")) {
			continue
		}
		if batch.Spec == nil || batch.Spec.Count != 2 || len(batch.Keys) != 2 || !strings.HasSuffix(string(id), "/holder") {
			t.Fatalf("holder %s = %+v", id, batch)
		}
		if hadPrepare && (id != holderID || !prepared.Spec.Equal(*batch.Spec)) {
			t.Fatalf("reopened batch did not keep the prepared identity and Spec: %s %+v, preparation %+v", id, *batch.Spec, prepared)
		}
		if original, exists := committed.Allocations[id]; exists && !reflect.DeepEqual(original, batch) {
			t.Fatalf("holder changed after reopening: %+v -> %+v", original, batch)
		}
		stored, found, err := reopened.LookupKeyAllocation(ctx, id)
		if err != nil || !found || child != "" && stored.Owner != storage.IssuanceKeyOwner(child) || !reflect.DeepEqual(stored.Keys, batch.Keys) || !stored.Spec.Equal(*batch.Spec) {
			t.Fatalf("reopened holder ownership = %+v, %t, %v", stored, found, err)
		}
		refs, err := next.host.keys.Allocate(ctx, id, *batch.Spec)
		if err != nil || len(refs) != 2 {
			t.Fatalf("journal replay = %d, %v", len(refs), err)
		}
		for i, member := range refs {
			message := []byte("reopened holder")
			signature, err := next.host.keys.Sign(ctx, member.ID, member.Algorithm, message)
			if original, known := originalPublic[member.ID]; known && !slices.Equal(original.Public.JWK(), member.Public.JWK()) {
				t.Fatalf("reopened member %s has a different public key", member.ID)
			}
			if member.ID != batch.Keys[i] || err != nil || member.VerifySignature(message, signature) != nil {
				t.Fatalf("reopened member %d cannot sign as %s: %v", i, batch.Keys[i], err)
			}
		}
		if !reflect.DeepEqual(after, journalOf(t, dir)) {
			t.Fatal("journal replay changed the physical batch")
		}
		if terminal {
			holderChild := issuance.ID(strings.TrimPrefix(stored.Owner, "issuance/"))
			receipt, found, err := reopened.LookupAddReceipt(ctx, ref, holderChild)
			if err != nil || !found || len(receipt.Credentials) != 2 {
				t.Fatalf("committed receipt = %+v, %t, %v", receipt, found, err)
			}
			if refresh && (receipt.Dataset != created.Admission.Dataset || receipt.GrantID != created.Admission.GrantID || receipt.GrantVersion <= created.Admission.GrantVersion) {
				t.Fatalf("refresh receipt lost original grant association: %+v, admission %+v", receipt, created.Admission)
			}
			retired := false
			for _, row := range rowsBefore {
				if row.BoundKey != refs[0].ID {
					continue
				}
				if row.Dataset != receipt.Dataset || row.AddedVersion == 0 {
					t.Fatalf("stored record does not name receipt: %+v", row)
				}
				next.must(next.wallet, "credentials.delete", map[string]any{"id": credential.IDFromRaw(row.Raw)})
				next.must(next.wallet, "wallet.reconcile_key_cleanup", struct{}{})
				retired = true
				message := []byte("retained sibling after individual retirement")
				if _, err := next.host.keys.Sign(ctx, refs[0].ID, refs[0].Algorithm, message); !errors.Is(err, key.ErrInvalidated) {
					t.Fatalf("retired key sign = %v", err)
				}
				signature, err := next.host.keys.Sign(ctx, refs[1].ID, refs[1].Algorithm, message)
				if err != nil || refs[1].VerifySignature(message, signature) != nil || next.host.calls["key_store.retire"] != 1 {
					t.Fatalf("sibling did not survive individual retirement: %v, calls %v", err, next.host.calls)
				}
			}
			if !retired {
				t.Fatalf("no credential record adopted holder member %s", refs[0].ID)
			}
			t.Logf("Add receipt dataset=%s grant=%s version=%d", receipt.Dataset, receipt.GrantID, receipt.GrantVersion)
		}
		t.Logf("reopened repository and journal; owner=%s spec=%+v members=%v resume=%v calls=%v", stored.Owner, *batch.Spec, batch.Keys, resumeErr, next.host.calls)
	}
}

type restartRepository interface {
	storage.AdmissionRepository
	io.Closer
}

type restartOpen func(t *testing.T, path string, existing bool) restartRepository

type restartFixture struct {
	t                                       *testing.T
	dir                                     string
	bind                                    OpBindingFunc
	openStore                               restartOpen
	issuer                                  *scenario.Host
	image, writes                           int
	later, poll, terminal, refresh, unbound bool
	rollover                                bool
	issuerURL                               string
	selectors                               []string
	added                                   []issuance.ID
	notifications                           []string
}

func (f *restartFixture) start() (recoveryImage, restartRepository, *string) {
	var fault string
	t := f.t
	t.Helper()
	f.image++
	repo := f.openStore(t, filepath.Join(f.dir, "candidate.db"), f.image != 1)
	fixture := &batchIssuer{Host: scenario.NewHost(t), capacity: 2, unbound: f.unbound}
	fixture.Repository = repo
	fixture.Private, fixture.Public, fixture.Certificate, fixture.Root = f.issuer.Private, f.issuer.Public, f.issuer.Certificate, f.issuer.Root
	h := &recoveryHost{Host: fixture.Host, keys: keyjournal.New(filepath.Join(f.dir, "keys.json")), close: repo.Close, calls: map[string]int{}}
	repository, err := abi.CandidateRepositoryHost(repo, func(r storage.Repository) func(context.Context, string, []byte) (any, error) {
		return func(ctx context.Context, method string, raw []byte) (any, error) {
			return scenario.RepositoryOutput(ctx, r, method, raw)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	host := func(ctx context.Context, method string, raw []byte) ([]byte, error) {
		h.calls[method]++
		var out []byte
		var err error
		switch {
		case fault == "before Add" && method == "repository.add_admitted":
			fault = ""
			return abi.Marshal(abi.Response{Error: abi.NewError(context.Canceled)})
		case strings.HasPrefix(method, "repository."):
			if fault == "stale writer" && method == "repository.reserve_target" {
				req, err := scenario.Decode[abi.RepositoryRequest](raw)
				if err != nil {
					t.Fatal(err)
				}
				var resolution map[string]json.RawMessage
				if err := json.Unmarshal(req.Input, &resolution); err != nil {
					t.Fatal(err)
				}
				resolution["generation"] = json.RawMessage("1")
				req.Input, err = abi.Marshal(resolution)
				if err != nil {
					t.Fatal(err)
				}
				raw, err = abi.Marshal(req)
				if err != nil {
					t.Fatal(err)
				}
			}
			out, err = repository(ctx, method, raw)
		case strings.HasPrefix(method, "key_store."):
			out, err = h.journalCall(ctx, method, raw)
		case method == "http.round_trip":
			req, decodeErr := scenario.Decode[abi.Request](raw)
			if decodeErr != nil {
				return nil, decodeErr
			}
			var request struct {
				URL  string `json:"url"`
				Body []byte `json:"body"`
			}
			if decodeErr := json.Unmarshal(req.Input, &request); decodeErr != nil {
				return nil, decodeErr
			}
			h.calls[request.URL]++
			var response any
			var callErr error
			switch {
			case f.refresh && strings.HasSuffix(request.URL, "/token"):
				response, callErr = abiHTTPResponse(map[string]any{"access_token": "secret", "refresh_token": fmt.Sprintf("refresh-%d", f.writes), "token_type": "DPoP", "authorization_details": []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"dataset"}}}})
				f.writes++
			case f.later && strings.HasSuffix(request.URL, "/token"):
				response, callErr = abiHTTPResponse(map[string]any{"access_token": "secret", "token_type": "DPoP", "authorization_details": []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"dataset", "second"}}}})
			case request.URL == "https://issuer.example/.well-known/openid-credential-issuer":
				response, callErr = fixture.roundTrip(req.Input)
				if callErr == nil {
					encoded, err := abi.Marshal(response)
					if err != nil {
						t.Fatal(err)
					}
					var metadata struct {
						Body []byte `json:"body"`
					}
					if err := json.Unmarshal(encoded, &metadata); err != nil {
						t.Fatal(err)
					}
					var document map[string]any
					if err := json.Unmarshal(metadata.Body, &document); err != nil {
						t.Fatal(err)
					}
					document["deferred_credential_endpoint"] = "https://issuer.example/deferred"
					document["notification_endpoint"] = "https://issuer.example/notification"
					response, callErr = abiHTTPResponse(document)
				}
			case request.URL == "https://issuer.example/credential":
				if f.rollover {
					var body struct {
						Selector string `json:"credential_identifier"`
					}
					if err := json.Unmarshal(request.Body, &body); err != nil {
						t.Fatal(err)
					}
					f.selectors = append(f.selectors, body.Selector)
					return f.callProcessIssuer(ctx, "/credential", request.Body, fixture.Keys)
				}
				if !f.rollover && (!f.later || f.writes != 0) && !f.terminal && !f.poll {
					return abi.Marshal(abi.Response{Error: abi.NewError(fmt.Errorf("%w: synthetic issuer result unknown", wallet.ErrUnavailable))})
				}
				if !f.rollover && (f.later && f.writes == 0 || f.poll) {
					f.writes++
					response = map[string]any{"status_code": 202, "header": map[string][]string{"Content-Type": {"application/json"}}, "body": []byte(`{"transaction_id":"first","interval":0.000001}`)}
					break
				}
				fallthrough
			case request.URL == "https://issuer.example/deferred":
				var members []string
				for id := range fixture.Keys {
					members = append(members, id)
				}
				slices.Sort(members)
				var credentials []map[string]string
				for _, id := range members {
					credentials = append(credentials, map[string]string{"credential": string(fixture.Raw("issued-"+id, id))})
				}
				if f.unbound {
					credentials = append(credentials, map[string]string{"credential": string(fixture.Raw("unbound", ""))})
				}
				response, callErr = abiHTTPResponse(map[string]any{"credentials": credentials, "notification_id": "notice-" + strings.Join(members, "-")})
			case request.URL == "https://issuer.example/notification":
				if f.rollover {
					var body struct {
						ID string `json:"notification_id"`
					}
					if err := json.Unmarshal(request.Body, &body); err != nil {
						t.Fatal(err)
					}
					f.notifications = append(f.notifications, body.ID)
					return f.callProcessIssuer(ctx, "/notification", request.Body, nil)
				}
				response = map[string]any{"status_code": 204, "header": map[string][]string{}, "body": []byte{}}
			default:
				response, callErr = fixture.roundTrip(req.Input)
			}
			if callErr != nil {
				return nil, callErr
			}
			body, marshalErr := abi.Marshal(response)
			if marshalErr != nil {
				return nil, marshalErr
			}
			out, err = abi.Marshal(abi.Response{Output: body})
		default:
			out, err = fixture.Serve(ctx, method, raw)
		}
		if err == nil && method == "key_store.allocate" {
			var result abi.Response
			if err := abi.Unmarshal(out, &result); err != nil {
				t.Fatal(err)
			}
			if result.Error == nil {
				refs, err := scenario.Decode[[]key.Ref](result.Output)
				if err != nil {
					t.Fatal(err)
				}
				req, err := scenario.Decode[abi.Request](raw)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(req.Input), "/holder") {
					clear(fixture.Keys)
					for _, ref := range refs {
						fixture.Keys[ref.ID] = ref
					}
				}
			}
		}
		if f.rollover && method == "repository.add_admitted" && err == nil {
			req, err := scenario.Decode[abi.RepositoryRequest](raw)
			if err != nil {
				t.Fatal(err)
			}
			var body struct {
				Issuance issuance.ID `json:"issuance_id"`
			}
			if err := json.Unmarshal(req.Input, &body); err != nil {
				t.Fatal(err)
			}
			f.added = append(f.added, body.Issuance)
		}

		if err == nil && method == fault {
			var response abi.Response
			if err := abi.Unmarshal(out, &response); err != nil {
				t.Fatal(err)
			}
			if response.Error != nil {
				t.Fatalf("fault boundary %s failed before commit: %v", method, response.Error)
			}
			if method == "repository.reserve_target" {
				var resolution struct {
					Slot *struct{} `json:"slot"`
				}
				if err := json.Unmarshal(response.Output, &resolution); err != nil {
					t.Fatal(err)
				}
				if resolution.Slot == nil {
					return out, nil
				}
			}
			fault = ""
			return abi.Marshal(abi.Response{Error: abi.NewError(context.Canceled)})
		}
		return out, err
	}
	port := fmt.Sprintf("precall-%d", f.image)
	r := recoveryImage{t: t, host: h, client: scenario.OpClient{T: t, Call: f.bind(t, map[string]abi.HostFunc{port: host})}}
	r.wallet = r.handle(r.must(0, "open", map[string]any{"repository_version": abi.CandidateRevision, "batch_size": 2, "ports": map[string]string{"repository": port, "keys": port, "http": port, "roots": port, "wallet_attester": port, "key_attester": port}, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": port}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
	return r, repo, &fault
}

// Direct issuance has no protocol Flow checkpoint. The driver keeps its original
// batch and observes the committed receipt when a fresh Wallet reconciles the End.
func checkDirectRestart(t *testing.T, writer recoveryImage, repo restartRepository, ref issuance.AdmissionRef, fault *string, reopen func() (recoveryImage, restartRepository), dir string) {
	t.Helper()
	ctx := t.Context()
	is := writer.handle(writer.must(writer.wallet, "issuances.begin_admitted", map[string]any{"credential_issuer": "https://issuer.example", "types": []string{"degree"}, "admission": batchAdmissionInput(ref)}))
	spec := key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding}
	refs, err := scenario.Decode[[]key.Ref](writer.must(writer.wallet, "issuances.bind_keys", map[string]any{"issuance": is, "spec": spec})[0])
	if err != nil || len(refs) != 2 {
		t.Fatalf("direct holder batch = %d, %v", len(refs), err)
	}
	batch := wallet.Batch{Format: "dc+sd-jwt", ConfigurationID: "degree", Credentials: [][]byte{writer.host.Raw("direct-first", refs[0].ID), writer.host.Raw("direct-second", refs[1].ID)}}
	journal := journalOf(t, dir)
	if len(journal.Allocations) != 1 {
		t.Fatalf("direct holder journal: %+v", journal)
	}
	var child issuance.ID
	for id := range journal.Allocations {
		allocation, found, err := repo.LookupKeyAllocation(ctx, id)
		if err != nil || !found {
			t.Fatalf("direct holder allocation: %t, %v", found, err)
		}
		child = issuance.ID(strings.TrimPrefix(allocation.Owner, "issuance/"))
	}
	*fault = "repository.add_admitted"
	if _, err := writer.invoke(ctx, writer.wallet, admittedBatchOp, map[string]any{"issuance": is, "admission": batchAdmissionInput(ref), "batch": batch}); !errors.Is(err, context.Canceled) {
		t.Fatalf("direct Add reply = %v", err)
	}
	receipt, found, err := repo.LookupAddReceipt(ctx, ref, child)
	if err != nil || !found || len(receipt.Credentials) != 2 {
		t.Fatalf("direct Add receipt before closing: %+v, %t, %v", receipt, found, err)
	}
	writer.stop()
	next, reopened := reopen()
	defer next.stop()
	next.must(next.wallet, "wallet.reconcile_key_cleanup", struct{}{})
	again, found, err := reopened.LookupAddReceipt(ctx, ref, child)
	if err != nil || !found || !reflect.DeepEqual(again, receipt) || !reflect.DeepEqual(journal, journalOf(t, dir)) || next.host.calls["repository.add_admitted"] != 0 || next.host.calls["key_store.allocate"] != 0 || next.host.calls["http.round_trip"] != 0 {
		t.Fatalf("direct receipt after reopen: %+v, %t, %v, calls %v", again, found, err, next.host.calls)
	}
	for _, member := range refs {
		message := []byte("direct issuance after reopen")
		signature, err := next.host.keys.Sign(ctx, member.ID, member.Algorithm, message)
		if err != nil || member.VerifySignature(message, signature) != nil {
			t.Fatalf("direct holder %s could not sign: %v", member.ID, err)
		}
	}
	t.Logf("reopened direct issuance %s and retained receipt for dataset %s; calls=%v", child, again.Dataset, next.host.calls)
}

type processIssuerRequest struct {
	Body    []byte
	Holders []string
}

func (f *restartFixture) callProcessIssuer(ctx context.Context, path string, body []byte, holders map[string]key.Ref) (_ []byte, err error) {
	ids := slices.Sorted(maps.Keys(holders))
	data, err := json.Marshal(processIssuerRequest{Body: body, Holders: ids})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.issuerURL+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := response.Body.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close external fixture response: %w", closeErr))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("external fixture returned HTTP %d", response.StatusCode)
	}
	return io.ReadAll(response.Body)
}

type processCheckpoint struct {
	Raw []byte
	Ref issuance.AdmissionRef
	Tag []byte
}

func (s processCheckpoint) authenticate(secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	// hash.Hash.Write never returns an error.
	mac.Write(fmt.Appendln(nil, s.Ref.Namespace, s.Ref.ID))
	mac.Write(s.Raw)
	return mac.Sum(nil)
}

type processOracle struct {
	PID     int
	FlowID  string
	First   storage.AddReceipt
	Rows    []credential.Record
	Second  issuance.ID
	Holders map[string]key.Ref
}

func checkProcessRestart(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	issuer := scenario.NewHost(t)
	var reportsMu sync.Mutex
	var selectors, notices []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request processIssuerRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		reportsMu.Lock()
		defer reportsMu.Unlock()
		var output any
		var response abi.Response
		switch r.URL.Path {
		case "/credential":
			var body struct {
				Selector string `json:"credential_identifier"`
			}
			if err := json.Unmarshal(request.Body, &body); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			selectors = append(selectors, body.Selector)
			if body.Selector == "second" {
				response.Error = abi.NewError(fmt.Errorf("%w: second issuer result unknown", wallet.ErrUnavailable))
				break
			}
			if body.Selector != "dataset" || len(request.Holders) != 2 {
				http.Error(w, "unexpected target or holder batch", 400)
				return
			}
			var credentials []map[string]string
			for _, id := range request.Holders {
				credentials = append(credentials, map[string]string{"credential": string(issuer.Raw("external-"+id, id))})
			}
			var err error
			output, err = abiHTTPResponse(map[string]any{"credentials": credentials, "notification_id": "first-receipt"})
			if err != nil {
				t.Errorf("encode external fixture credentials: %v", err)
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		case "/notification":
			var body struct {
				ID string `json:"notification_id"`
			}
			if err := json.Unmarshal(request.Body, &body); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			notices = append(notices, body.ID)
			output = map[string]any{"status_code": 204, "header": map[string][]string{}, "body": []byte{}}
		default:
			http.NotFound(w, r)
			return
		}
		if response.Error == nil {
			var err error
			response.Output, err = abi.Marshal(output)
			if err != nil {
				t.Errorf("encode external fixture output: %v", err)
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		wire, err := abi.Marshal(response)
		if err != nil {
			t.Errorf("encode external fixture response: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, err := w.Write(wire); err != nil {
			t.Errorf("write external fixture response: %v", err)
		}
	}))
	defer server.Close()
	writeProcessFixture(t, filepath.Join(dir, "issuer.json"), struct{ Certificate, Root []byte }{issuer.Certificate, issuer.Root})
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	test, _, _ := strings.Cut(t.Name(), "/")
	for _, phase := range []string{"save", "resume"} {
		cmd := exec.CommandContext(t.Context(), executable, "-test.run=^"+test+"$", "-test.v")
		cmd.Env = append(os.Environ(), "VCKNOTS_PRECALL_PHASE="+phase, "VCKNOTS_PRECALL_DIR="+dir, "VCKNOTS_PRECALL_SECRET="+hex.EncodeToString(secret[:]), "VCKNOTS_PRECALL_ISSUER="+server.URL)
		output, err := cmd.CombinedOutput()
		t.Logf("%s subprocess:\n%s", phase, output)
		if err != nil {
			t.Fatalf("%s subprocess: %v", phase, err)
		}
	}
	reportsMu.Lock()
	defer reportsMu.Unlock()
	if !slices.Equal(selectors, []string{"dataset", "second"}) || !slices.Equal(notices, []string{"first-receipt"}) {
		t.Fatalf("external issuer effects across both processes: selectors=%v notifications=%v", selectors, notices)
	}
	t.Logf("external issuer pid=%d observed selectors=%v, notifications=%v across both phases", os.Getpid(), selectors, notices)
}

func runProcessRestart(t *testing.T, bind OpBindingFunc, openStore restartOpen, dir, phase string) {
	t.Helper()
	secret, err := hex.DecodeString(os.Getenv("VCKNOTS_PRECALL_SECRET"))
	if err != nil || len(secret) != 32 || dir == "" {
		t.Fatalf("invalid subprocess context: %v", err)
	}
	f := restartFixture{t: t, dir: dir, bind: bind, openStore: openStore, issuer: scenario.NewHost(t), later: true, rollover: true, issuerURL: os.Getenv("VCKNOTS_PRECALL_ISSUER")}
	var issuerTrust struct{ Certificate, Root []byte }
	readProcessFixture(t, filepath.Join(dir, "issuer.json"), &issuerTrust)
	f.issuer.Certificate, f.issuer.Root = issuerTrust.Certificate, issuerTrust.Root

	if phase == "resume" {
		f.image = 1
	}
	image, repo, _ := f.start()
	defer image.stop()
	ctx := t.Context()
	namespace, err := repo.AdmissionNamespace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkpointPath := filepath.Join(dir, "checkpoint.json")
	oraclePath := filepath.Join(dir, "oracle.json")
	const entry = "flow.request_credentials"

	if phase == "save" {
		result, err := repo.AllocateAdmission(ctx, storage.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), Kind: storage.AdmissionInitial, NotAfter: time.Now().Add(time.Hour).UTC()}, storage.AdmissionPolicy{})
		if err != nil || result.Status != storage.AdmissionActive {
			t.Fatalf("admission: %+v, %v", result, err)
		}
		ref := result.Admission.Ref
		flow := image.handle(image.must(image.wallet, "oid4vci.receive_offer_admitted", map[string]any{"offer_url": restartOffer, "admission": batchAdmissionInput(ref)}))
		image.must(flow, "flow.request_token", map[string]any{"tx_code": ""})
		raw, err := scenario.Decode[[]byte](image.must(flow, "flow.checkpoint", struct{}{})[0])
		if err != nil {
			t.Fatal(err)
		}
		saved := processCheckpoint{Raw: raw, Ref: ref}
		saved.Tag = saved.authenticate(secret)
		writeProcessFixture(t, checkpointPath, saved)
		var state struct {
			FlowID      string
			TargetIndex int
		}
		if err := json.Unmarshal(raw, &state); err != nil || state.FlowID == "" || state.TargetIndex != 0 {
			t.Fatalf("position zero checkpoint: %+v, %v", state, err)
		}

		out, err := image.invoke(ctx, flow, entry, struct{}{})
		if err == nil || !strings.Contains(err.Error(), "second issuer result unknown") || len(out) != 0 {
			t.Fatalf("one pre-call request: %s, %v", out, err)
		}
		if !slices.Equal(f.selectors, []string{"dataset", "second"}) || len(f.added) != 1 || len(f.notifications) != 1 {
			t.Fatalf("first request effects: selectors=%v Adds=%v notifications=%v", f.selectors, f.added, f.notifications)
		}
		first, found, err := repo.LookupAddReceipt(ctx, ref, f.added[0])
		if err != nil || !found || len(first.Credentials) != 2 {
			t.Fatalf("predecessor receipt: %+v, %t, %v", first, found, err)
		}
		rows, err := repo.List(ctx)
		if err != nil || len(rows) != 2 {
			t.Fatalf("predecessor rows: %d, %v", len(rows), err)
		}
		for _, row := range rows {
			if !slices.Contains(first.Credentials, credential.IDFromRaw(row.Raw)) || row.Dataset != first.Dataset || row.AddedVersion == 0 {
				t.Fatalf("predecessor incarnation: %+v", row)
			}
		}
		decision, err := repo.ReserveTarget(ctx, storage.TargetRequest{Ref: ref, FlowID: state.FlowID, Entry: storage.EntryRequest, Observed: storage.TargetAt{Position: 1}})
		if err != nil || decision.Slot == nil || decision.Reason != storage.ReasonDispatchUnknown || decision.Slot.Child.ID == first.Issuance {
			t.Fatalf("successor decision: %+v, %v", decision, err)
		}
		if len(image.host.Host.Keys) != 2 {
			t.Fatal("successor has no holder pair")
		}
		writeProcessFixture(t, oraclePath, processOracle{PID: os.Getpid(), FlowID: state.FlowID, First: first, Rows: rows, Second: decision.Slot.Child.ID, Holders: image.host.Host.Keys})
		t.Logf("pid=%d saved position=0, issuer selectors=%v, Adds=%v, notifications=%v, next child=%s", os.Getpid(), f.selectors, f.added, f.notifications, decision.Slot.Child.ID)
		return
	}
	if phase != "resume" {
		t.Fatalf("unexpected subprocess phase %q", phase)
	}

	var saved processCheckpoint
	readProcessFixture(t, checkpointPath, &saved)
	before := journalOf(t, dir)
	restores := 0
	restore := func(receivingNamespace string, keys keyjournal.Store) (uint64, error) {
		if !hmac.Equal(saved.Tag, saved.authenticate(secret)) || saved.Ref.Namespace != receivingNamespace {
			return 0, errors.New("checkpoint authority differs")
		}
		var state struct{ DPoP key.Ref }
		if err := json.Unmarshal(saved.Raw, &state); err != nil {
			return 0, err
		}
		challenge := []byte("identify the original fixture key journal")
		sig, err := keys.Sign(ctx, state.DPoP.ID, state.DPoP.Algorithm, challenge)
		if err != nil || state.DPoP.VerifySignature(challenge, sig) != nil {
			return 0, errors.New("key journal authority differs")
		}
		restores++
		return image.handle(image.must(image.wallet, "oid4vci.restore", map[string]any{"raw": saved.Raw})), nil
	}
	checkWrongProcessPair(t, dir, openStore, restore, namespace)
	if restores != 0 || image.host.calls["http.round_trip"] != 0 || image.host.calls["key_store.allocate"] != 0 {
		t.Fatalf("mismatched pair escaped pre-Restore check: restores=%d, calls=%v", restores, image.host.calls)
	}
	flow, err := restore(namespace, keyjournal.New(filepath.Join(dir, "keys.json")))
	if err != nil || restores != 1 {
		t.Fatalf("original pair refused: %v", err)
	}
	// The stale position can resolve the predecessor before the next invocation sees the hold.
	_, err = image.invoke(ctx, flow, entry, struct{}{})
	if err == nil {
		_, err = image.invoke(ctx, flow, entry, struct{}{})
	}
	if err == nil || !strings.Contains(err.Error(), "dispatch outcome is unknown") {
		t.Fatalf("restored guest did not report the unknown dispatch: %v", err)
	}
	t.Logf("restored guest held the unknown dispatch: %v", err)
	var oracle processOracle
	readProcessFixture(t, oraclePath, &oracle)
	if os.Getpid() == oracle.PID || oracle.PID == 0 {
		t.Fatalf("driver did not restart: pid=%d, previous=%d", os.Getpid(), oracle.PID)
	}
	first, found, err := repo.LookupAddReceipt(ctx, saved.Ref, oracle.First.Issuance)
	if err != nil || !found || !reflect.DeepEqual(oracle.First, first) {
		t.Fatalf("predecessor receipt changed: %+v -> %+v, %v", oracle.First, first, err)
	}
	rows, err := repo.List(ctx)
	if err != nil || !reflect.DeepEqual(oracle.Rows, rows) {
		t.Fatalf("predecessor records or incarnations changed: %d -> %d, %v", len(oracle.Rows), len(rows), err)
	}
	decision, err := repo.ReserveTarget(ctx, storage.TargetRequest{Ref: saved.Ref, FlowID: oracle.FlowID, Entry: storage.EntryRequest, Observed: storage.TargetAt{Position: 1}})
	if err != nil || decision.Slot == nil || decision.Reason != storage.ReasonDispatchUnknown || decision.Slot.Child.ID != oracle.Second {
		t.Fatalf("successor changed: %+v, %v", decision, err)
	}
	if _, found, err := repo.LookupAddReceipt(ctx, saved.Ref, oracle.Second); err != nil || found {
		t.Fatalf("successor Add receipt: %t, %v", found, err)
	}
	for _, effect := range []string{"http.round_trip", "repository.add_admitted", "repository.put_issuance_end_admitted", "repository.advance_target", "key_store.allocate", "key_store.generate", "key_store.sign", "key_store.release", "key_store.retire", "key_store.delete"} {
		if image.host.calls[effect] != 0 {
			t.Fatalf("restart repeated %s: %v", effect, image.host.calls)
		}
	}
	if !reflect.DeepEqual(before, journalOf(t, dir)) {
		t.Fatal("restart changed physical keys")
	}
	for _, member := range oracle.Holders {
		message := []byte("original successor key after process restart")
		sig, err := image.host.keys.Sign(ctx, member.ID, member.Algorithm, message)
		if err != nil || member.VerifySignature(message, sig) != nil {
			t.Fatalf("original member %s cannot sign: %v", member.ID, err)
		}
	}
	t.Logf("pid=%d reopened repository %s and original journal after pid=%d; same receipt and incarnations, successor %s held, two original members signed; guest calls=%v", os.Getpid(), namespace, oracle.PID, oracle.Second, image.host.calls)
}

func checkWrongProcessPair(t *testing.T, dir string, openStore restartOpen, restore func(string, keyjournal.Store) (uint64, error), namespace string) {
	t.Helper()
	ctx := t.Context()
	wrong := t.TempDir()
	path := filepath.Join(wrong, "repository.db")
	repo := openStore(t, path, false)
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	repo = openStore(t, path, true)
	defer func() {
		if err := repo.Close(); err != nil {
			t.Error(err)
		}
	}()
	otherNS, err := repo.AdmissionNamespace(ctx)
	if err != nil || otherNS == namespace {
		t.Fatalf("alternate durable repository: %s, %v", otherNS, err)
	}
	keyPath := filepath.Join(dir, "keys.json")
	if _, err := restore(otherNS, keyjournal.New(keyPath)); err == nil || err.Error() != "checkpoint authority differs" {
		t.Fatalf("alternate repository accepted: %v", err)
	}

	otherPath := filepath.Join(wrong, "keys.json")
	other := keyjournal.New(otherPath)
	if _, err := other.Generate(ctx, key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding}); err != nil {
		t.Fatal(err)
	}
	if _, err := restore(namespace, other); err == nil || err.Error() != "key journal authority differs" {
		t.Fatalf("alternate key journal accepted: %v", err)
	}
	backup := filepath.Join(dir, "original-keys.json")
	if err := os.Rename(keyPath, backup); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Rename(backup, keyPath); err != nil {
			t.Error(err)
		}
	}()
	if err := os.Rename(otherPath, keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := restore(namespace, keyjournal.New(keyPath)); err == nil || err.Error() != "key journal authority differs" {
		t.Fatalf("same-path replacement accepted: %v", err)
	}
	t.Log("fixture rejected an alternate durable Repository, alternate journal, and same-path replacement before Restore")
}

func writeProcessFixture(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readProcessFixture(t *testing.T, path string, destination any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, destination); err != nil {
		t.Fatal(err)
	}
}
