//go:build vcknots_admission_candidate

package reftest

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
	"pgregory.net/rapid"
)

// TestOpRefreshSnapshot checks the Wallet and reference entries through the binding.
func TestOpRefreshSnapshot(t *testing.T, bind func(*testing.T, map[string]abi.HostFunc) abi.OpCallFunc, entry func(*testing.T) ReferenceCallFunc, durable bool) {
	t.Helper()
	stores := []string{"memory"}
	if durable {
		stores = append(stores, "bolt")
	}
	for _, store := range stores {
		t.Run(store, func(t *testing.T) {
			config := map[string]any{"kind": store}
			if store == "bolt" {
				config["path"], config["create"] = filepath.Join(t.TempDir(), "wallet.db"), true
			}
			now := time.Now().UTC()
			testOpRefreshSnapshot(t, bind, entry(t), "reference.open", referenceConfig(abi.CandidateRevision, config, map[string]any{"kind": "fixture", "now": now.Format(time.RFC3339Nano)}), now)
		})
	}
}

func testOpRefreshSnapshot(t *testing.T, bind func(*testing.T, map[string]abi.HostFunc) abi.OpCallFunc, entry ReferenceCallFunc, method string, config map[string]any, now time.Time) {
	ctx := t.Context()
	r := referenceClient{t, entry}
	ref := r.openWith(method, config)
	repo, err := abi.NewCandidateRepository(r.port(ref, map[string]int{}))
	if err != nil {
		t.Fatal(err)
	}
	h := scenario.NewHost(t)
	const lookup = "repository.lookup_grant_members"
	var beforeRead, afterRead func()
	var fault func(abi.Response) ([]byte, error)
	var callbackRequest jsontext.Value
	var callbacks []string
	host := func(ctx context.Context, method string, data []byte) ([]byte, error) {
		callbacks = append(callbacks, method)
		if !strings.HasPrefix(method, "repository.") {
			return h.Serve(ctx, method, data)
		}
		h.Calls[method]++
		if method != lookup && method != "repository.lookup_grant" {
			return r.entry(ctx, ref, method, data)
		}
		callbackRequest = slices.Clone(data)
		if beforeRead != nil {
			beforeRead()
		}
		reply, err := r.entry(ctx, ref, method, data)
		if afterRead != nil {
			afterRead()
		}
		if err != nil || fault == nil {
			return reply, err
		}
		var response abi.Response
		if err := abi.Unmarshal(reply, &response); err != nil {
			return nil, err
		}
		return fault(response)
	}
	c := scenario.OpClient{T: t, Call: bind(t, map[string]abi.HostFunc{"host": host})}
	ports := map[string]string{"repository": "host", "keys": "host", "http": "host", "roots": "host"}
	w := c.Handle(c.Must(0, "open", map[string]any{"repository_version": abi.CandidateRevision, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": "host"}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
	defer c.Must(w, "release", struct{}{})

	// Every Add changes the last credential and replaces its grant in the same
	// commit. The oracle derives both from the submitted writes without reading
	// back the grant or rows from the Repository.
	rng := rand.New(rand.NewPCG(433, 438))
	makeRow := func(dataset, name string) credential.Record {
		row := repotest.Record(t, name)
		row.Raw = []byte(h.JWT(map[string]string{"name": name}, "dc+sd-jwt"))
		row.Verification.RawDigest = string(credential.IDFromRaw(row.Raw))
		row.Format, row.Dataset, row.BoundKey, row.StatusChecks = "dc+sd-jwt", credential.DatasetID(dataset), "", nil
		row.Issuance.Display = []credential.Display{{Name: name}}
		return row
	}
	rows := make([]credential.Record, 9)
	for i := range rows {
		rows[i] = makeRow("selected", fmt.Sprintf("row-%d-%x", i, rng.Uint64()))
	}
	slices.SortFunc(rows, func(a, b credential.Record) int {
		return cmp.Compare(credential.IDFromRaw(a.Raw), credential.IDFromRaw(b.Raw))
	})
	if _, err := repo.Add(ctx, []credential.Record{makeRow("unrelated", "unrelated")}, storage.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	var want wallet.RefreshGrant
	commit := func(row credential.Record, n int) {
		write := storage.GrantWrite{ID: fmt.Sprintf("grant-%d", n), Value: fmt.Appendf(nil, "value-%d", n), Expect: want.Grant.Version}
		version, err := repo.Add(ctx, []credential.Record{row}, write, "")
		if err != nil {
			t.Fatal(err)
		}
		want = wallet.RefreshGrant{
			Grant:    storage.Grant{ID: write.ID, Datasets: []credential.DatasetID{row.Dataset}, Version: version, Value: write.Value},
			Datasets: []wallet.RefreshDataset{{ID: row.Dataset, Issuance: row.Issuance}},
		}
	}
	commit(rows[0], 0)
	checkCalls := func(t *testing.T, parses int, admitted bool) {
		t.Helper()
		// The valid admission gate and capability negotiation precede capture.
		first := slices.IndexFunc(callbacks, func(method string) bool {
			return method != "repository.capabilities" && !(admitted && (method == "repository.get_admission" || method == "repository.update_admission_status"))
		})
		if first < 0 || callbacks[first] != lookup {
			t.Fatalf("refresh callback order = %v; want capture before effects", callbacks)
		}
		if h.Calls[lookup] != 1 || h.Calls["repository.lookup_grant"] != 0 || h.Calls["repository.list"] != 0 ||
			h.Calls["format.parse"] != parses || h.Calls["http.round_trip"] != 0 ||
			h.Calls["repository.reserve_target"] != 0 || h.Calls["repository.claim_target_dispatch"] != 0 {
			t.Fatalf("refresh calls = %v; want one capture, %d parses, and no split reads or HTTP", h.Calls, parses)
		}
		var request abi.RepositoryRequest
		var input struct {
			Dataset credential.DatasetID `json:"dataset"`
		}
		if err := abi.Unmarshal(callbackRequest, &request); err != nil || request.RepositoryVersion != abi.CandidateRevision {
			t.Fatalf("candidate request = %s, %v", callbackRequest, err)
		}
		if err := abi.Unmarshal(request.Input, &input); err != nil || input.Dataset != "selected" {
			t.Fatalf("candidate request input = %s, %v", request.Input, err)
		}
	}
	checkCapture := func(outputs []jsontext.Value, expected wallet.RefreshGrant) {
		t.Helper()
		var got wallet.RefreshGrant
		if err := abi.Unmarshal(outputs[1], &got); err != nil {
			t.Fatal(err)
		}
		if got.Grant.ID != expected.Grant.ID || got.Grant.Version != expected.Grant.Version ||
			string(got.Grant.Value) != string(expected.Grant.Value) || !slices.Equal(got.Grant.Datasets, expected.Grant.Datasets) ||
			!reflect.DeepEqual(got.Datasets, expected.Datasets) {
			t.Fatalf("capture = %+v, want %+v", got, expected)
		}
		c.Must(c.Handle(outputs), "release", struct{}{})
	}
	selected := map[string]any{"dataset": "selected"}
	for i := 1; i < len(rows); i++ {
		clear(h.Calls)
		callbacks = callbacks[:0]
		expected := want
		write := func() { commit(rows[i], i) }
		// The first after-read write deterministically exposes any split read.
		if i == 1 || rng.Uint64()%2 == 0 {
			afterRead = write
		} else {
			beforeRead = func() { write(); expected = want }
		}
		out := c.Must(w, "issuances.begin_refresh", selected)
		beforeRead, afterRead = nil, nil
		checkCalls(t, 1, false)
		checkCapture(out, expected)
	}

	sibling := makeRow("sibling", "sibling")
	join := storage.GrantWrite{ID: want.Grant.ID, Value: want.Grant.Value, JoinVersion: want.Grant.Version}
	if _, err := repo.Add(ctx, []credential.Record{sibling}, join, ""); err != nil {
		t.Fatal(err)
	}
	want.Grant.Datasets = append(want.Grant.Datasets, sibling.Dataset)
	want.Datasets = append(want.Datasets, wallet.RefreshDataset{ID: sibling.Dataset, Issuance: sibling.Issuance})
	namespace, err := repo.AdmissionNamespace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := repo.AllocateAdmission(ctx, storage.CreationRequest{
		Namespace: namespace, RetryID: repotest.RetryID(1), Kind: storage.AdmissionRefresh, Dataset: "selected", NotAfter: now.Add(time.Hour),
	}, storage.AdmissionPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	admission := map[string]any{"admission": map[string]string{"namespace": admitted.Admission.Ref.Namespace, "id": admitted.Admission.Ref.ID}}
	clear(h.Calls)
	callbacks = callbacks[:0]
	checkCapture(c.Must(w, "issuances.begin_refresh_admitted", admission), want)
	checkCalls(t, 1, true)

	for _, bad := range []struct {
		name  string
		reply string
		code  string
		edit  func(map[string]jsontext.Value)
	}{
		{name: "missing callback", code: "schema", reply: `{"error":{"codes":["schema"],"message":"unsupported callback"}}`},
		{name: "missing result", reply: `{"output":{}}`},
		{name: "absent", code: "not_found", reply: `{"output":{"ok":false}}`},
		{name: "absent with grant null", reply: `{"output":{"ok":false,"grant":null}}`},
		{name: "absent with records null", reply: `{"output":{"ok":false,"records":null}}`},
		{name: "found without grant", edit: func(out map[string]jsontext.Value) { delete(out, "grant") }},
		{name: "null client instance key", edit: func(out map[string]jsontext.Value) {
			out["grant"] = append(slices.Clone(out["grant"][:len(out["grant"])-1]), []byte(`,"client_instance_key_id":null}`)...)
		}},
		{name: "empty issuer", code: "issuance_malformed", edit: editRefreshIssuer(t, "")},
		{name: "NUL in issuer", code: "issuance_malformed", edit: editRefreshIssuer(t, "https://issuer.example\x00")},
		{name: "found without rows", code: "conflict", edit: func(out map[string]jsontext.Value) { delete(out, "records") }},
		{name: "reversed IDs", edit: editRefreshRows(t, func(rows []credential.Record) []credential.Record { slices.Reverse(rows); return rows })},
		{name: "duplicate ID", edit: editRefreshRows(t, func(rows []credential.Record) []credential.Record { return append(rows[:1], rows...) })},
		{name: "wrong record schema", code: "schema", edit: editRefreshRows(t, func(rows []credential.Record) []credential.Record {
			rows[0].Schema = ""
			return rows
		})},
		{name: "wrong digest", edit: editRefreshRows(t, func(rows []credential.Record) []credential.Record {
			rows[0].Verification.RawDigest = "foreign"
			return rows
		})},
		{name: "missing sibling", code: "conflict", edit: editRefreshRows(t, func(rows []credential.Record) []credential.Record {
			return slices.DeleteFunc(rows, func(r credential.Record) bool { return r.Dataset == "sibling" })
		})},
		{name: "unrelated row", edit: editRefreshRows(t, func(rows []credential.Record) []credential.Record { rows[0].Dataset = "unrelated"; return rows })},
	} {
		t.Run(bad.name, func(t *testing.T) {
			fault = func(response abi.Response) ([]byte, error) {
				if bad.reply != "" {
					return []byte(bad.reply), nil
				}
				var out map[string]jsontext.Value
				if err := abi.Unmarshal(response.Output, &out); err != nil {
					return nil, err
				}
				bad.edit(out)
				var err error
				response.Output, err = abi.Marshal(out)
				if err != nil {
					return nil, err
				}
				return abi.Marshal(response)
			}
			defer func() { fault = nil }()
			code := bad.code
			if code == "" {
				code = "credential_malformed"
			}
			for _, attempt := range []struct {
				op    string
				input any
			}{
				{"issuances.begin_refresh", selected},
				{"oid4vci.begin_refresh_admitted", admission},
			} {
				t.Run(attempt.op, func(t *testing.T) {
					clear(h.Calls)
					callbacks = callbacks[:0]
					out, err := c.Invoke(ctx, w, attempt.op, attempt.input)
					var refusal *abi.Error
					if len(out) == 0 || out[0].Kind() != 'n' || !errors.As(err, &refusal) || !slices.Contains(refusal.Codes, code) {
						t.Errorf("%s = %s, %v; want refusal %s", attempt.op, out, err, code)
					}
					checkCalls(t, 0, attempt.op == "oid4vci.begin_refresh_admitted")
				})
			}
		})
	}
}

func editRefreshIssuer(t *testing.T, issuer string) func(map[string]jsontext.Value) {
	return editRefreshRows(t, func(rows []credential.Record) []credential.Record {
		for i := range rows {
			rows[i].Issuance.CredentialIssuer = issuer
		}
		return rows
	})
}

func editRefreshRows(t *testing.T, edit func([]credential.Record) []credential.Record) func(map[string]jsontext.Value) {
	t.Helper()
	return func(out map[string]jsontext.Value) {
		var rows []credential.Record
		if err := abi.Unmarshal(out["records"], &rows); err != nil {
			t.Fatal(err)
		}
		data, err := abi.Marshal(edit(rows))
		if err != nil {
			t.Fatal(err)
		}
		out["records"] = data
	}
}

// TestReferenceRefreshProperty runs the shared read oracle through the same
// candidate proxy and reference entry used by binding hosts.
func TestReferenceRefreshProperty(t *testing.T, entry ReferenceCallFunc, store string) {
	t.Helper()
	var directory string
	if store == "bolt" {
		directory = t.TempDir()
	}
	run := 0
	testReferenceRefreshProperty(t, entry, "reference.open", func() (map[string]any, error) {
		config := map[string]any{"kind": store}
		if store == "bolt" {
			run++
			config["path"], config["create"] = filepath.Join(directory, fmt.Sprintf("wallet-%d.db", run)), true
		}
		return referenceConfig(abi.CandidateRevision, config, map[string]any{"kind": "host"}), nil
	})
}

func testReferenceRefreshProperty(t *testing.T, entry ReferenceCallFunc, method string, config func() (map[string]any, error)) {
	t.Helper()
	r := referenceClient{t, entry}
	rapid.Check(t, repotest.GrantMembersOracle(func(rt *rapid.T) (storage.Repository, repotest.GrantMembersRead) {
		input, err := config()
		if err != nil {
			rt.Fatal(err)
		}
		var open struct {
			Reference uint64 `json:"reference"`
		}
		data, err := r.call(0, method, input)
		if err != nil {
			rt.Fatal(err)
		}
		if err := abi.Unmarshal(data, &open); err != nil {
			rt.Fatal(err)
		}
		rt.Cleanup(func() {
			if _, err := r.callAt(context.WithoutCancel(t.Context()), open.Reference, "reference.release", struct{}{}, 0); err != nil {
				t.Errorf("release reference %d: %v", open.Reference, err)
			}
		})
		proxy, err := abi.NewCandidateRepository(func(ctx context.Context, method string, data []byte) ([]byte, error) {
			return entry(ctx, open.Reference, method, data)
		})
		if err != nil {
			rt.Fatal(err)
		}
		reader, ok := proxy.(interface {
			LookupGrantMembers(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)
		})
		if !ok {
			rt.Fatal("candidate proxy has no refresh capture")
		}
		return proxy, reader.LookupGrantMembers
	}))
}
