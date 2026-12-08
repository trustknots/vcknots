package abi

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/format/mdoc"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

func TestOpCoverage(t *testing.T) {
	subjects := map[string]reflect.Type{"Wallet": reflect.TypeFor[*wallet.Wallet](), "Credentials": reflect.TypeFor[*wallet.Credentials](), "Presentations": reflect.TypeFor[*wallet.Presentations](), "Issuances": reflect.TypeFor[*wallet.Issuances](), "*Flow": reflect.TypeFor[*oid4vci.Flow](), "*Exchange": reflect.TypeFor[*oid4vp.Exchange](), "*Session": reflect.TypeFor[*presentation.Session](), "VCIClient": reflect.TypeFor[*oid4vci.Client](), "VPClient": reflect.TypeFor[*oid4vp.Client]()}
	for receiver, typ := range subjects {
		for n := 0; n < typ.NumMethod(); n++ {
			method := typ.Method(n)
			if receiver == "Wallet" && slices.Contains([]string{"Credentials", "Issuances", "Presentations"}, method.Name) {
				// These return the operation groups the other receivers cover.
				continue
			}
			if receiver == "Issuances" {
				// The ABI drives these operations through the OID4VCI adapter.
				switch method.Name {
				case "CheckCredentialFormatAllowed", "GrantKeyStore", "AllocateGrantKey", "AbandonGrantKey", "DeleteUnallocatedGrantKey", "HolderKeyAlgorithms", "SignHolderProof", "PinRefreshFormat", "PutRefreshGrantWithReconciliation", "RecoverTargetEnd":
					continue
				}
			}
			count := func(entries map[string]opEntry) int {
				n := 0
				for _, entry := range entries {
					if entry.receiver == receiver && entry.method == method.Name {
						n++
					}
				}
				return n
			}
			// A candidate method has no ordinary operation, and one candidate
			// operation exactly in a candidate build.
			ordinary, candidate, want := count(opEntries), count(candidateOpEntries), 1
			if candidateOnlyMethods[receiver+"."+method.Name] {
				ordinary, candidate = candidate, ordinary
				if fixtureCandidate == 0 {
					want = 0
				}
			}
			wantCandidate := 0
			if receiver == "Issuances" && method.Name == "ReceiveIssuedBatch" && fixtureCandidate != 0 {
				wantCandidate = 1
			}
			if ordinary != want || candidate != wantCandidate {
				t.Errorf("%s.%s has %d ops and %d of the other build", receiver, method.Name, ordinary, candidate)
			}
		}
	}
	for name := range candidateOpEntries {
		if _, ok := opEntries[name]; ok {
			t.Errorf("%s is both an ordinary and a candidate operation", name)
		}
	}
	for name, entry := range joinedOps() {
		typ, ok := subjects[entry.receiver]
		if !ok {
			t.Errorf("%s: unknown receiver", name)
			continue
		}
		if _, ok := typ.MethodByName(entry.method); !ok {
			t.Errorf("%s: stale method", name)
		}
	}
}

type opDocument struct {
	schema    map[string]any
	prototype any
}

func opDocuments() map[string]opDocument {
	docs := map[string]opDocument{}
	for name, entry := range opEntries {
		request := portSchema(reflect.TypeFor[Request]())
		schemaObject(request["properties"])["input"] = portSchema(reflect.TypeOf(entry.input))
		docs[name+"-request"] = opDocument{request, entry.input}
		var items []any
		for _, out := range entry.outputs {
			items = append(items, portSchema(reflect.TypeOf(out).Elem()))
		}
		response := opResponseSchema(items)
		docs[name+"-response"] = opDocument{response, entry.outputs}
	}
	for name, typ := range map[string]reflect.Type{"dcapi-invocation": reflect.TypeFor[oid4vp.DCAPIInvocation](), "delivery": reflect.TypeFor[oid4vp.Delivery](), "session-view": reflect.TypeFor[presentation.View](), "offer-view": reflect.TypeFor[oid4vci.OfferView](), "registry-entry": reflect.TypeFor[wallet.RegistryEntry]()} {
		docs[name] = opDocument{portSchema(typ), reflect.New(typ).Elem().Interface()}
	}
	for _, name := range []string{"open", "release"} {
		var input any = struct{}{}
		var outputs []any
		if name == "open" {
			input = opOpenInput{}
			outputs = []any{new(uint64)}
		}
		request := portSchema(reflect.TypeFor[Request]())
		schemaObject(request["properties"])["input"] = portSchema(reflect.TypeOf(input))
		docs[name+"-request"] = opDocument{request, input}
		docs[name+"-response"] = opDocument{opResponseSchema(func() []any {
			if name == "open" {
				return []any{portSchema(reflect.TypeFor[uint64]())}
			}
			return nil
		}()), outputs}
	}
	return docs
}

func TestOpDocuments(t *testing.T) {
	for name, doc := range opDocuments() {
		t.Run(name, func(t *testing.T) {
			doc.schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
			doc.schema["title"] = name
			expected, err := json.Marshal(doc.schema, json.Deterministic(true))
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join("schema", "op", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var parsed map[string]any
			if err := Unmarshal(data, &parsed); err != nil {
				t.Fatal(err)
			}
			actual, err := json.Marshal(parsed, json.Deterministic(true))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(actual, expected) {
				t.Fatal("schema differs from tagged op representation")
			}
			data, err = os.ReadFile(filepath.Join("testdata", "op", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var value any
			switch {
			case strings.HasSuffix(name, "-request"):
				var request Request
				if err := Unmarshal(data, &request); err != nil {
					t.Fatal(err)
				}
				value = reflect.New(reflect.TypeOf(doc.prototype)).Interface()
				if err := Unmarshal(request.Input, value); err != nil {
					t.Fatal(err)
				}
				request.Input, err = Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				value = request
			case strings.HasSuffix(name, "-response"):
				var response struct {
					Output []jsontext.Value `json:"output"`
					Error  *Error           `json:"error,omitempty"`
				}
				if err := Unmarshal(data, &response); err != nil {
					t.Fatal(err)
				}
				prototypes := doc.prototype.([]any) //nolint:errcheck // The output prototype for this case is an explicit tuple.
				if len(response.Output) != len(prototypes) {
					t.Fatalf("output tuple has %d values, want %d", len(response.Output), len(prototypes))
				}
				for n, prototype := range prototypes {
					v := reflect.New(reflect.TypeOf(prototype).Elem()).Interface()
					if err := Unmarshal(response.Output[n], v); err != nil {
						t.Fatal(err)
					}
					response.Output[n], err = Marshal(v)
					if err != nil {
						t.Fatal(err)
					}
				}
				value = response
			default:
				value = reflect.New(reflect.TypeOf(doc.prototype)).Interface()
				if err := Unmarshal(data, value); err != nil {
					t.Fatal(err)
				}
			}
			again, err := Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, again) {
				t.Fatalf("golden changed: %s", again)
			}
		})
	}
}

func TestOpenWiresInjectedRuntimeDependencies(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	table := NewOpTableWithOptions(func(string) (HostFunc, error) {
		return func(_ context.Context, method string, _ []byte) ([]byte, error) {
			if reply, ok := capabilityReply(method); ok {
				return reply, nil
			}
			t.Fatalf("open invoked %s", method)
			return nil, nil
		}, nil
	}, OpTableOptions{Now: func() time.Time { return now }, NewID: func() string { return "injected-id" }})
	ref, err := table.open(t.Context(), 0, opOpenInput{
		RepositoryVersion: RepositoryWireVersion, Ports: map[string]string{"repository": "host", "keys": "host", "http": "host"},
		EnableMdoc: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	value, err := table.objects.Resolve(ref)
	if err != nil {
		t.Fatal(err)
	}
	opened, ok := value.(*opWallet)
	if !ok {
		t.Fatalf("wallet handle resolved to %T", value)
	}
	operations := opened.wallet.Issuances()
	if err := operations.CheckCredentialFormatAllowed("mso_mdoc"); err != nil {
		t.Fatal(err)
	}
	iss, err := operations.Begin("https://issuer.example", nil)
	if err != nil || iss.ID() != "injected-id" {
		t.Fatalf("injected issuance ID: %v, %v", iss, err)
	}
	if err := operations.Defer(iss, time.Minute); err != nil {
		t.Fatal(err)
	}
	if retry, ok, err := operations.NextAttemptAt(iss); err != nil || !ok || !retry.Equal(now.Add(time.Minute)) {
		t.Fatalf("injected Wallet clock: %v, %v, %v", retry, ok, err)
	}
}

func TestOpenRequiresRegisteredRepositoryAndKeys(t *testing.T) {
	table := NewOpTable(func(string) (HostFunc, error) {
		return func(context.Context, string, []byte) ([]byte, error) { return nil, fmt.Errorf("unexpected host call") }, nil
	})
	for _, ports := range []string{`{}`, `{"repository":"host"}`, `{"keys":"host"}`} {
		out, err := table.Call(t.Context(), 0, "open", []byte(`{"input":{"repository_version":6,"ports":`+ports+`}}`))
		if err != nil {
			t.Fatal(err)
		}
		var response opResponse
		if err := Unmarshal(out, &response); err != nil {
			t.Fatal(err)
		}
		if response.Error == nil || !errors.Is(response.Error, wallet.ErrConfig) {
			t.Fatalf("missing required port accepted: %s", out)
		}
	}
}

func TestOpStrictInput(t *testing.T) {
	table := NewOpTable(func(string) (HostFunc, error) { return nil, wallet.ErrConfig })
	for _, data := range []string{`{"input":{"unknown":true}}`, `{"input":{},"unknown":true}`, `{"input":{},"input":{}}`, `{"INPUT":{}}`, `{"input":{}} {}`} {
		out, err := table.Call(t.Context(), 1, "credentials.list", []byte(data))
		if err != nil {
			t.Fatal(err)
		}
		var response opResponse
		if err := Unmarshal(out, &response); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(response.Error, credential.ErrMalformed) {
			t.Fatalf("input was not refused at decode: %s", out)
		}
	}
}

func TestOpenRefusesIssuerKeysOutsidePreset(t *testing.T) {
	table := NewOpTable(func(string) (HostFunc, error) { return nil, wallet.ErrConfig })
	data, err := table.Call(t.Context(), 0, "open", []byte(`{"input":{"issuer_keys":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	var response opResponse
	if err := Unmarshal(data, &response); err != nil {
		t.Fatal(err)
	}
	if response.Error == nil || !errors.Is(response.Error, wallet.ErrConfig) || !strings.Contains(response.Error.Message, "HAIP preset") {
		t.Fatalf("issuer_keys accepted or misclassified: %s", data)
	}
}

func opResponseSchema(items []any) map[string]any {
	success := map[string]any{"type": "array", "minItems": len(items), "maxItems": len(items)}
	if len(items) > 0 {
		success["prefixItems"] = items
	}
	return map[string]any{"type": "object", "properties": map[string]any{"output": map[string]any{}, "error": portSchema(reflect.TypeFor[Error]())}, "additionalProperties": false, "required": []string{"output"}, "oneOf": []any{
		map[string]any{"properties": map[string]any{"output": success}, "not": map[string]any{"required": []string{"error"}}},
		map[string]any{"required": []string{"error"}, "properties": map[string]any{"output": map[string]any{"type": []string{"array", "null"}}}},
	}}
}

func TestOpWireFields(t *testing.T) {
	if reflect.TypeFor[issuance.Failed]().NumField() != reflect.TypeFor[opWireissuanceFailed]().NumField() {
		t.Fatal("issuance.Failed mirror lost a field")
	}
}

func TestOpenRefusesFormatOutsidePreset(t *testing.T) {
	table := NewOpTable(func(string) (HostFunc, error) {
		return func(context.Context, string, []byte) ([]byte, error) {
			t.Fatal("host called while opening")
			return nil, nil
		}, nil
	})
	raw, err := table.Call(t.Context(), 0, "open", []byte(`{"input":{"repository_version":6,"ports":{"repository":"host","keys":"host"},"formats":[{"id":"unknown","port":"host"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	var response opResponse
	if err := Unmarshal(raw, &response); err != nil || response.Error == nil || !errors.Is(response.Error, wallet.ErrConfig) {
		t.Fatalf("format outside preset accepted: %s, %v", raw, err)
	}
}

func TestHostFormatOverrideRetainsMandatoryHolderBinding(t *testing.T) {
	for _, algorithms := range [][]string{nil, {"sha-256"}} {
		overridden := hostFormatOverride(mdoc.Format{}, nil, algorithms)
		if !format.RequiresHolderBinding(overridden) {
			t.Fatal("host replacement discarded required holder binding")
		}
	}
}

func TestReleaseMalformedInput(t *testing.T) {
	table := NewOpTable(func(string) (HostFunc, error) { return nil, wallet.ErrConfig })
	raw, err := table.Call(t.Context(), 1, "release", []byte(`{"input":{"unknown":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	var response opResponse
	if err := Unmarshal(raw, &response); err != nil || response.Error == nil || !errors.Is(response.Error, credential.ErrMalformed) {
		t.Fatalf("malformed release = %s, %v", raw, err)
	}
}

func TestOpResultRetainsErrorCauses(t *testing.T) {
	table := NewOpTable(func(string) (HostFunc, error) { return nil, wallet.ErrConfig })
	frame := &opFrame{owner: 1}
	ctx := context.WithValue(t.Context(), opFrameKey{}, frame)
	out, err := opResults(table, ctx, wallet.ErrUnavailable, new(presentation.Session))
	if !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, ErrReference) || out != nil {
		t.Fatalf("output=%v err=%v", out, err)
	}
}

func TestEncodeResultsRetainsEarlierValuesOnError(t *testing.T) {
	session := new(presentation.Session)
	out, err := encodeResults([]any{"partial", session}, func(value any) (any, error) {
		if value == session {
			return uint64(0), ErrReference
		}
		return value, nil
	})
	if !errors.Is(err, ErrReference) || len(out) != 2 || out[0] != "partial" {
		t.Fatalf("output=%v err=%v", out, err)
	}
}

func TestOpResultRefusesReleasedOwner(t *testing.T) {
	table := NewOpTable(func(string) (HostFunc, error) { return nil, wallet.ErrConfig })
	ctx := context.WithValue(t.Context(), opFrameKey{}, &opFrame{owner: 1})
	if _, err := opResults(table, ctx, nil, new(presentation.Session)); !errors.Is(err, ErrReference) {
		t.Fatalf("late handle opened: %v", err)
	}
}

func TestOpRefusesUndefinedEnumNames(t *testing.T) {
	table := NewOpTable(func(string) (HostFunc, error) { return nil, wallet.ErrConfig })
	for _, tt := range []struct{ op, input string }{
		{"presentations.begin_session", `{"request":{"channel":"undefined"}}`},
		{"session.complete", `{"outcome":"undefined"}`},
		{"session.decline", `{"reason":"undefined"}`},
	} {
		raw, err := table.Call(t.Context(), 1, tt.op, []byte(`{"input":`+tt.input+`}`))
		if err != nil {
			t.Fatal(err)
		}
		var response opResponse
		if err := Unmarshal(raw, &response); err != nil || response.Error == nil || !errors.Is(response.Error, credential.ErrMalformed) {
			t.Errorf("%s accepted undefined name: %s, %v", tt.op, raw, err)
		}
	}
	var state presentation.State
	if err := Unmarshal([]byte(`"undefined"`), &state); !errors.Is(err, presentation.ErrMalformed) {
		t.Fatalf("undefined state = %v", err)
	}
}

func TestOpCallCancellation(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(fmt.Sprintf("deadline=%v", deadline), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			want := error(context.Canceled)
			if deadline {
				ctx, cancel = context.WithDeadline(t.Context(), time.Unix(0, 0))
				want = context.DeadlineExceeded
			}
			cancel()
			table := NewOpTable(func(string) (HostFunc, error) { t.Fatal("cancelled call reached port lookup"); return nil, nil })
			raw, err := table.Call(ctx, 0, "open", []byte(`{"input":{}}`))
			if err != nil {
				t.Fatal(err)
			}
			var response opResponse
			if err := Unmarshal(raw, &response); err != nil || response.Error == nil || !errors.Is(response.Error, want) || errors.Is(response.Error, key.ErrCancelled) {
				t.Fatalf("cancelled call: %s, %v", raw, err)
			}
		})
	}
	t.Run("during port callback", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		table := NewOpTable(func(string) (HostFunc, error) {
			return func(callback context.Context, method string, _ []byte) ([]byte, error) {
				if reply, ok := capabilityReply(method); ok {
					return reply, nil
				}
				if method != "repository.list" {
					t.Fatalf("unexpected port %s", method)
				}
				cancel()
				<-callback.Done()
				return nil, fmt.Errorf("host stopped: %w", callback.Err())
			}, nil
		})
		opened, err := table.Call(ctx, 0, "open", []byte(`{"input":{"repository_version":6,"ports":{"repository":"host","keys":"host"}}}`))
		if err != nil {
			t.Fatal(err)
		}
		var root struct {
			Output []uint64 `json:"output"`
			Error  *Error   `json:"error"`
		}
		if err := Unmarshal(opened, &root); err != nil || root.Error != nil || len(root.Output) != 1 {
			t.Fatalf("open: %s, %v", opened, err)
		}
		raw, err := table.Call(ctx, root.Output[0], "credentials.list", []byte(`{"input":{}}`))
		if err != nil {
			t.Fatal(err)
		}
		var response opResponse
		if err := Unmarshal(raw, &response); err != nil || response.Error == nil || !errors.Is(response.Error, context.Canceled) || !errors.Is(response.Error, wallet.ErrUnavailable) || errors.Is(response.Error, key.ErrCancelled) || !strings.Contains(response.Error.Message, "host stopped") {
			t.Fatalf("callback cancellation: %s, %v", raw, err)
		}
	})
}

func TestOpenRepositoryVersionBeforeEffects(t *testing.T) {
	for _, input := range []string{`{}`, `{"repository_version":null}`, `{"repository_version":0}`, `{"repository_version":1}`, `{"repository_version":2}`, `{"repository_version":3}`, `{"repository_version":4}`, `{"repository_version":5}`, `{"repository_version":5,"ports":{"repository":"host","keys":"host"}}`, `{"repository_version":true}`, `{"repository_version":"1"}`} {
		calls := 0
		table := NewOpTable(func(string) (HostFunc, error) { calls++; return nil, nil })
		raw, err := table.Call(t.Context(), 0, "open", []byte(`{"input":`+input+`}`))
		if err != nil {
			t.Fatal(err)
		}
		var response opResponse
		if err := Unmarshal(raw, &response); err != nil || response.Error == nil || calls != 0 {
			t.Fatalf("invalid version reached effects %s: %s,%v calls=%d", input, raw, err, calls)
		}
	}
}

func TestOpenCapabilityProbeAllowsReentry(t *testing.T) {
	var table *OpTable
	calls := 0
	table = NewOpTable(func(string) (HostFunc, error) {
		return func(ctx context.Context, method string, raw []byte) ([]byte, error) {
			calls++
			reply, ok := capabilityReply(method)
			if !ok {
				return nil, fmt.Errorf("unexpected method %s", method)
			}
			done := make(chan error, 1)
			go func() { _, err := table.Call(ctx, 999, "release", []byte(`{"input":{}}`)); done <- err }()
			select {
			case err := <-done:
				if err != nil {
					return nil, err
				}
			case <-time.After(time.Second):
				return nil, errors.New("probe held table lock across callback")
			}
			return reply, nil
		}, nil
	})
	raw, err := table.Call(t.Context(), 0, "open", []byte(`{"input":{"repository_version":6,"ports":{"repository":"host","keys":"host"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	var response opResponse
	if err := Unmarshal(raw, &response); err != nil || response.Error != nil || calls != 2 {
		t.Fatalf("probe reentry: %s,%v calls=%d", raw, err, calls)
	}
}

func TestBeginRejectsMalformedDCQL(t *testing.T) {
	table := NewOpTable(func(string) (HostFunc, error) {
		return func(_ context.Context, method string, _ []byte) ([]byte, error) {
			if reply, ok := capabilityReply(method); ok {
				return reply, nil
			}
			return nil, fmt.Errorf("unexpected method %s", method)
		}, nil
	})
	ref, err := table.open(t.Context(), 0, opOpenInput{RepositoryVersion: RepositoryWireVersion, Ports: map[string]string{"repository": "host", "keys": "host"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"presentations.begin_session", "presentations.restore_session"} {
		t.Run(method, func(t *testing.T) {
			for _, query := range []string{
				`{"id":"bad/id","format":"dc+sd-jwt"}`,
				`{"id":"mdoc","format":"mso_mdoc","claims":[{"path":["namespace"]}]}`,
			} {
				session := ""
				if method == "presentations.restore_session" {
					session = `"session_input":{"id":"saved"},`
				}
				raw, err := table.Call(t.Context(), ref, method, []byte(`{"input":{`+session+`"request":{"channel":"redirect","nonce":"nonce","verifier":{"authentications":[{"prefix":"x509_hash","client_id":"x509_hash:verifier"}]},"query":{"credentials":[`+query+`]}}}}`))
				if err != nil {
					t.Fatal(err)
				}
				var response opResponse
				if err := Unmarshal(raw, &response); err != nil || response.Error == nil || !errors.Is(response.Error, presentation.ErrMalformed) {
					t.Fatalf("query %s: %s, %v", query, raw, err)
				}
			}
		})
	}
}

// capabilityReply answers the probes open sends before it accepts host ports.
func capabilityReply(method string) ([]byte, bool) {
	var output string
	switch method {
	case "repository.capabilities":
		output = fmt.Sprintf(`{"repository_version":%d}`, RepositoryWireVersion)
	case "key_store.capabilities":
		output = fmt.Sprintf(`{"key_store_version":%d}`, KeyStoreWireVersion)
	default:
		return nil, false
	}
	raw, err := Marshal(Response{Output: []byte(output)})
	return raw, err == nil
}

func TestOpenRefusesLegacyKeyStore(t *testing.T) {
	for _, reply := range []string{`{}`, `{"key_store_version":0}`, `{"key_store_version":2}`} {
		t.Run(reply, func(t *testing.T) {
			var calls []string
			table := NewOpTable(func(string) (HostFunc, error) {
				return func(_ context.Context, method string, _ []byte) ([]byte, error) {
					calls = append(calls, method)
					if method == "key_store.capabilities" {
						return Marshal(Response{Output: []byte(reply)})
					}
					if raw, ok := capabilityReply(method); ok {
						return raw, nil
					}
					return nil, fmt.Errorf("open reached %s", method)
				}, nil
			})
			ref, err := table.open(t.Context(), 0, opOpenInput{RepositoryVersion: RepositoryWireVersion, Ports: map[string]string{"repository": "host", "keys": "host"}})
			if !errors.Is(err, wallet.ErrConfig) || ref != 0 || !slices.Equal(calls, []string{"repository.capabilities", "key_store.capabilities"}) {
				t.Fatalf("open = %d, %v; calls %v", ref, err, calls)
			}
		})
	}
}

func joinedOps() map[string]opEntry {
	all := map[string]opEntry{}
	for _, entries := range []map[string]opEntry{opEntries, candidateOpEntries} {
		for name, entry := range entries {
			all[name] = entry
		}
	}
	return all
}

// candidateOnlyMethods are the methods whose operations exist only in a
// candidate build.
var candidateOnlyMethods = map[string]bool{
	"Issuances.AllocateAdmission": true, "Issuances.UpdateAdmissionStatus": true, "Issuances.BeginAdmitted": true, "Issuances.BeginRefreshAdmitted": true,
	"Issuances.GetAdmission": true, "Issuances.LookupAddReceipt": true, "Issuances.PutAdmittedRefreshGrant": true, "Issuances.ReserveTarget": true,
	"Issuances.ClaimTargetDispatch": true, "Issuances.RecordTargetOutcome": true, "Issuances.AdvanceTarget": true,
	"VCIClient.ReceiveOfferAdmitted": true, "VCIClient.BeginIssuanceAdmitted": true, "VCIClient.BeginRefreshAdmitted": true, "*Flow.Admission": true,
}
