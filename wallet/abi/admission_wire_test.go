package abi

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// The shared fixture is also read by examples/host-node/admission.test.mjs and
// examples/host-python/test_admission.py, which run each case's transition.
// Here each request and response passes through the candidate codec.

type admissionFixture struct {
	CandidateVersion string                    `json:"candidate_version"`
	States           map[string]jsontext.Value `json:"states"`
	Cases            []admissionFixtureCase    `json:"cases"`
}

type admissionFixtureCase struct {
	Name        string         `json:"name"`
	Method      string         `json:"method"`
	Clock       *string        `json:"clock"`
	Before      string         `json:"before"`
	Request     jsontext.Value `json:"request"`
	RequestText string         `json:"request_text"`
	Response    struct {
		Output jsontext.Value `json:"output"`
		Error  *Error         `json:"error"`
	} `json:"response"`
	// Refusal says whether a refusal needs stored state ("state") or not ("request").
	Refusal string `json:"refusal"`
	After   string `json:"after"`
}

func (c admissionFixtureCase) request() []byte {
	if c.RequestText != "" {
		return []byte(c.RequestText)
	}
	return c.Request
}

func loadAdmissionFixture(t *testing.T) admissionFixture {
	t.Helper()
	data, err := os.ReadFile("testdata/admission-candidate/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture admissionFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) == 0 {
		t.Fatal("empty admission fixture")
	}
	for _, c := range fixture.Cases {
		if fixture.States[c.Before] == nil || fixture.States[c.After] == nil {
			t.Fatalf("%s names an unknown state", c.Name)
		}
	}
	return fixture
}

type rawNumber string

// jsonTree reads JSON keeping each number's exact token, so uint64 values
// above 2^53 compare exactly.
func jsonTree(t *testing.T, data []byte) any {
	t.Helper()
	decoder := jsontext.NewDecoder(bytes.NewReader(data))
	var read func() any
	read = func() any {
		token, err := decoder.ReadToken()
		if err != nil {
			t.Fatalf("read %s: %v", data, err)
		}
		switch token.Kind() {
		case '{':
			object := map[string]any{}
			for decoder.PeekKind() != '}' {
				name, err := decoder.ReadToken()
				if err != nil {
					t.Fatal(err)
				}
				object[name.String()] = read()
			}
			closeValue(t, decoder)
			return object
		case '[':
			array := []any{}
			for decoder.PeekKind() != ']' {
				array = append(array, read())
			}
			closeValue(t, decoder)
			return array
		case '0':
			return rawNumber(token.String())
		case '"':
			return token.String()
		case 't', 'f':
			return token.Bool()
		default:
			return nil
		}
	}
	return read()
}

func closeValue(t *testing.T, decoder *jsontext.Decoder) {
	t.Helper()
	if _, err := decoder.ReadToken(); err != nil {
		t.Fatal(err)
	}
}

// admissionWireOf returns the codec at the fixture's revision, a test-only value.
func admissionWireOf(t *testing.T, fixture admissionFixture) admissionWire {
	t.Helper()
	w, err := newAdmissionWire(fixture.CandidateVersion)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func sameJSON(t *testing.T, got, want []byte) {
	t.Helper()
	if !reflect.DeepEqual(jsonTree(t, got), jsonTree(t, want)) {
		t.Fatalf("JSON differs\n got: %s\nwant: %s", got, want)
	}
}

// fixtureHost answers one call with the case's response after checking that
// the codec sent exactly the case's request.
func fixtureHost(t *testing.T, c admissionFixtureCase) (HostFunc, *int) {
	calls := 0
	return func(_ context.Context, method string, request []byte) ([]byte, error) {
		calls++
		if method != c.Method {
			t.Fatalf("method %s, want %s", method, c.Method)
		}
		sameJSON(t, request, c.request())
		if c.Response.Error != nil {
			return Marshal(Response{Error: &Error{Codes: c.Response.Error.Codes, Message: "fixture refusal"}})
		}
		return Marshal(Response{Output: c.Response.Output})
	}, &calls
}

// callFixture decodes the case's request into Go values, calls the typed
// codec, and returns its result encoded again as candidate wire output.
func callFixture(t *testing.T, w admissionWire, c admissionFixtureCase, host HostFunc) ([]byte, error) {
	t.Helper()
	request := struct{ Input jsontext.Value }{mustInput(t, c)}
	ctx := t.Context()
	switch c.Method {
	case admissionAllocateMethod:
		var in admissionAllocateInput
		decodeFixtureInput(t, request.Input, &in)
		creation, err := in.Request.request()
		if err != nil {
			t.Fatal(err)
		}
		result, outcome, err := w.allocate(ctx, host, creation, storage.AdmissionPolicy{Lifetime: time.Duration(in.Policy.Lifetime)}, in.Generation)
		return encodeFixtureOutput(t, err, admissionAllocateOutput{Result: resultToWire(result), Creation: creationTags[outcome]})
	case admissionUpdateStatusMethod:
		var in admissionStatusUpdateInput
		decodeFixtureInput(t, request.Input, &in)
		result, err := w.updateAdmissionStatus(ctx, host, issuance.AdmissionRef(in.Admission), in.Generation)
		return encodeFixtureOutput(t, err, admissionStatusUpdateOutput{Result: resultToWire(result)})
	case admissionGetMethod:
		var in admissionGetInput
		decodeFixtureInput(t, request.Input, &in)
		observed, err := w.getAdmission(ctx, host, issuance.AdmissionRef(in.Admission))
		return encodeFixtureOutput(t, err, wireAdmissionObservation{Admission: admissionToWire(observed.Admission), Status: admissionStatuses[observed.Status], RecoveryPending: observed.RecoveryPending})
	case addReceiptLookupMethod:
		var in addReceiptLookupInput
		decodeFixtureInput(t, request.Input, &in)
		receipt, ok, err := w.lookupAddReceipt(ctx, host, issuance.AdmissionRef(in.Admission), in.IssuanceID)
		out := addReceiptLookupOutput{OK: ok}
		if ok {
			wire := receiptToWire(receipt)
			out.Receipt = &wire
		}
		return encodeFixtureOutput(t, err, out)
	case admittedAddMethod:
		var in admittedAddInput
		decodeFixtureInput(t, request.Input, &in)
		add, err := w.addAdmitted(ctx, host, issuance.AdmissionRef(in.Admission), in.Records, in.Grant, in.IssuanceID, in.Generation)
		return encodeFixtureOutput(t, err, admittedAddOutput{Outcome: addOutcomes[add.Outcome], GrantVersion: add.GrantVersion})
	case admittedRefreshGrantPutMethod:
		var in admittedRefreshGrantPutInput
		decodeFixtureInput(t, request.Input, &in)
		version, err := w.putAdmittedRefreshGrant(ctx, host, issuance.AdmissionRef(in.Admission), in.Update, in.Generation)
		return encodeFixtureOutput(t, err, admittedRefreshGrantPutOutput{Version: version})
	}
	t.Fatalf("no typed call for %s", c.Method)
	return nil, nil
}

func decodeFixtureInput(t *testing.T, data []byte, v any) {
	t.Helper()
	if err := decodeAdmission(data, v); err != nil {
		t.Fatal(err)
	}
}

func encodeFixtureOutput(t *testing.T, err error, out any) ([]byte, error) {
	t.Helper()
	if err != nil {
		return nil, err
	}
	data, err := Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return data, nil
}

var admissionCodeSentinels = map[string]error{
	"admission_closed": storage.ErrAdmissionClosed,
	"stale_writer":     storage.ErrStaleWriter,
	"conflict":         wallet.ErrConflict,
	"not_found":        wallet.ErrNotFound,
	"unavailable":      wallet.ErrUnavailable,
	"transition":       issuance.ErrTransition,
	// A decision on a well-formed request uses the registered code.
	"credential_malformed": credential.ErrMalformed,
}

func TestAdmissionFixtureThroughCandidateCodec(t *testing.T) {
	fixture := loadAdmissionFixture(t)
	w := admissionWireOf(t, fixture)
	for _, c := range fixture.Cases {
		t.Run(c.Name, func(t *testing.T) {
			err := validateAdmissionRequest(fixture.CandidateVersion, c.Method, c.request())
			var code string
			if c.Response.Error != nil {
				code = c.Response.Error.Codes[0]
			}
			if c.Refusal == "request" {
				if err == nil {
					t.Fatalf("validateAdmissionRequest accepted a request the hosts refuse as %s", code)
				}
				if sentinel := map[string]error{"schema": credential.ErrSchema, "malformed": credential.ErrMalformed}[code]; sentinel != nil && !errors.Is(err, sentinel) {
					t.Fatalf("refusal %v is not %s", err, code)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateAdmissionRequest: %v", err)
			}
			host, calls := fixtureHost(t, c)
			output, err := callFixture(t, w, c, host)
			if *calls != 1 {
				t.Fatalf("host calls %d, want 1", *calls)
			}
			if c.Response.Error != nil {
				var transport *transportError
				if err == nil || errors.As(err, &transport) {
					t.Fatalf("error %v, want the port refusal %v", err, c.Response.Error.Codes)
				}
				if !errors.Is(err, admissionCodeSentinels[code]) {
					t.Fatalf("error %v does not carry %s", err, code)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, output, c.Response.Output)
		})
	}
}

func TestAdmissionFixtureKeepsExactValues(t *testing.T) {
	fixture := loadAdmissionFixture(t)
	w := admissionWireOf(t, fixture)
	for _, c := range fixture.Cases {
		if c.Name != "allocate initial creates the admission at the last sequence but one" {
			continue
		}
		host, _ := fixtureHost(t, c)
		var envelope struct {
			Input jsontext.Value `json:"input"`
		}
		if err := json.Unmarshal(c.Request, &envelope); err != nil {
			t.Fatal(err)
		}
		var in admissionAllocateInput
		decodeFixtureInput(t, envelope.Input, &in)
		request, err := in.Request.request()
		if err != nil {
			t.Fatal(err)
		}
		result, outcome, err := w.allocate(t.Context(), host, request, storage.AdmissionPolicy{Lifetime: time.Duration(in.Policy.Lifetime)}, in.Generation)
		if err != nil {
			t.Fatal(err)
		}
		if sequence, err := issuance.AdmissionSequence(result.Admission.Ref.ID); err != nil || sequence != math.MaxUint64-1 || result.Admission.Generation != math.MaxUint64 {
			t.Fatalf("sequence %d generation %d", sequence, result.Admission.Generation)
		}
		if got := result.Admission.Deadline.Sub(result.Admission.Origin); got != time.Hour+time.Nanosecond || result.Admission.Deadline.Nanosecond() != 123456790 {
			t.Fatalf("lifetime %v deadline %v", got, result.Admission.Deadline)
		}
		if outcome != admissionCreated || result.Status != storage.AdmissionActive || result.Admission.Kind != storage.AdmissionInitial {
			t.Fatalf("result %+v outcome %d", result, outcome)
		}
		return
	}
	t.Fatal("missing fixture case")
}

func TestAdmissionCandidateStaysOffTheOrdinaryRevision(t *testing.T) {
	fixture := loadAdmissionFixture(t)
	if fixture.CandidateVersion == RepositoryWireVersion {
		t.Fatalf("fixture revision %s must follow the ordinary revision %s", fixture.CandidateVersion, RepositoryWireVersion)
	}
	ordinary, err := Marshal(RepositoryRequest{Request: Request{Input: jsontext.Value(`{}`)}, RepositoryVersion: RepositoryWireVersion})
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAdmissionRequest(fixture.CandidateVersion, admissionUpdateStatusMethod, ordinary); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("candidate validation accepted the ordinary revision: %v", err)
	}
	for _, version := range []string{"", "0.9.0", RepositoryWireVersion} {
		if _, err := newAdmissionWire(version); err == nil {
			t.Fatalf("candidate codec accepted revision %s", version)
		}
		if err := validateAdmissionRequest(version, admissionUpdateStatusMethod, ordinary); err == nil {
			t.Fatalf("candidate validation accepted revision %s", version)
		}
		calls := 0
		host := HostFunc(func(context.Context, string, []byte) ([]byte, error) { calls++; return nil, nil })
		if err := (admissionWire{version: version}).call(t.Context(), host, admissionUpdateStatusMethod, struct{}{}, &struct{}{}); err == nil || calls != 0 {
			t.Fatalf("a zero candidate codec reached the host at revision %s: %v", version, err)
		}
	}
	for _, method := range []string{admissionAllocateMethod, admissionUpdateStatusMethod, admissionGetMethod, addReceiptLookupMethod, admittedAddMethod, admittedRefreshGrantPutMethod} {
		for _, version := range []string{RepositoryWireVersion, fixture.CandidateVersion} {
			if err := ValidateRepositoryRequest(method, RepositoryRequest{Request: Request{Input: jsontext.Value(`{}`)}, RepositoryVersion: version}); err == nil {
				t.Fatalf("ordinary validation accepted %s at revision %s", method, version)
			}
		}
	}
}

func TestAdmissionRequestRefusesAnInvalidRecordAsMalformed(t *testing.T) {
	fixture := loadAdmissionFixture(t)
	for _, c := range fixture.Cases {
		if c.Name != "add activates the reserved grant" {
			continue
		}
		request := strings.Replace(string(c.Request), `"schema_version": "1.0.0"`, `"schema_version": "3.0.0"`, 1)
		if request == string(c.Request) {
			t.Fatal("fixture record has no schema member to change")
		}
		if err := validateAdmissionRequest(fixture.CandidateVersion, c.Method, c.Request); err != nil {
			t.Fatal(err)
		}
		if err := validateAdmissionRequest(fixture.CandidateVersion, c.Method, []byte(request)); !errors.Is(err, credential.ErrMalformed) {
			t.Fatalf("record schema 3: %v", err)
		}
		return
	}
	t.Fatal("missing fixture case")
}

func TestAdmissionCodecKeepsResultsApartFromFaults(t *testing.T) {
	w := admissionWireOf(t, loadAdmissionFixture(t))
	ref := issuance.AdmissionRef{Namespace: strings.Repeat("ab", 16), ID: "a/1"}
	respond := func(response string, err error) HostFunc {
		return func(context.Context, string, []byte) ([]byte, error) { return []byte(response), err }
	}
	fault := errors.New("binding lost")
	var transport *transportError
	if _, err := w.updateAdmissionStatus(t.Context(), respond("", fault), ref, 1); !errors.As(err, &transport) || !errors.Is(err, fault) {
		t.Fatalf("binding fault %v", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	var cancellation *cancellationError
	if _, err := w.updateAdmissionStatus(cancelled, respond(`{"output":{}}`, nil), ref, 1); !errors.As(err, &cancellation) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation %v", err)
	}
	if _, err := w.updateAdmissionStatus(t.Context(), respond(`{"error":{"codes":["stale_writer"],"message":"stale"}}`, nil), ref, 1); !errors.Is(err, storage.ErrStaleWriter) || errors.As(err, &transport) || errors.Is(err, storage.ErrAdmissionClosed) {
		t.Fatalf("refusal %v", err)
	}
	if _, err := w.updateAdmissionStatus(t.Context(), respond(`{"error":{"codes":["config"],"message":"x"}}`, nil), ref, 1); !reflect.DeepEqual(err, error(&Error{Codes: []string{"internal"}, Message: "x (invalid host codes [config])"})) {
		t.Fatalf("host config code %v", err)
	}
	if _, err := w.updateAdmissionStatus(t.Context(), respond(`{"output":{},"error":{"codes":["conflict"],"message":"x"}}`, nil), ref, 1); err == nil {
		t.Fatal("accepted output and error together")
	}
	called := false
	host := HostFunc(func(context.Context, string, []byte) ([]byte, error) { called = true; return nil, nil })
	request := storage.CreationRequest{Namespace: ref.Namespace, RetryID: strings.Repeat("A", 43), NotAfter: time.Unix(1, 0), Kind: storage.AdmissionInitial}
	for _, policy := range []storage.AdmissionPolicy{{Lifetime: -1}, {Lifetime: storage.MaxAdmissionLifetime + 1}} {
		if _, _, err := w.allocate(t.Context(), host, request, policy, 1); !errors.Is(err, credential.ErrMalformed) || called {
			t.Fatalf("lifetime %v: %v, host called %v", policy.Lifetime, err, called)
		}
	}
}

func TestAdmissionCodecRefusesMalformedOutput(t *testing.T) {
	admission := func(edit func(map[string]any)) map[string]any {
		a := map[string]any{
			"ref": map[string]any{"namespace": strings.Repeat("ab", 16), "id": "a/1"}, "origin": "2026-12-07T14:00:00.123456789Z",
			"deadline": "2026-12-07T15:00:00Z", "kind": "initial", "grant_id": "g", "grant_version": 0, "grant_datasets": []any{}, "dataset": "", "generation": 1,
		}
		edit(a)
		return a
	}
	result := func(edit func(map[string]any)) any {
		return map[string]any{"result": map[string]any{"admission": admission(edit), "status": "active"}}
	}
	receipt := func(edit func(map[string]any)) any {
		r := map[string]any{"request": strings.Repeat("A", 43) + "=", "issuance_id": "i", "dataset": "d", "credentials": []any{strings.Repeat("A", 43)}, "grant_id": "", "grant_version": 0}
		edit(r)
		return map[string]any{"receipt": r, "ok": true}
	}
	keep := func(map[string]any) {}
	valid := []struct {
		out    any
		target any
	}{
		{result(keep), &admissionStatusUpdateOutput{}},
		{receipt(keep), &addReceiptLookupOutput{}},
		{map[string]any{"receipt": nil, "ok": false}, &addReceiptLookupOutput{}},
		{map[string]any{"outcome": "expired", "grant_version": 0}, &admittedAddOutput{}},
	}
	for _, c := range valid {
		data, err := json.Marshal(c.out)
		if err != nil {
			t.Fatal(err)
		}
		if err := decodeAdmission(data, c.target); err != nil {
			t.Fatalf("valid %s: %v", data, err)
		}
	}
	malformed := []struct {
		name   string
		out    any
		target any
	}{
		{"missing status", map[string]any{"result": map[string]any{"admission": admission(keep)}}, &admissionStatusUpdateOutput{}},
		{"null grant ID", result(func(a map[string]any) { a["grant_id"] = nil }), &admissionStatusUpdateOutput{}},
		{"unknown member", result(func(a map[string]any) { a["writer"] = 1 }), &admissionStatusUpdateOutput{}},
		{"unknown kind", result(func(a map[string]any) { a["kind"] = "renewal" }), &admissionStatusUpdateOutput{}},
		{"offset instant", result(func(a map[string]any) { a["origin"] = "2026-12-07T14:00:00.123456789+00:00" }), &admissionStatusUpdateOutput{}},
		{"millisecond spelling", result(func(a map[string]any) { a["deadline"] = "2026-12-07T15:00:00.000Z" }), &admissionStatusUpdateOutput{}},
		{"deadline before origin", result(func(a map[string]any) { a["deadline"] = "2026-12-07T14:00:00Z" }), &admissionStatusUpdateOutput{}},
		{"lifetime above maximum", result(func(a map[string]any) { a["deadline"] = "2027-12-08T14:00:00Z" }), &admissionStatusUpdateOutput{}},
		{"initial with Dataset", result(func(a map[string]any) { a["dataset"] = "d" }), &admissionStatusUpdateOutput{}},
		{"refresh without version", result(func(a map[string]any) {
			a["kind"], a["dataset"], a["grant_datasets"] = "refresh", "d", []any{"d"}
		}), &admissionStatusUpdateOutput{}},
		{"refresh unsorted members", result(func(a map[string]any) {
			a["kind"], a["dataset"], a["grant_version"], a["grant_datasets"] = "refresh", "d", 1, []any{"e", "d"}
		}), &admissionStatusUpdateOutput{}},
		{"generation above uint64", result(func(a map[string]any) { a["generation"] = jsontext.Value("18446744073709551616") }), &admissionStatusUpdateOutput{}},
		{"noncanonical admission ID", result(func(a map[string]any) { a["ref"] = map[string]any{"namespace": strings.Repeat("ab", 16), "id": "a/01"} }), &admissionStatusUpdateOutput{}},
		{"unknown status", map[string]any{"result": map[string]any{"admission": admission(keep), "status": "closed"}}, &admissionStatusUpdateOutput{}},
		{"unknown creation", map[string]any{"result": map[string]any{"admission": admission(keep), "status": "active"}, "creation": "new"}, &admissionAllocateOutput{}},
		{"short digest", receipt(func(r map[string]any) { r["request"] = "AAAA" }), &addReceiptLookupOutput{}},
		{"grant ID without version", receipt(func(r map[string]any) { r["grant_id"] = "g" }), &addReceiptLookupOutput{}},
		{"noncanonical credential ID", receipt(func(r map[string]any) { r["credentials"] = []any{"x"} }), &addReceiptLookupOutput{}},
		{"duplicate credential", receipt(func(r map[string]any) { r["credentials"] = []any{strings.Repeat("A", 43), strings.Repeat("A", 43)} }), &addReceiptLookupOutput{}},
		{"ok without receipt", map[string]any{"receipt": nil, "ok": true}, &addReceiptLookupOutput{}},
		{"expired with grant version", map[string]any{"outcome": "expired", "grant_version": 1}, &admittedAddOutput{}},
		{"unknown outcome", map[string]any{"outcome": "stored", "grant_version": 0}, &admittedAddOutput{}},
		{"refresh version zero", map[string]any{"version": 0}, &admittedRefreshGrantPutOutput{}},
		{"fractional version", map[string]any{"version": jsontext.Value("1.0")}, &admittedRefreshGrantPutOutput{}},
	}
	for _, c := range malformed {
		data, err := json.Marshal(c.out)
		if err != nil {
			t.Fatal(err)
		}
		if err := decodeAdmission(data, c.target); !errors.Is(err, credential.ErrMalformed) {
			t.Errorf("%s: %s decoded with %v", c.name, data, err)
		}
	}
	if err := decodeAdmission([]byte(`{"version":1,"version":2}`), &admittedRefreshGrantPutOutput{}); err == nil {
		t.Error("accepted a duplicate member")
	}
}

// The fixture round trip checks that the codec keeps every wire value. This
// test fixes what each tag means as a Go value, from expectations written here
// rather than the codec's own tag tables.
func TestAdmissionTagsDecodeToTheirGoMeaning(t *testing.T) {
	kinds := map[string]storage.AdmissionKind{"initial": storage.AdmissionInitial, "refresh": storage.AdmissionRefresh}
	statuses := map[string]storage.AdmissionStatus{"active": storage.AdmissionActive, "expired": storage.AdmissionExpired}
	creations := map[string]admissionCreation{"created": admissionCreated, "replayed": admissionReplayed}
	outcomes := map[string]admittedAddOutcome{"committed": admittedAddCommitted, "replayed": admittedAddReplayed, "expired": admittedAddExpired}
	seen := map[string]bool{}

	fixture := loadAdmissionFixture(t)
	w := admissionWireOf(t, fixture)
	for _, c := range fixture.Cases {
		if c.Response.Error != nil {
			continue
		}
		var tags struct {
			Creation  string `json:"creation"`
			Status    string `json:"status"`
			Outcome   string `json:"outcome"`
			Admission struct {
				Kind string `json:"kind"`
			} `json:"admission"`
			Result struct {
				Status    string `json:"status"`
				Admission struct {
					Kind string `json:"kind"`
				} `json:"admission"`
			} `json:"result"`
		}
		if err := json.Unmarshal(c.Response.Output, &tags); err != nil {
			t.Fatal(err)
		}
		input := mustInput(t, c)
		var common struct {
			Admission  wireAdmissionRef `json:"admission"`
			Generation uint64           `json:"generation"`
		}
		if err := json.Unmarshal(input, &common); err != nil {
			t.Fatal(err)
		}
		ref := issuance.AdmissionRef(common.Admission)
		host, _ := fixtureHost(t, c)
		t.Run(c.Name, func(t *testing.T) {
			switch c.Method {
			case admissionAllocateMethod:
				var in admissionAllocateInput
				decodeFixtureInput(t, input, &in)
				request, err := in.Request.request()
				if err != nil {
					t.Fatal(err)
				}
				result, creation, err := w.allocate(t.Context(), host, request, storage.AdmissionPolicy{Lifetime: time.Duration(in.Policy.Lifetime)}, in.Generation)
				if err != nil || creation != creations[tags.Creation] || result.Status != statuses[tags.Result.Status] || result.Admission.Kind != kinds[tags.Result.Admission.Kind] {
					t.Fatalf("allocate = %v %v %v %v", result.Status, result.Admission.Kind, creation, err)
				}
				seen["creation "+tags.Creation], seen["status "+tags.Result.Status], seen["kind "+tags.Result.Admission.Kind] = true, true, true
			case admissionUpdateStatusMethod:
				result, err := w.updateAdmissionStatus(t.Context(), host, ref, common.Generation)
				if err != nil || result.Status != statuses[tags.Result.Status] || result.Admission.Kind != kinds[tags.Result.Admission.Kind] {
					t.Fatalf("admit = %v %v %v", result.Status, result.Admission.Kind, err)
				}
				seen["status "+tags.Result.Status], seen["kind "+tags.Result.Admission.Kind] = true, true
			case admissionGetMethod:
				observed, err := w.getAdmission(t.Context(), host, ref)
				if err != nil || observed.Status != statuses[tags.Status] || observed.Admission.Kind != kinds[tags.Admission.Kind] {
					t.Fatalf("lookup = %v %v %v", observed.Status, observed.Admission.Kind, err)
				}
				seen["status "+tags.Status], seen["kind "+tags.Admission.Kind] = true, true
			case admittedAddMethod:
				var in admittedAddInput
				decodeFixtureInput(t, input, &in)
				add, err := w.addAdmitted(t.Context(), host, ref, in.Records, in.Grant, in.IssuanceID, in.Generation)
				if err != nil || add.Outcome != outcomes[tags.Outcome] {
					t.Fatalf("add = %v %v", add.Outcome, err)
				}
				seen["outcome "+tags.Outcome] = true
			}
		})
	}
	for _, want := range []string{"kind initial", "kind refresh", "status active", "status expired", "creation created", "creation replayed", "outcome committed", "outcome replayed", "outcome expired"} {
		if !seen[want] {
			t.Errorf("the fixture never decodes %s", want)
		}
	}
}

func mustInput(t *testing.T, c admissionFixtureCase) jsontext.Value {
	t.Helper()
	var request struct {
		Input jsontext.Value `json:"input"`
	}
	if err := json.Unmarshal(c.request(), &request); err != nil {
		t.Fatal(err)
	}
	return request.Input
}
