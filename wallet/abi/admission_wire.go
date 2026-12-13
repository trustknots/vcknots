package abi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/formatwire"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

const (
	admissionAllocateMethod       = "repository.allocate_admission"
	admissionUpdateStatusMethod   = "repository.update_admission_status"
	admissionGetMethod            = "repository.get_admission"
	addReceiptLookupMethod        = "repository.lookup_add_receipt"
	admittedAddMethod             = "repository.add_admitted"
	admittedRefreshGrantPutMethod = "repository.put_admitted_refresh_grant"
)

// admissionWire encodes Repository calls for admission fixtures at their wire revision.
type admissionWire struct{ version string }

func newAdmissionWire(version string) (admissionWire, error) {
	if err := candidateRevision(version); err != nil {
		return admissionWire{}, err
	}
	return admissionWire{version: version}, nil
}

const (
	admissionCandidateWireVersion = "2.0.0-admission.1"
	indexedCandidateWireVersion   = "2.0.0-indexed.1"
)

// candidateRevision permits only explicitly defined candidate wire formats.
func candidateRevision(version string) error {
	if version != admissionCandidateWireVersion && version != indexedCandidateWireVersion {
		return fmt.Errorf("abi: unsupported candidate admission revision %q", version)
	}
	return nil
}

// admissionCreation distinguishes a new creation from an exact retry.
type admissionCreation uint8

const (
	admissionCreated admissionCreation = iota + 1
	admissionReplayed
)

// admittedAddOutcome distinguishes the results of an admitted Add.
type admittedAddOutcome uint8

const (
	admittedAddCommitted admittedAddOutcome = iota + 1
	admittedAddReplayed
	admittedAddExpired
)

type admittedAdd struct {
	Outcome      admittedAddOutcome
	GrantVersion uint64
}

// admissionObservation is an untimed read of an admission for recovery.
type admissionObservation struct {
	Admission       storage.Admission
	Status          storage.AdmissionStatus
	RecoveryPending bool
}

// admissionErrorCodes lists the additional refusal codes accepted by admission fixtures.
var admissionErrorCodes = []ErrorCode{
	{"admission_closed", "expected", storage.ErrAdmissionClosed},
	{"admission_expired", "expected", storage.ErrAdmissionExpired},
	{"stale_writer", "expected", storage.ErrStaleWriter},
}

// admissionError adds the candidate sentinels to a host refusal.
type admissionError struct{ refusal *Error }

func (e admissionError) Error() string { return e.refusal.Message }

func (e admissionError) Unwrap() []error {
	return e.refusal.unwrap(errorCodes, admissionErrorCodes)
}

func (w admissionWire) allocate(ctx context.Context, host HostFunc, request storage.CreationRequest, policy storage.AdmissionPolicy, generation uint64) (storage.AdmissionResult, admissionCreation, error) {
	if err := validatePolicy(policy); err != nil {
		return storage.AdmissionResult{}, 0, err
	}
	if err := storage.ValidateCreationRequest(request); err != nil {
		return storage.AdmissionResult{}, 0, err
	}
	in := admissionAllocateInput{Request: creationToWire(request), Policy: wireAdmissionPolicy{Lifetime: int64(policy.Lifetime)}, Generation: generation}
	var out admissionAllocateOutput
	if err := w.call(ctx, host, admissionAllocateMethod, in, &out); err != nil {
		return storage.AdmissionResult{}, 0, err
	}
	return out.result, out.creation, nil
}

func (w admissionWire) updateAdmissionStatus(ctx context.Context, host HostFunc, ref issuance.AdmissionRef, generation uint64) (storage.AdmissionResult, error) {
	if err := ref.Validate(); err != nil {
		return storage.AdmissionResult{}, err
	}
	var out admissionStatusUpdateOutput
	if err := w.call(ctx, host, admissionUpdateStatusMethod, admissionStatusUpdateInput{Admission: wireAdmissionRef(ref), Generation: generation}, &out); err != nil {
		return storage.AdmissionResult{}, err
	}
	return out.result, nil
}

func (w admissionWire) getAdmission(ctx context.Context, host HostFunc, ref issuance.AdmissionRef) (admissionObservation, error) {
	if err := ref.Validate(); err != nil {
		return admissionObservation{}, err
	}
	var out wireAdmissionObservation
	if err := w.call(ctx, host, admissionGetMethod, admissionGetInput{Admission: wireAdmissionRef(ref)}, &out); err != nil {
		return admissionObservation{}, err
	}
	return out.observation, nil
}

func (w admissionWire) lookupAddReceipt(ctx context.Context, host HostFunc, ref issuance.AdmissionRef, child issuance.ID) (storage.AddReceipt, bool, error) {
	if err := ref.Validate(); err != nil {
		return storage.AddReceipt{}, false, err
	}
	if err := storage.ValidateID(string(child)); err != nil {
		return storage.AddReceipt{}, false, err
	}
	var out addReceiptLookupOutput
	if err := w.call(ctx, host, addReceiptLookupMethod, addReceiptLookupInput{Admission: wireAdmissionRef(ref), IssuanceID: child}, &out); err != nil {
		return storage.AddReceipt{}, false, err
	}
	return out.receipt, out.ok, nil
}

func (w admissionWire) addAdmitted(ctx context.Context, host HostFunc, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, child issuance.ID, generation uint64) (admittedAdd, error) {
	in := admittedAddInput{Admission: wireAdmissionRef(ref), IssuanceID: child, Records: records, Grant: grant, Generation: generation}
	if in.Records == nil {
		in.Records = []credential.Record{}
	}
	if err := in.validate(); err != nil {
		return admittedAdd{}, err
	}
	var out admittedAddOutput
	if err := w.call(ctx, host, admittedAddMethod, in, &out); err != nil {
		return admittedAdd{}, err
	}
	return out.add, nil
}

func (w admissionWire) putAdmittedRefreshGrant(ctx context.Context, host HostFunc, ref issuance.AdmissionRef, update storage.GrantUpdate, generation uint64) (uint64, error) {
	if err := ref.Validate(); err != nil {
		return 0, err
	}
	if err := storage.ValidateGrantUpdate(update); err != nil {
		return 0, fmt.Errorf("%w: %w", credential.ErrMalformed, err)
	}
	var out admittedRefreshGrantPutOutput
	if err := w.call(ctx, host, admittedRefreshGrantPutMethod, admittedRefreshGrantPutInput{Admission: wireAdmissionRef(ref), Update: update, Generation: generation}, &out); err != nil {
		return 0, err
	}
	return out.Version, nil
}

// call sends one candidate request through the shared port call. A refusal is
// a port result; cancellation and binding faults stay distinct Go errors.
func (w admissionWire) call(ctx context.Context, host HostFunc, method string, input, output any) error {
	if err := candidateRevision(w.version); err != nil {
		return err
	}
	return host.call(ctx, method, w.version, input, func(data []byte) error { return decodeAdmission(data, output) }, func(refusal *Error) error { return admissionError{refusal: refusal} })
}

// validateAdmissionRequest is the host-side check of one candidate request, as
// ValidateRepositoryRequest is for the ordinary revision.
func validateAdmissionRequest(version string, method string, data []byte) error {
	if err := candidateRevision(version); err != nil {
		return err
	}
	var request RepositoryRequest
	if err := Unmarshal(data, &request); err != nil {
		return fmt.Errorf("%w: repository request: %w", credential.ErrMalformed, err)
	}
	if request.RepositoryVersion != version {
		return fmt.Errorf("%w: repository_version %s required", credential.ErrSchema, version)
	}
	var target any
	switch method {
	case admissionAllocateMethod:
		target = &admissionAllocateInput{}
	case admissionUpdateStatusMethod:
		target = &admissionStatusUpdateInput{}
	case admissionGetMethod:
		target = &admissionGetInput{}
	case addReceiptLookupMethod:
		target = &addReceiptLookupInput{}
	case admittedAddMethod:
		target = &admittedAddInput{}
	case admittedRefreshGrantPutMethod:
		target = &admittedRefreshGrantPutInput{}
	case admissionNamespaceMethod:
		target = &admissionNamespaceInput{}
	case pendingEndsMethod:
		// The listing takes exactly an empty object; decoding into an empty
		// struct would also take null.
		if request.Input.Kind() != '{' {
			return fmt.Errorf("%w: %s input must be an object", credential.ErrMalformed, method)
		}
		target = &pendingEndsInput{}
	case admittedEndMethod:
		target = &admittedEndInput{}
	case targetReserveMethod:
		target = &targetReserveInput{}
	case targetClaimMethod:
		target = &targetClaimInput{}
	case targetOutcomeMethod:
		target = &targetOutcomeInput{}
	case targetAdvanceMethod:
		target = &targetAdvanceInput{}
	default:
		return fmt.Errorf("abi: unknown candidate admission method %q", method)
	}
	return decodeAdmission(request.Input, target)
}

// decodeAdmission decodes one candidate value strictly and checks it once.
func decodeAdmission(data []byte, v any) error {
	if err := formatwire.Unmarshal(data, v, admissionUnmarshalers); err != nil {
		return fmt.Errorf("%w: %w", credential.ErrMalformed, err)
	}
	checked, ok := v.(interface{ validate() error })
	if !ok {
		return nil
	}
	err := checked.validate()
	if err != nil && !errors.Is(err, credential.ErrMalformed) {
		err = fmt.Errorf("%w: %w", credential.ErrMalformed, err)
	}
	return err
}

// Wire values. Every member is required; only lookup_add_receipt's receipt may be null.

type wireAdmissionRef struct {
	Namespace string `json:"namespace"`
	ID        string `json:"id"`
}

type wireCreationRequest struct {
	Namespace string               `json:"namespace"`
	RetryID   string               `json:"retry_id"`
	NotAfter  string               `json:"not_after"`
	Kind      string               `json:"kind"`
	Dataset   credential.DatasetID `json:"dataset"`
}

type wireAdmissionPolicy struct {
	Lifetime int64 `json:"lifetime"`
}

type wireAdmission struct {
	Ref           wireAdmissionRef       `json:"ref"`
	Origin        string                 `json:"origin"`
	Deadline      string                 `json:"deadline"`
	Kind          string                 `json:"kind"`
	GrantID       string                 `json:"grant_id"`
	GrantVersion  uint64                 `json:"grant_version"`
	GrantDatasets []credential.DatasetID `json:"grant_datasets"`
	Dataset       credential.DatasetID   `json:"dataset"`
	Generation    uint64                 `json:"generation"`
}

type wireAdmissionResult struct {
	Admission wireAdmission `json:"admission"`
	Status    string        `json:"status"`
}

type wireAddReceipt struct {
	Request      []byte               `json:"request"`
	IssuanceID   issuance.ID          `json:"issuance_id"`
	Dataset      credential.DatasetID `json:"dataset"`
	Credentials  []credential.ID      `json:"credentials"`
	GrantID      string               `json:"grant_id"`
	GrantVersion uint64               `json:"grant_version"`
}

type admissionAllocateInput struct {
	Request    wireCreationRequest `json:"request"`
	Policy     wireAdmissionPolicy `json:"policy"`
	Generation uint64              `json:"generation"`
}

type admissionAllocateOutput struct {
	Result   wireAdmissionResult `json:"result"`
	Creation string              `json:"creation"`

	result   storage.AdmissionResult
	creation admissionCreation
}

type admissionStatusUpdateInput struct {
	Admission  wireAdmissionRef `json:"admission"`
	Generation uint64           `json:"generation"`
}

type admissionStatusUpdateOutput struct {
	Result wireAdmissionResult `json:"result"`

	result storage.AdmissionResult
}

type admissionGetInput struct {
	Admission wireAdmissionRef `json:"admission"`
}

type wireAdmissionObservation struct {
	Admission       wireAdmission `json:"admission"`
	Status          string        `json:"status"`
	RecoveryPending bool          `json:"recovery_pending"`

	observation admissionObservation
}

type addReceiptLookupInput struct {
	Admission  wireAdmissionRef `json:"admission"`
	IssuanceID issuance.ID      `json:"issuance_id"`
}

type addReceiptLookupOutput struct {
	Receipt *wireAddReceipt `json:"receipt"`
	OK      bool            `json:"ok"`

	receipt storage.AddReceipt
	ok      bool
}

type admittedAddInput struct {
	Admission  wireAdmissionRef    `json:"admission"`
	IssuanceID issuance.ID         `json:"issuance_id"`
	Records    []credential.Record `json:"records"`
	Grant      wallet.GrantWrite   `json:"grant"`
	Generation uint64              `json:"generation"`
}

type admittedAddOutput struct {
	Outcome      string `json:"outcome"`
	GrantVersion uint64 `json:"grant_version"`

	add admittedAdd
}

type admittedRefreshGrantPutInput struct {
	Admission  wireAdmissionRef   `json:"admission"`
	Update     wallet.GrantUpdate `json:"update"`
	Generation uint64             `json:"generation"`
}

type admittedRefreshGrantPutOutput struct {
	Version uint64 `json:"version"`
}

type (
	requiredWireAdmissionRef              wireAdmissionRef
	requiredWireCreationRequest           wireCreationRequest
	requiredWireAdmissionPolicy           wireAdmissionPolicy
	requiredWireAdmission                 wireAdmission
	requiredWireAdmissionResult           wireAdmissionResult
	requiredWireAddReceipt                wireAddReceipt
	requiredAdmissionAllocateInput        admissionAllocateInput
	requiredAdmissionAllocateOutput       admissionAllocateOutput
	requiredAdmissionStatusUpdateInput    admissionStatusUpdateInput
	requiredAdmissionStatusUpdateOutput   admissionStatusUpdateOutput
	requiredAdmissionGetInput             admissionGetInput
	requiredWireAdmissionObservation      wireAdmissionObservation
	requiredAddReceiptLookupInput         addReceiptLookupInput
	requiredAddReceiptLookupOutput        addReceiptLookupOutput
	requiredAdmittedAddInput              admittedAddInput
	requiredAdmittedAddOutput             admittedAddOutput
	requiredAdmittedRefreshGrantPutInput  admittedRefreshGrantPutInput
	requiredAdmittedRefreshGrantPutOutput admittedRefreshGrantPutOutput
)

var admissionUnmarshalers = json.JoinUnmarshalers(
	unmarshalRequired(func(v requiredWireAdmissionRef) wireAdmissionRef { return wireAdmissionRef(v) }, "namespace", "id"),
	unmarshalRequired(func(v requiredWireCreationRequest) wireCreationRequest { return wireCreationRequest(v) }, "namespace", "retry_id", "not_after", "kind", "dataset"),
	unmarshalRequired(func(v requiredWireAdmissionPolicy) wireAdmissionPolicy { return wireAdmissionPolicy(v) }, "lifetime"),
	unmarshalRequired(func(v requiredWireAdmission) wireAdmission { return wireAdmission(v) }, "ref", "origin", "deadline", "kind", "grant_id", "grant_version", "grant_datasets", "dataset", "generation"),
	unmarshalRequired(func(v requiredWireAdmissionResult) wireAdmissionResult { return wireAdmissionResult(v) }, "admission", "status"),
	unmarshalRequired(func(v requiredWireAddReceipt) wireAddReceipt { return wireAddReceipt(v) }, "request", "issuance_id", "dataset", "credentials", "grant_id", "grant_version"),
	unmarshalRequired(func(v requiredAdmissionAllocateInput) admissionAllocateInput { return admissionAllocateInput(v) }, "request", "policy", "generation"),
	unmarshalRequired(func(v requiredAdmissionAllocateOutput) admissionAllocateOutput { return admissionAllocateOutput(v) }, "result", "creation"),
	unmarshalRequired(func(v requiredAdmissionStatusUpdateInput) admissionStatusUpdateInput {
		return admissionStatusUpdateInput(v)
	}, "admission", "generation"),
	unmarshalRequired(func(v requiredAdmissionStatusUpdateOutput) admissionStatusUpdateOutput {
		return admissionStatusUpdateOutput(v)
	}, "result"),
	unmarshalRequired(func(v requiredAdmissionGetInput) admissionGetInput { return admissionGetInput(v) }, "admission"),
	unmarshalRequired(func(v requiredWireAdmissionObservation) wireAdmissionObservation { return wireAdmissionObservation(v) }, "admission", "status", "recovery_pending"),
	unmarshalRequired(func(v requiredAddReceiptLookupInput) addReceiptLookupInput { return addReceiptLookupInput(v) }, "admission", "issuance_id"),
	unmarshalRequired(func(v requiredAddReceiptLookupOutput) addReceiptLookupOutput { return addReceiptLookupOutput(v) }, "receipt?", "ok"),
	unmarshalRequired(func(v requiredAdmittedAddInput) admittedAddInput { return admittedAddInput(v) }, "admission", "issuance_id", "records", "grant", "generation"),
	unmarshalRequired(func(v requiredAdmittedAddOutput) admittedAddOutput { return admittedAddOutput(v) }, "outcome", "grant_version"),
	unmarshalRequired(func(v requiredAdmittedRefreshGrantPutInput) admittedRefreshGrantPutInput {
		return admittedRefreshGrantPutInput(v)
	}, "admission", "update", "generation"),
	unmarshalRequired(func(v requiredAdmittedRefreshGrantPutOutput) admittedRefreshGrantPutOutput {
		return admittedRefreshGrantPutOutput(v)
	}, "version"),
	targetUnmarshalers,
	unmarshalers,
)

// Conversions and checks. Decoding is strict: a value the Go side would never
// encode is refused rather than normalized.

func validatePolicy(policy storage.AdmissionPolicy) error {
	if policy.Lifetime < 0 || policy.Lifetime > storage.MaxAdmissionLifetime {
		return fmt.Errorf("%w: admission lifetime %d outside [0, %d]", credential.ErrMalformed, policy.Lifetime, storage.MaxAdmissionLifetime)
	}
	return nil
}

// formatInstant writes t as canonical UTC RFC 3339 with every nanosecond kept.
func formatInstant(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// parseInstant accepts only the spelling formatInstant writes.
func parseInstant(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || formatInstant(t) != s || !storage.RepresentableTime(t) {
		return time.Time{}, fmt.Errorf("%w: instant %q is not canonical UTC RFC 3339", credential.ErrMalformed, s)
	}
	return t.UTC(), nil
}

var (
	admissionKinds    = map[storage.AdmissionKind]string{storage.AdmissionInitial: "initial", storage.AdmissionRefresh: "refresh"}
	admissionStatuses = map[storage.AdmissionStatus]string{storage.AdmissionActive: "active", storage.AdmissionExpired: "expired"}
	creationTags      = map[admissionCreation]string{admissionCreated: "created", admissionReplayed: "replayed"}
	addOutcomes       = map[admittedAddOutcome]string{admittedAddCommitted: "committed", admittedAddReplayed: "replayed", admittedAddExpired: "expired"}
)

func parseTag[T comparable](tags map[T]string, name, tag string) (T, error) {
	for value, spelling := range tags {
		if spelling == tag {
			return value, nil
		}
	}
	var zero T
	return zero, fmt.Errorf("%w: unknown %s %q", credential.ErrMalformed, name, tag)
}

func creationToWire(request storage.CreationRequest) wireCreationRequest {
	return wireCreationRequest{Namespace: request.Namespace, RetryID: request.RetryID, NotAfter: formatInstant(request.NotAfter), Kind: admissionKinds[request.Kind], Dataset: request.Dataset}
}

func (w wireCreationRequest) request() (storage.CreationRequest, error) {
	notAfter, err := parseInstant(w.NotAfter)
	if err != nil {
		return storage.CreationRequest{}, err
	}
	kind, err := parseTag(admissionKinds, "admission kind", w.Kind)
	if err != nil {
		return storage.CreationRequest{}, err
	}
	request := storage.CreationRequest{Namespace: w.Namespace, RetryID: w.RetryID, NotAfter: notAfter, Kind: kind, Dataset: w.Dataset}
	return request, storage.ValidateCreationRequest(request)
}

func admissionToWire(a storage.Admission) wireAdmission {
	datasets := a.GrantDatasets
	if datasets == nil {
		datasets = []credential.DatasetID{}
	}
	return wireAdmission{
		Ref: wireAdmissionRef(a.Ref), Origin: formatInstant(a.Origin), Deadline: formatInstant(a.Deadline), Kind: admissionKinds[a.Kind],
		GrantID: a.GrantID, GrantVersion: a.GrantVersion, GrantDatasets: datasets, Dataset: a.Dataset, Generation: a.Generation,
	}
}

func (w wireAdmission) admission() (storage.Admission, error) {
	malformed := func(what string) error { return fmt.Errorf("%w: admission %s", credential.ErrMalformed, what) }
	ref := issuance.AdmissionRef(w.Ref)
	if err := ref.Validate(); err != nil {
		return storage.Admission{}, err
	}
	origin, err := parseInstant(w.Origin)
	if err != nil {
		return storage.Admission{}, err
	}
	deadline, err := parseInstant(w.Deadline)
	if err != nil {
		return storage.Admission{}, err
	}
	if !deadline.After(origin) || deadline.Sub(origin) > storage.MaxAdmissionLifetime {
		return storage.Admission{}, malformed("lifetime")
	}
	kind, err := parseTag(admissionKinds, "admission kind", w.Kind)
	if err != nil {
		return storage.Admission{}, err
	}
	if storage.ValidateID(w.GrantID) != nil {
		return storage.Admission{}, malformed("grant ID")
	}
	a := storage.Admission{Ref: ref, Origin: origin, Deadline: deadline, Kind: kind, GrantID: w.GrantID, GrantVersion: w.GrantVersion, Dataset: w.Dataset, Generation: w.Generation}
	switch kind {
	case storage.AdmissionInitial:
		if w.GrantVersion != 0 || len(w.GrantDatasets) != 0 || w.Dataset != "" {
			return storage.Admission{}, malformed("initial grant")
		}
	case storage.AdmissionRefresh:
		members := w.GrantDatasets
		if w.GrantVersion == 0 || len(members) == 0 || !slices.IsSorted(members) || len(slices.Compact(slices.Clone(members))) != len(members) || !slices.Contains(members, w.Dataset) {
			return storage.Admission{}, malformed("refresh grant")
		}
		for _, member := range members {
			if storage.ValidateID(string(member)) != nil {
				return storage.Admission{}, malformed("refresh grant member")
			}
		}
		a.GrantDatasets = slices.Clone(members)
	}
	return a, nil
}

func resultToWire(r storage.AdmissionResult) wireAdmissionResult {
	return wireAdmissionResult{Admission: admissionToWire(r.Admission), Status: admissionStatuses[r.Status]}
}

func (w wireAdmissionResult) result() (storage.AdmissionResult, error) {
	admission, err := w.Admission.admission()
	if err != nil {
		return storage.AdmissionResult{}, err
	}
	status, err := parseTag(admissionStatuses, "admission status", w.Status)
	return storage.AdmissionResult{Admission: admission, Status: status}, err
}

func receiptToWire(r storage.AddReceipt) wireAddReceipt {
	return wireAddReceipt{Request: r.Request[:], IssuanceID: r.Issuance, Dataset: r.Dataset, Credentials: slices.Clone(r.Credentials), GrantID: r.GrantID, GrantVersion: r.GrantVersion}
}

func (w wireAddReceipt) receipt() (storage.AddReceipt, error) {
	malformed := func(what string) error { return fmt.Errorf("%w: Add receipt %s", credential.ErrMalformed, what) }
	if len(w.Request) != sha256.Size {
		return storage.AddReceipt{}, malformed("request digest")
	}
	if storage.ValidateID(string(w.IssuanceID)) != nil || storage.ValidateID(string(w.Dataset)) != nil {
		return storage.AddReceipt{}, malformed("identity")
	}
	if len(w.Credentials) == 0 || len(slices.Compact(slices.Sorted(slices.Values(w.Credentials)))) != len(w.Credentials) {
		return storage.AddReceipt{}, malformed("credentials")
	}
	for _, id := range w.Credentials {
		decoded, err := base64.RawURLEncoding.DecodeString(string(id))
		if err != nil || len(decoded) != sha256.Size || base64.RawURLEncoding.EncodeToString(decoded) != string(id) {
			return storage.AddReceipt{}, malformed("credential ID")
		}
	}
	if (w.GrantID == "") != (w.GrantVersion == 0) {
		return storage.AddReceipt{}, malformed("grant")
	}
	r := storage.AddReceipt{Issuance: w.IssuanceID, Dataset: w.Dataset, Credentials: slices.Clone(w.Credentials), GrantID: w.GrantID, GrantVersion: w.GrantVersion}
	copy(r.Request[:], w.Request)
	return r, nil
}

func (in *admissionAllocateInput) validate() error {
	if _, err := in.Request.request(); err != nil {
		return err
	}
	return validatePolicy(storage.AdmissionPolicy{Lifetime: time.Duration(in.Policy.Lifetime)})
}

func (out *admissionAllocateOutput) validate() (err error) {
	if out.result, err = out.Result.result(); err != nil {
		return err
	}
	out.creation, err = parseTag(creationTags, "creation", out.Creation)
	return err
}

func (in *admissionStatusUpdateInput) validate() error {
	return issuance.AdmissionRef(in.Admission).Validate()
}

func (out *admissionStatusUpdateOutput) validate() (err error) {
	out.result, err = out.Result.result()
	return err
}

func (in *admissionGetInput) validate() error {
	return issuance.AdmissionRef(in.Admission).Validate()
}

func (out *wireAdmissionObservation) validate() error {
	admission, err := out.Admission.admission()
	if err != nil {
		return err
	}
	status, err := parseTag(admissionStatuses, "admission status", out.Status)
	out.observation = admissionObservation{Admission: admission, Status: status, RecoveryPending: out.RecoveryPending}
	return err
}

func (in *addReceiptLookupInput) validate() error {
	if err := issuance.AdmissionRef(in.Admission).Validate(); err != nil {
		return err
	}
	return storage.ValidateID(string(in.IssuanceID))
}

func (out *addReceiptLookupOutput) validate() (err error) {
	if (out.Receipt != nil) != out.OK {
		return fmt.Errorf("%w: Add receipt lookup ok differs from its receipt", credential.ErrMalformed)
	}
	out.ok = out.OK
	if out.Receipt != nil {
		out.receipt, err = out.Receipt.receipt()
	}
	return err
}

func (in *admittedAddInput) validate() error {
	if err := issuance.AdmissionRef(in.Admission).Validate(); err != nil {
		return err
	}
	if err := storage.ValidateID(string(in.IssuanceID)); err != nil {
		return err
	}
	if err := storage.ValidateGrantWrite(in.Records, in.Grant); err != nil {
		return err
	}
	// The same preconditions as the Repository's Add: one non-empty Dataset,
	// valid records and bounded key IDs.
	for _, record := range in.Records {
		if record.Dataset == "" || record.Dataset != in.Records[0].Dataset {
			return fmt.Errorf("%w: Add requires one non-empty Dataset", credential.ErrMalformed)
		}
		if err := record.Validate(); err != nil {
			return err
		}
		if record.BoundKey != "" {
			if err := storage.ValidateID(record.BoundKey); err != nil {
				return err
			}
		}
	}
	return nil
}

func (out *admittedAddOutput) validate() (err error) {
	if out.add.Outcome, err = parseTag(addOutcomes, "Add outcome", out.Outcome); err != nil {
		return err
	}
	if out.add.Outcome == admittedAddExpired && out.GrantVersion != 0 {
		return fmt.Errorf("%w: expired Add reports a grant version", credential.ErrMalformed)
	}
	out.add.GrantVersion = out.GrantVersion
	return nil
}

func (in *admittedRefreshGrantPutInput) validate() error {
	if err := issuance.AdmissionRef(in.Admission).Validate(); err != nil {
		return err
	}
	if err := storage.ValidateGrantUpdate(in.Update); err != nil {
		return fmt.Errorf("%w: %w", credential.ErrMalformed, err)
	}
	return nil
}

func (out *admittedRefreshGrantPutOutput) validate() error {
	if out.Version == 0 {
		return fmt.Errorf("%w: refresh grant version zero", credential.ErrMalformed)
	}
	return nil
}
