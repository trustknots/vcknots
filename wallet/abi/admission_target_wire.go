package abi

import (
	"context"
	"crypto/sha256"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// The candidate calls below complete the admission wire: the namespace, the
// admitted End and the four target decisions. Like the calls beside them they
// exist only at a candidate revision.

const (
	admissionNamespaceMethod = "repository.admission_namespace"
	admittedEndMethod        = "repository.put_issuance_end_admitted"
	targetReserveMethod      = "repository.reserve_target"
	targetClaimMethod        = "repository.claim_target_dispatch"
	targetOutcomeMethod      = "repository.record_target_outcome"
	targetAdvanceMethod      = "repository.advance_target"
)

// An admitted record crosses as the wire-4 record without its admission and
// the admission beside it, so the ordinary record wire never carries one.
type wireAdmittedRecord struct {
	Record    issuance.Record   `json:"record"`
	Admission *wireRecordAdmits `json:"admission"`
}

type wireRecordAdmits struct {
	Ref      wireAdmissionRef `json:"ref"`
	Deadline string           `json:"deadline"`
}

type wireTarget struct {
	Issuer        string   `json:"issuer"`
	Configuration string   `json:"configuration"`
	Kind          string   `json:"kind"`
	Selector      string   `json:"selector"`
	Format        string   `json:"format"`
	Types         []string `json:"types"`
	PolicyDigest  string   `json:"policy_digest"`
}

type wireTargetAt struct {
	Position int         `json:"position"`
	Child    issuance.ID `json:"child"`
}

type wireTargetSlot struct {
	Child       wireAdmittedRecord `json:"child"`
	Phase       string             `json:"phase"`
	Attempt     uint64             `json:"attempt"`
	Dispatch    string             `json:"dispatch"`
	Answer      string             `json:"answer"`
	Operation   string             `json:"operation"`
	Transaction string             `json:"transaction"`
	NotBefore   string             `json:"not_before"`
	Response    []byte             `json:"response"`
	Outcome     string             `json:"outcome"`
}

type wireTargetOutcome struct {
	Kind        string `json:"kind"`
	Transaction string `json:"transaction"`
	NotBefore   string `json:"not_before"`
	Response    []byte `json:"response"`
}

type wireTargetDecision struct {
	Admission      wireAdmissionRef     `json:"admission"`
	Kind           string               `json:"kind"`
	Status         string               `json:"status"`
	GrantID        string               `json:"grant_id"`
	GrantVersion   uint64               `json:"grant_version"`
	RefreshVersion uint64               `json:"refresh_version"`
	Plan           []wireTarget         `json:"plan"`
	Position       int                  `json:"position"`
	Superseded     bool                 `json:"superseded"`
	Slot           *wireTargetSlot      `json:"slot"`
	Join           *wireAddReceipt      `json:"join"`
	Receipt        *wireAddReceipt      `json:"receipt,omitempty"`
	End            *storage.IssuanceEnd `json:"end,omitempty"`
	Action         string               `json:"action"`
	Disposition    string               `json:"disposition"`
	Reason         string               `json:"reason"`

	resolution storage.TargetDecision
}

type admissionNamespaceInput struct{}

type admissionNamespaceOutput struct {
	Namespace string `json:"namespace"`
}

type admittedEndInput struct {
	Admission wireAdmissionRef `json:"admission"`
	// Request is the End request whose record crosses without its admission;
	// RecordAdmission is that admission when the record carries one.
	Request         wallet.IssuanceEndRequest `json:"request"`
	RecordAdmission *wireRecordAdmits         `json:"record_admission"`
	Generation      uint64                    `json:"generation"`

	request storage.IssuanceEndRequest
}

type targetReserveInput struct {
	FlowID     string              `json:"flow_id"`
	Admission  wireAdmissionRef    `json:"admission"`
	Entry      string              `json:"entry"`
	Plan       []wireTarget        `json:"plan"`
	Observed   wireTargetAt        `json:"observed"`
	Candidate  *wireAdmittedRecord `json:"candidate"`
	Generation uint64              `json:"generation"`

	request storage.TargetRequest
}

type targetClaimInput struct {
	Admission  wireAdmissionRef `json:"admission"`
	At         wireTargetAt     `json:"at"`
	Observed   uint64           `json:"observed"`
	Operation  string           `json:"operation"`
	Dispatch   string           `json:"dispatch"`
	Generation uint64           `json:"generation"`

	operation storage.TargetOperation
}

type targetClaimOutput struct {
	Outcome string         `json:"outcome"`
	Slot    wireTargetSlot `json:"slot"`

	outcome storage.ClaimOutcome
	slot    storage.TargetSlot
}

type targetOutcomeInput struct {
	Admission  wireAdmissionRef  `json:"admission"`
	At         wireTargetAt      `json:"at"`
	Attempt    uint64            `json:"attempt"`
	Dispatch   string            `json:"dispatch"`
	Outcome    wireTargetOutcome `json:"outcome"`
	Generation uint64            `json:"generation"`

	outcome storage.TargetOutcome
}

type targetSlotOutput struct {
	Slot wireTargetSlot `json:"slot"`
}

type targetAdvanceInput struct {
	Admission  wireAdmissionRef    `json:"admission"`
	At         wireTargetAt        `json:"at"`
	Next       *wireAdmittedRecord `json:"next"`
	Generation uint64              `json:"generation"`

	next *issuance.Record
}

type (
	requiredWireAdmittedRecord       wireAdmittedRecord
	requiredWireRecordAdmits         wireRecordAdmits
	requiredWireTarget               wireTarget
	requiredWireTargetAt             wireTargetAt
	requiredWireTargetSlot           wireTargetSlot
	requiredWireTargetOutcome        wireTargetOutcome
	requiredWireTargetDecision       wireTargetDecision
	requiredAdmissionNamespaceOutput admissionNamespaceOutput
	requiredAdmittedEndInput         admittedEndInput
	requiredTargetReserveInput       targetReserveInput
	requiredTargetClaimInput         targetClaimInput
	requiredTargetClaimOutput        targetClaimOutput
	requiredTargetOutcomeInput       targetOutcomeInput
	requiredTargetSlotOutput         targetSlotOutput
	requiredTargetAdvanceInput       targetAdvanceInput
	requiredAdmissionNamespaceInput  admissionNamespaceInput
	requiredPendingEndsInput         pendingEndsInput
)

var targetUnmarshalers = json.JoinUnmarshalers(
	unmarshalRequired(func(v requiredWireAdmittedRecord) wireAdmittedRecord { return wireAdmittedRecord(v) }, "record", "admission?"),
	unmarshalRequired(func(v requiredWireRecordAdmits) wireRecordAdmits { return wireRecordAdmits(v) }, "ref", "deadline"),
	unmarshalRequired(func(v requiredWireTarget) wireTarget { return wireTarget(v) }, "issuer", "configuration", "kind", "selector", "format", "types", "policy_digest"),
	unmarshalRequired(func(v requiredWireTargetAt) wireTargetAt { return wireTargetAt(v) }, "position", "child"),
	unmarshalRequired(func(v requiredWireTargetSlot) wireTargetSlot { return wireTargetSlot(v) }, "child", "phase", "attempt", "dispatch", "answer", "operation", "transaction", "not_before", "response", "outcome"),
	unmarshalRequired(func(v requiredWireTargetOutcome) wireTargetOutcome { return wireTargetOutcome(v) }, "kind", "transaction", "not_before", "response"),
	unmarshalRequired(func(v requiredWireTargetDecision) wireTargetDecision { return wireTargetDecision(v) },
		"admission", "kind", "status", "grant_id", "grant_version", "refresh_version", "plan", "position", "superseded", "slot?", "join?", "action", "disposition", "reason"),
	unmarshalRequired(func(v requiredAdmissionNamespaceInput) admissionNamespaceInput { return admissionNamespaceInput(v) }),
	unmarshalRequired(func(v requiredPendingEndsInput) pendingEndsInput { return pendingEndsInput(v) }),
	unmarshalRequired(func(v requiredAdmissionNamespaceOutput) admissionNamespaceOutput { return admissionNamespaceOutput(v) }, "namespace"),
	unmarshalRequired(func(v requiredAdmittedEndInput) admittedEndInput { return admittedEndInput(v) }, "admission", "request", "record_admission?", "generation"),
	unmarshalRequired(func(v requiredTargetReserveInput) targetReserveInput { return targetReserveInput(v) }, "admission", "entry", "plan", "observed", "candidate?", "flow_id", "generation"),
	unmarshalRequired(func(v requiredTargetClaimInput) targetClaimInput { return targetClaimInput(v) }, "admission", "at", "observed", "operation", "dispatch", "generation"),
	unmarshalRequired(func(v requiredTargetClaimOutput) targetClaimOutput { return targetClaimOutput(v) }, "outcome", "slot"),
	unmarshalRequired(func(v requiredTargetOutcomeInput) targetOutcomeInput { return targetOutcomeInput(v) }, "admission", "at", "attempt", "dispatch", "outcome", "generation"),
	unmarshalRequired(func(v requiredTargetSlotOutput) targetSlotOutput { return targetSlotOutput(v) }, "slot"),
	unmarshalRequired(func(v requiredTargetAdvanceInput) targetAdvanceInput { return targetAdvanceInput(v) }, "admission", "at", "next?", "generation"),
)

var (
	selectorKinds  = map[storage.SelectorKind]string{storage.SelectorIdentifier: "identifier", storage.SelectorConfiguration: "configuration"}
	targetPhases   = map[storage.TargetPhase]string{storage.TargetReserved: "reserved", storage.TargetDispatched: "dispatched", storage.TargetDeferred: "deferred", storage.TargetReceived: "received", storage.TargetEnded: "ended"}
	targetOps      = map[storage.TargetOperation]string{storage.OperationRequest: "request", storage.OperationPoll: "poll"}
	outcomeKinds   = map[storage.OutcomeKind]string{storage.OutcomeDeferred: "deferred", storage.OutcomeReceived: "received", storage.OutcomeRetry: "retry"}
	targetEntries  = map[storage.TargetEntry]string{storage.EntryRequest: "request", storage.EntryDeferred: "deferred"}
	claimOutcomes  = map[storage.ClaimOutcome]string{storage.ClaimGranted: "granted", storage.ClaimReplayed: "replayed", storage.ClaimExpired: "expired", storage.ClaimEarly: "early"}
	targetActions  = map[storage.TargetAction]string{storage.ActionNone: "none", storage.ActionRequest: "request", storage.ActionPoll: "poll", storage.ActionReceive: "receive", storage.ActionSettle: "settle", storage.ActionAdvance: "advance"}
	dispositions   = map[storage.TargetDisposition]string{storage.TargetContinue: "continue", storage.TargetFinish: "finish", storage.TargetHold: "hold"}
	targetReasons  = map[storage.TargetReason]string{storage.ReasonNone: "none", storage.ReasonNoPlan: "no_plan", storage.ReasonNoCandidate: "no_candidate", storage.ReasonExpired: "expired", storage.ReasonDispatchUnknown: "dispatch_unknown", storage.ReasonReceiptMissing: "receipt_missing", storage.ReasonEndMissing: "end_missing", storage.ReasonDeferred: "deferred", storage.ReasonNothingToPoll: "nothing_to_poll", storage.ReasonPlanDone: "plan_done", storage.ReasonSuperseded: "superseded"}
	issuanceStates = map[issuance.State]string{}
)

func init() {
	for _, state := range []issuance.State{issuance.StateStarted, issuance.StateDeferred, issuance.StateCompleted, issuance.StateFailed} {
		issuanceStates[state] = state.String()
	}
}

// optionalTag spells a zero value as the empty string.
func optionalTag[T comparable](tags map[T]string, v T) string {
	var zero T
	if v == zero {
		return ""
	}
	return tags[v]
}

func parseOptionalTag[T comparable](tags map[T]string, name, tag string) (T, error) {
	var zero T
	if tag == "" {
		return zero, nil
	}
	return parseTag(tags, name, tag)
}

// optionalInstant spells the zero time as the empty string.
func optionalInstant(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatInstant(t)
}

func parseOptionalInstant(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return parseInstant(s)
}

func parseDigest(b []byte, what string) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	if len(b) != sha256.Size {
		return digest, fmt.Errorf("%w: %s digest", credential.ErrMalformed, what)
	}
	copy(digest[:], b)
	return digest, nil
}

func admittedRecordToWire(r issuance.Record) wireAdmittedRecord {
	w := wireAdmittedRecord{}
	if r.Admission != nil {
		w.Admission = &wireRecordAdmits{Ref: wireAdmissionRef(r.Admission.Ref), Deadline: formatInstant(r.Admission.Deadline)}
	}
	r.Admission = nil
	w.Record = r
	return w
}

func (w wireAdmittedRecord) record() (issuance.Record, error) {
	r := w.Record
	if w.Admission != nil {
		deadline, err := parseInstant(w.Admission.Deadline)
		if err != nil {
			return issuance.Record{}, err
		}
		admitted := issuance.Admitted{Ref: issuance.AdmissionRef(w.Admission.Ref), Deadline: deadline}
		if err := admitted.Validate(); err != nil {
			return issuance.Record{}, err
		}
		r.Admission = &admitted
	}
	return r, nil
}

// admittedChild decodes a record under ref: an admission it carries is ref.
func (w wireAdmittedRecord) admittedChild(ref issuance.AdmissionRef) (issuance.Record, error) {
	r, err := w.record()
	if err != nil {
		return issuance.Record{}, err
	}
	if r.Admission != nil && r.Admission.Ref != ref {
		return issuance.Record{}, fmt.Errorf("%w: target child outside its admission", credential.ErrMalformed)
	}
	return r, nil
}

func targetToWire(t storage.Target) wireTarget {
	types := t.Types
	if types == nil {
		types = []string{}
	}
	return wireTarget{Issuer: t.Issuer, Configuration: t.Configuration, Kind: selectorKinds[t.Kind], Selector: t.Selector, Format: t.Format, Types: slices.Clone(types), PolicyDigest: t.PolicyDigest}
}

func (w wireTarget) target() (storage.Target, error) {
	kind, err := parseTag(selectorKinds, "selector kind", w.Kind)
	if err != nil {
		return storage.Target{}, err
	}
	if w.Issuer == "" || w.Selector == "" || w.Format == "" {
		return storage.Target{}, fmt.Errorf("%w: target identity", credential.ErrMalformed)
	}
	return storage.Target{Issuer: w.Issuer, Configuration: w.Configuration, Kind: kind, Selector: w.Selector, Format: w.Format, Types: slices.Clone(w.Types), PolicyDigest: w.PolicyDigest}, nil
}

func planToWire(plan []storage.Target) []wireTarget {
	out := make([]wireTarget, 0, len(plan))
	for _, t := range plan {
		out = append(out, targetToWire(t))
	}
	return out
}

func planFromWire(plan []wireTarget) ([]storage.Target, error) {
	var out []storage.Target
	for _, w := range plan {
		t, err := w.target()
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

func (w wireTargetAt) at() (storage.TargetAt, error) {
	if w.Position < 0 || w.Child != "" && storage.ValidateID(string(w.Child)) != nil {
		return storage.TargetAt{}, fmt.Errorf("%w: target position", credential.ErrMalformed)
	}
	return storage.TargetAt(w), nil
}

func slotToWire(s storage.TargetSlot) wireTargetSlot {
	return wireTargetSlot{
		Child: admittedRecordToWire(s.Child), Phase: targetPhases[s.Phase], Attempt: s.Attempt, Dispatch: s.Dispatch,
		Answer: optionalTag(outcomeKinds, s.Answer), Operation: optionalTag(targetOps, s.Operation), Transaction: s.Transaction,
		NotBefore: optionalInstant(s.NotBefore), Response: s.Response[:], Outcome: optionalTag(issuanceStates, s.Outcome),
	}
}

func (w wireTargetSlot) slot(ref issuance.AdmissionRef) (storage.TargetSlot, error) {
	child, err := w.Child.admittedChild(ref)
	if err != nil {
		return storage.TargetSlot{}, err
	}
	s := storage.TargetSlot{Child: child, Attempt: w.Attempt, Dispatch: w.Dispatch, Transaction: w.Transaction}
	if s.Phase, err = parseTag(targetPhases, "target phase", w.Phase); err != nil {
		return storage.TargetSlot{}, err
	}
	if s.Answer, err = parseOptionalTag(outcomeKinds, "target answer", w.Answer); err != nil {
		return storage.TargetSlot{}, err
	}
	if s.Operation, err = parseOptionalTag(targetOps, "target operation", w.Operation); err != nil {
		return storage.TargetSlot{}, err
	}
	if s.NotBefore, err = parseOptionalInstant(w.NotBefore); err != nil {
		return storage.TargetSlot{}, err
	}
	if s.Response, err = parseDigest(w.Response, "target response"); err != nil {
		return storage.TargetSlot{}, err
	}
	if s.Outcome, err = parseOptionalTag(issuanceStates, "target outcome", w.Outcome); err != nil {
		return storage.TargetSlot{}, err
	}
	// A dispatched slot names its send; a later slot keeps its last one.
	if s.Phase == storage.TargetDispatched && (s.Dispatch == "" || s.Operation == 0) {
		return storage.TargetSlot{}, fmt.Errorf("%w: incoherent target slot", credential.ErrMalformed)
	}
	return s, nil
}

func outcomeToWire(o storage.TargetOutcome) wireTargetOutcome {
	return wireTargetOutcome{Kind: outcomeKinds[o.Kind], Transaction: o.Transaction, NotBefore: optionalInstant(o.NotBefore), Response: o.Response[:]}
}

func (w wireTargetOutcome) outcome() (storage.TargetOutcome, error) {
	kind, err := parseTag(outcomeKinds, "target answer", w.Kind)
	if err != nil {
		return storage.TargetOutcome{}, err
	}
	o := storage.TargetOutcome{Kind: kind, Transaction: w.Transaction}
	if o.NotBefore, err = parseOptionalInstant(w.NotBefore); err != nil {
		return storage.TargetOutcome{}, err
	}
	if o.Response, err = parseDigest(w.Response, "target response"); err != nil {
		return storage.TargetOutcome{}, err
	}
	if (kind == storage.OutcomeDeferred) != (o.Transaction != "") {
		return storage.TargetOutcome{}, fmt.Errorf("%w: only a deferred answer names a transaction", credential.ErrMalformed)
	}
	return o, nil
}

func resolutionToWire(r storage.TargetDecision) wireTargetDecision {
	w := wireTargetDecision{
		Admission: wireAdmissionRef(r.Ref), Kind: admissionKinds[r.Kind], Status: admissionStatuses[r.Status], GrantID: r.GrantID,
		GrantVersion: r.GrantVersion, RefreshVersion: r.RefreshVersion, Plan: planToWire(r.Plan), Position: r.Position, Superseded: r.Superseded,
		End: r.End, Action: targetActions[r.Action], Disposition: dispositions[r.Disposition], Reason: targetReasons[r.Reason],
	}
	if r.Slot != nil {
		slot := slotToWire(*r.Slot)
		w.Slot = &slot
	}
	if r.Join != nil {
		join := receiptToWire(*r.Join)
		w.Join = &join
	}
	if r.Receipt != nil {
		receipt := receiptToWire(*r.Receipt)
		w.Receipt = &receipt
	}
	return w
}

func (w *wireTargetDecision) validate() (err error) {
	r := storage.TargetDecision{Ref: issuance.AdmissionRef(w.Admission), GrantID: w.GrantID, GrantVersion: w.GrantVersion, RefreshVersion: w.RefreshVersion, Position: w.Position, Superseded: w.Superseded}
	if err := r.Ref.Validate(); err != nil {
		return err
	}
	if r.Kind, err = parseTag(admissionKinds, "admission kind", w.Kind); err != nil {
		return err
	}
	if r.Status, err = parseTag(admissionStatuses, "admission status", w.Status); err != nil {
		return err
	}
	if r.Plan, err = planFromWire(w.Plan); err != nil {
		return err
	}
	if r.Action, err = parseTag(targetActions, "target action", w.Action); err != nil {
		return err
	}
	if r.Disposition, err = parseTag(dispositions, "target disposition", w.Disposition); err != nil {
		return err
	}
	if r.Reason, err = parseTag(targetReasons, "target reason", w.Reason); err != nil {
		return err
	}
	if w.Position < 0 || w.Position > len(r.Plan) {
		return fmt.Errorf("%w: target position outside the plan", credential.ErrMalformed)
	}
	if w.Slot != nil {
		slot, err := w.Slot.slot(r.Ref)
		if err != nil {
			return err
		}
		r.Slot = &slot
	}
	if w.Join != nil {
		join, err := w.Join.receipt()
		if err != nil {
			return err
		}
		r.Join = &join
	}
	if w.Receipt != nil {
		receipt, err := w.Receipt.receipt()
		if err != nil {
			return err
		}
		if r.Slot == nil || receipt.Issuance != r.Slot.Child.ID || r.Action != storage.ActionSettle && r.Action != storage.ActionAdvance {
			return fmt.Errorf("%w: target recovery receipt", credential.ErrMalformed)
		}
		r.Receipt = &receipt
	}
	if w.End != nil {
		if err := storage.ValidateIssuanceEnd(*w.End); err != nil {
			return err
		}
		if r.Slot == nil || w.End.ID != r.Slot.Child.ID || w.End.NewDecision || r.Action != storage.ActionAdvance {
			return fmt.Errorf("%w: target recovery End", credential.ErrMalformed)
		}
		r.End = w.End
	}
	if r.Action == storage.ActionSettle && r.Receipt == nil || r.Action == storage.ActionAdvance && (r.End == nil ||
		r.End.State == issuance.StateCompleted && r.Receipt == nil) {
		return fmt.Errorf("%w: target recovery lacks its durable evidence", credential.ErrMalformed)
	}
	w.resolution = r
	return nil
}

func (in *admittedEndInput) validate() error {
	ref := issuance.AdmissionRef(in.Admission)
	if err := ref.Validate(); err != nil {
		return err
	}
	record, err := wireAdmittedRecord{Record: in.Request.Record, Admission: in.RecordAdmission}.admittedChild(ref)
	if err != nil {
		return err
	}
	in.request = in.Request
	in.request.Record = record
	return storage.ValidateAdmittedEnd(in.request)
}

func (in *targetReserveInput) validate() (err error) {
	q := storage.TargetRequest{Ref: issuance.AdmissionRef(in.Admission), FlowID: in.FlowID}
	if err := q.Ref.Validate(); err != nil {
		return err
	}
	if q.Entry, err = parseTag(targetEntries, "target entry", in.Entry); err != nil {
		return err
	}
	if q.Plan, err = planFromWire(in.Plan); err != nil {
		return err
	}
	if q.Observed, err = in.Observed.at(); err != nil {
		return err
	}
	if in.Candidate != nil {
		candidate, err := in.Candidate.admittedChild(q.Ref)
		if err != nil {
			return err
		}
		q.Candidate = &candidate
	}
	in.request = q
	return nil
}

func (in *targetClaimInput) validate() (err error) {
	if err := issuance.AdmissionRef(in.Admission).Validate(); err != nil {
		return err
	}
	if _, err := in.At.at(); err != nil {
		return err
	}
	if in.Dispatch == "" {
		return fmt.Errorf("%w: a claim names its dispatch", credential.ErrMalformed)
	}
	in.operation, err = parseTag(targetOps, "target operation", in.Operation)
	return err
}

func (out *targetClaimOutput) decode(ref issuance.AdmissionRef) (err error) {
	if out.outcome, err = parseTag(claimOutcomes, "claim outcome", out.Outcome); err != nil {
		return err
	}
	out.slot, err = out.Slot.slot(ref)
	return err
}

func (in *targetOutcomeInput) validate() (err error) {
	if err := issuance.AdmissionRef(in.Admission).Validate(); err != nil {
		return err
	}
	if _, err := in.At.at(); err != nil {
		return err
	}
	if in.Dispatch == "" || in.Attempt == 0 {
		return fmt.Errorf("%w: an answer names its attempt and dispatch", credential.ErrMalformed)
	}
	in.outcome, err = in.Outcome.outcome()
	return err
}

func (in *targetAdvanceInput) validate() error {
	ref := issuance.AdmissionRef(in.Admission)
	if err := ref.Validate(); err != nil {
		return err
	}
	if _, err := in.At.at(); err != nil {
		return err
	}
	if in.Next != nil {
		next, err := in.Next.admittedChild(ref)
		if err != nil {
			return err
		}
		in.next = &next
	}
	return nil
}

// Calls. Outputs that name a slot are decoded against the caller's ref, so a
// host cannot answer with another admission's child.

func (w admissionWire) namespace(ctx context.Context, host HostFunc) (string, error) {
	var out admissionNamespaceOutput
	if err := w.call(ctx, host, admissionNamespaceMethod, admissionNamespaceInput{}, &out); err != nil {
		return "", err
	}
	if storage.ValidateID(out.Namespace) != nil {
		return "", fmt.Errorf("%w: admission namespace", credential.ErrMalformed)
	}
	return out.Namespace, nil
}

func (w admissionWire) putEndAdmitted(ctx context.Context, host HostFunc, ref issuance.AdmissionRef, request storage.IssuanceEndRequest, generation uint64) (storage.IssuanceEnd, error) {
	if err := ref.Validate(); err != nil {
		return storage.IssuanceEnd{}, err
	}
	if err := storage.ValidateAdmittedEnd(request); err != nil {
		return storage.IssuanceEnd{}, err
	}
	record := admittedRecordToWire(request.Record)
	bare := request
	bare.Record = record.Record
	in := admittedEndInput{Admission: wireAdmissionRef(ref), Request: bare, RecordAdmission: record.Admission, Generation: generation}
	if err := in.validate(); err != nil {
		return storage.IssuanceEnd{}, err
	}
	var out issuanceEndResult
	if err := w.call(ctx, host, admittedEndMethod, in, &out); err != nil {
		return storage.IssuanceEnd{}, err
	}
	if err := wallet.ValidateIssuanceEnd(out.End); err != nil {
		return storage.IssuanceEnd{}, err
	}
	if out.End.ID != request.Record.ID || out.Transition && out.End.NewDecision {
		return storage.IssuanceEnd{}, fmt.Errorf("%w: incoherent admitted End", credential.ErrSchema)
	}
	if out.Transition {
		return out.End, issuance.ErrTransition
	}
	return out.End, nil
}

func (w admissionWire) reserveTarget(ctx context.Context, host HostFunc, request storage.TargetRequest, generation uint64) (storage.TargetDecision, error) {
	in := targetReserveInput{FlowID: request.FlowID, Admission: wireAdmissionRef(request.Ref), Entry: targetEntries[request.Entry], Plan: planToWire(request.Plan), Observed: wireTargetAt(request.Observed), Generation: generation}
	if request.Candidate != nil {
		candidate := admittedRecordToWire(*request.Candidate)
		in.Candidate = &candidate
	}
	if err := in.validate(); err != nil {
		return storage.TargetDecision{}, err
	}
	var out wireTargetDecision
	if err := w.call(ctx, host, targetReserveMethod, in, &out); err != nil {
		return storage.TargetDecision{}, err
	}
	return out.resolution, sameRef(out.resolution.Ref, request.Ref)
}

func (w admissionWire) claimTarget(ctx context.Context, host HostFunc, ref issuance.AdmissionRef, at storage.TargetAt, observed uint64, operation storage.TargetOperation, dispatch string, generation uint64) (storage.ClaimOutcome, storage.TargetSlot, error) {
	in := targetClaimInput{Admission: wireAdmissionRef(ref), At: wireTargetAt(at), Observed: observed, Operation: targetOps[operation], Dispatch: dispatch, Generation: generation}
	if err := in.validate(); err != nil {
		return 0, storage.TargetSlot{}, err
	}
	var out targetClaimOutput
	if err := w.call(ctx, host, targetClaimMethod, in, &out); err != nil {
		return 0, storage.TargetSlot{}, err
	}
	if err := out.decode(ref); err != nil {
		return 0, storage.TargetSlot{}, err
	}
	return out.outcome, out.slot, nil
}

func (w admissionWire) recordTargetOutcome(ctx context.Context, host HostFunc, ref issuance.AdmissionRef, at storage.TargetAt, attempt uint64, dispatch string, outcome storage.TargetOutcome) (storage.TargetSlot, error) {
	in := targetOutcomeInput{Admission: wireAdmissionRef(ref), At: wireTargetAt(at), Attempt: attempt, Dispatch: dispatch, Outcome: outcomeToWire(outcome)}
	if err := in.validate(); err != nil {
		return storage.TargetSlot{}, err
	}
	var out targetSlotOutput
	if err := w.call(ctx, host, targetOutcomeMethod, in, &out); err != nil {
		return storage.TargetSlot{}, err
	}
	return out.Slot.slot(ref)
}

func (w admissionWire) advanceTarget(ctx context.Context, host HostFunc, ref issuance.AdmissionRef, at storage.TargetAt, next *issuance.Record, generation uint64) (storage.TargetDecision, error) {
	in := targetAdvanceInput{Admission: wireAdmissionRef(ref), At: wireTargetAt(at), Generation: generation}
	if next != nil {
		child := admittedRecordToWire(*next)
		in.Next = &child
	}
	if err := in.validate(); err != nil {
		return storage.TargetDecision{}, err
	}
	var out wireTargetDecision
	if err := w.call(ctx, host, targetAdvanceMethod, in, &out); err != nil {
		return storage.TargetDecision{}, err
	}
	return out.resolution, sameRef(out.resolution.Ref, ref)
}

func sameRef(got, want issuance.AdmissionRef) error {
	if got != want {
		return fmt.Errorf("%w: a target decision for another admission", credential.ErrMalformed)
	}
	return nil
}
