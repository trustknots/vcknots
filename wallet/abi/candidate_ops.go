//go:build vcknots_admission_candidate

package abi

import (
	"context"
	json "encoding/json/v2"
	"fmt"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/formatwire"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/storage"
)

// The candidate operations reach a Wallet only after it opened at the
// candidate revision; an ordinary Wallet answers them as unknown operations,
// and the published operation schema never lists them. Their values use the
// candidate wire's spellings.

// candidateRepository is the Repository proxy at the candidate revision.
func candidateRepository(host HostFunc, version string) (wallet.Repository, error) {
	return newAdmissionRepository(host, version)
}

func (t *OpTable) candidateEntry(op string) (opEntry, bool) {
	t.mu.Lock()
	opened := t.candidateOpened
	t.mu.Unlock()
	if !opened {
		return opEntry{}, false
	}
	entry, ok := candidateOpEntries[op]
	return entry, ok
}

type (
	opAdmissionInput struct {
		Admission wireAdmissionRef `json:"admission"`
	}
	opAllocateAdmissionInput struct {
		Request wireCreationRequest `json:"request"`
	}
	opLookupAddReceiptInput struct {
		Admission  wireAdmissionRef `json:"admission"`
		IssuanceID issuance.ID      `json:"issuance_id"`
	}
	opBeginAdmittedInput struct {
		Admission        wireAdmissionRef `json:"admission"`
		CredentialIssuer string           `json:"credential_issuer"`
		Types            []string         `json:"types"`
	}
	opPutAdmittedRefreshGrantInput struct {
		Admission wireAdmissionRef   `json:"admission"`
		Update    wallet.GrantUpdate `json:"update"`
	}
	opReserveTargetInput struct {
		FlowID    string              `json:"flow_id"`
		Admission wireAdmissionRef    `json:"admission"`
		Entry     string              `json:"entry"`
		Plan      []wireTarget        `json:"plan"`
		Observed  wireTargetAt        `json:"observed"`
		Candidate *wireAdmittedRecord `json:"candidate"`
	}
	opClaimTargetInput struct {
		Admission wireAdmissionRef `json:"admission"`
		At        wireTargetAt     `json:"at"`
		Observed  uint64           `json:"observed"`
		Operation string           `json:"operation"`
		Dispatch  string           `json:"dispatch"`
	}
	opRecordTargetOutcomeInput struct {
		Admission wireAdmissionRef  `json:"admission"`
		At        wireTargetAt      `json:"at"`
		Attempt   uint64            `json:"attempt"`
		Dispatch  string            `json:"dispatch"`
		Outcome   wireTargetOutcome `json:"outcome"`
	}
	opAdvanceTargetInput struct {
		Admission wireAdmissionRef    `json:"admission"`
		At        wireTargetAt        `json:"at"`
		Next      *wireAdmittedRecord `json:"next"`
	}
	opReceiveOfferAdmittedInput struct {
		OfferURL  string           `json:"offer_url"`
		Admission wireAdmissionRef `json:"admission"`
	}
	opBeginIssuanceAdmittedInput struct {
		Request   oid4vci.IssuanceRequest `json:"request"`
		Admission wireAdmissionRef        `json:"admission"`
	}
	opFlowAdmissionInput struct{}
)

type (
	requiredOpAdmissionInput               opAdmissionInput
	requiredOpAllocateAdmissionInput       opAllocateAdmissionInput
	requiredOpLookupAddReceiptInput        opLookupAddReceiptInput
	requiredOpBeginAdmittedInput           opBeginAdmittedInput
	requiredOpPutAdmittedRefreshGrantInput opPutAdmittedRefreshGrantInput
	requiredOpReserveTargetInput           opReserveTargetInput
	requiredOpClaimTargetInput             opClaimTargetInput
	requiredOpRecordTargetOutcomeInput     opRecordTargetOutcomeInput
	requiredOpAdvanceTargetInput           opAdvanceTargetInput
	requiredOpReceiveOfferAdmittedInput    opReceiveOfferAdmittedInput
	requiredOpBeginIssuanceAdmittedInput   opBeginIssuanceAdmittedInput
	requiredOpFlowAdmissionInput           opFlowAdmissionInput
)

var candidateOpUnmarshalers = json.JoinUnmarshalers(
	unmarshalRequired(func(v requiredOpReceiveIssuedBatchAdmittedInput) opReceiveIssuedBatchAdmittedInput {
		return opReceiveIssuedBatchAdmittedInput(v)
	}, "issuance", "admission", "batch"),
	unmarshalRequired(func(v requiredOpAdmissionInput) opAdmissionInput { return opAdmissionInput(v) }, "admission"),
	unmarshalRequired(func(v requiredOpAllocateAdmissionInput) opAllocateAdmissionInput { return opAllocateAdmissionInput(v) }, "request"),
	unmarshalRequired(func(v requiredOpLookupAddReceiptInput) opLookupAddReceiptInput { return opLookupAddReceiptInput(v) }, "admission", "issuance_id"),
	unmarshalRequired(func(v requiredOpBeginAdmittedInput) opBeginAdmittedInput { return opBeginAdmittedInput(v) }, "admission", "credential_issuer", "types"),
	unmarshalRequired(func(v requiredOpPutAdmittedRefreshGrantInput) opPutAdmittedRefreshGrantInput {
		return opPutAdmittedRefreshGrantInput(v)
	}, "admission", "update"),
	unmarshalRequired(func(v requiredOpReserveTargetInput) opReserveTargetInput { return opReserveTargetInput(v) }, "admission", "entry", "plan", "observed", "candidate?", "flow_id"),
	unmarshalRequired(func(v requiredOpClaimTargetInput) opClaimTargetInput { return opClaimTargetInput(v) }, "admission", "at", "observed", "operation", "dispatch"),
	unmarshalRequired(func(v requiredOpRecordTargetOutcomeInput) opRecordTargetOutcomeInput {
		return opRecordTargetOutcomeInput(v)
	}, "admission", "at", "attempt", "dispatch", "outcome"),
	unmarshalRequired(func(v requiredOpAdvanceTargetInput) opAdvanceTargetInput { return opAdvanceTargetInput(v) }, "admission", "at", "next?"),
	unmarshalRequired(func(v requiredOpReceiveOfferAdmittedInput) opReceiveOfferAdmittedInput {
		return opReceiveOfferAdmittedInput(v)
	}, "offer_url", "admission"),
	unmarshalRequired(func(v requiredOpBeginIssuanceAdmittedInput) opBeginIssuanceAdmittedInput {
		return opBeginIssuanceAdmittedInput(v)
	}, "request", "admission"),
	unmarshalRequired(func(v requiredOpFlowAdmissionInput) opFlowAdmissionInput { return opFlowAdmissionInput(v) }),
	admissionUnmarshalers,
)

// candidateInput decodes one candidate operation input strictly; a value the
// Go side would never encode is malformed.
func candidateInput[T any](data []byte) (T, error) {
	var in T
	if err := formatwire.Unmarshal(data, &in, candidateOpUnmarshalers); err != nil {
		return in, fmt.Errorf("%w: %w", credential.ErrMalformed, err)
	}
	return in, nil
}

// admissionOf validates the ref of one candidate operation.
func admissionOf(w wireAdmissionRef) (issuance.AdmissionRef, error) {
	ref := issuance.AdmissionRef(w)
	return ref, ref.Validate()
}

// candidateOp builds one candidate entry on the opened Wallet.
func candidateOp[T any](receiver, method string, call func(t *OpTable, ctx context.Context, w *opWallet, in T) ([]any, error)) opEntry {
	return opEntry{receiver: receiver, method: method, input: *new(T), invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := candidateInput[T](data)
		if err != nil {
			return nil, err
		}
		w, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		return call(t, ctx, w, in)
	}}
}

// targetRequest reuses the candidate Repository input's checks for an
// operation input, which names no writer generation.
func targetRequest[T interface{ validate() error }](in T) (T, error) {
	return in, in.validate()
}

var candidateOpEntries = map[string]opEntry{
	"issuances.receive_issued_batch_admitted": candidateOp("Issuances", "ReceiveIssuedBatch", receiveIssuedBatchAdmitted),
	"issuances.allocate_admission": candidateOp("Issuances", "AllocateAdmission", func(t *OpTable, ctx context.Context, w *opWallet, in opAllocateAdmissionInput) ([]any, error) {
		request, err := in.Request.request()
		if err != nil {
			return nil, err
		}
		result, err := w.wallet.Issuances().AllocateAdmission(ctx, request)
		return opResults(t, ctx, err, resultToWire(result))
	}),
	"issuances.update_admission_status": candidateOp("Issuances", "UpdateAdmissionStatus", func(t *OpTable, ctx context.Context, w *opWallet, in opAdmissionInput) ([]any, error) {
		ref, err := admissionOf(in.Admission)
		if err != nil {
			return nil, err
		}
		result, err := w.wallet.Issuances().UpdateAdmissionStatus(ctx, ref)
		return opResults(t, ctx, err, resultToWire(result))
	}),
	"issuances.get_admission": candidateOp("Issuances", "GetAdmission", func(t *OpTable, ctx context.Context, w *opWallet, in opAdmissionInput) ([]any, error) {
		ref, err := admissionOf(in.Admission)
		if err != nil {
			return nil, err
		}
		seen, err := w.wallet.Issuances().GetAdmission(ctx, ref)
		return opResults(t, ctx, err, wireAdmissionObservation{Admission: admissionToWire(seen.Admission), Status: admissionStatuses[seen.Status], RecoveryPending: seen.RecoveryPending})
	}),
	"issuances.lookup_add_receipt": candidateOp("Issuances", "LookupAddReceipt", func(t *OpTable, ctx context.Context, w *opWallet, in opLookupAddReceiptInput) ([]any, error) {
		ref, err := admissionOf(in.Admission)
		if err != nil {
			return nil, err
		}
		receipt, ok, err := w.wallet.Issuances().LookupAddReceipt(ctx, ref, in.IssuanceID)
		var out *wireAddReceipt
		if ok {
			wire := receiptToWire(receipt)
			out = &wire
		}
		return opResults(t, ctx, err, out, ok)
	}),
	"issuances.begin_admitted": candidateOp("Issuances", "BeginAdmitted", func(t *OpTable, ctx context.Context, w *opWallet, in opBeginAdmittedInput) ([]any, error) {
		ref, err := admissionOf(in.Admission)
		if err != nil {
			return nil, err
		}
		is, err := w.wallet.Issuances().BeginAdmitted(ctx, ref, in.CredentialIssuer, in.Types)
		return opResults(t, ctx, err, is)
	}),
	"issuances.begin_refresh_admitted": candidateOp("Issuances", "BeginRefreshAdmitted", func(t *OpTable, ctx context.Context, w *opWallet, in opAdmissionInput) ([]any, error) {
		ref, err := admissionOf(in.Admission)
		if err != nil {
			return nil, err
		}
		is, grant, err := w.wallet.Issuances().BeginRefreshAdmitted(ctx, ref)
		return opResults(t, ctx, err, is, grant)
	}),
	"issuances.put_admitted_refresh_grant": candidateOp("Issuances", "PutAdmittedRefreshGrant", func(t *OpTable, ctx context.Context, w *opWallet, in opPutAdmittedRefreshGrantInput) ([]any, error) {
		ref, err := admissionOf(in.Admission)
		if err != nil {
			return nil, err
		}
		version, err := w.wallet.Issuances().PutAdmittedRefreshGrant(ctx, ref, in.Update)
		return opResults(t, ctx, err, version)
	}),
	"issuances.reserve_target": candidateOp("Issuances", "ReserveTarget", func(t *OpTable, ctx context.Context, w *opWallet, in opReserveTargetInput) ([]any, error) {
		checked, err := targetRequest(&targetReserveInput{FlowID: in.FlowID, Admission: in.Admission, Entry: in.Entry, Plan: in.Plan, Observed: in.Observed, Candidate: in.Candidate})
		if err != nil {
			return nil, err
		}
		resolution, err := w.wallet.Issuances().ReserveTarget(ctx, checked.request)
		return opResults(t, ctx, err, resolutionToWire(resolution))
	}),
	"issuances.claim_target_dispatch": candidateOp("Issuances", "ClaimTargetDispatch", func(t *OpTable, ctx context.Context, w *opWallet, in opClaimTargetInput) ([]any, error) {
		checked, err := targetRequest(&targetClaimInput{Admission: in.Admission, At: in.At, Observed: in.Observed, Operation: in.Operation, Dispatch: in.Dispatch})
		if err != nil {
			return nil, err
		}
		outcome, slot, err := w.wallet.Issuances().ClaimTargetDispatch(ctx, issuance.AdmissionRef(in.Admission), storage.TargetAt(in.At), in.Observed, checked.operation, in.Dispatch)
		return opResults(t, ctx, err, claimOutcomes[outcome], slotToWire(slot))
	}),
	"issuances.record_target_outcome": candidateOp("Issuances", "RecordTargetOutcome", func(t *OpTable, ctx context.Context, w *opWallet, in opRecordTargetOutcomeInput) ([]any, error) {
		checked, err := targetRequest(&targetOutcomeInput{Admission: in.Admission, At: in.At, Attempt: in.Attempt, Dispatch: in.Dispatch, Outcome: in.Outcome})
		if err != nil {
			return nil, err
		}
		slot, err := w.wallet.Issuances().RecordTargetOutcome(ctx, issuance.AdmissionRef(in.Admission), storage.TargetAt(in.At), in.Attempt, in.Dispatch, checked.outcome)
		return opResults(t, ctx, err, slotToWire(slot))
	}),
	"issuances.advance_target": candidateOp("Issuances", "AdvanceTarget", func(t *OpTable, ctx context.Context, w *opWallet, in opAdvanceTargetInput) ([]any, error) {
		checked, err := targetRequest(&targetAdvanceInput{Admission: in.Admission, At: in.At, Next: in.Next})
		if err != nil {
			return nil, err
		}
		resolution, err := w.wallet.Issuances().AdvanceTarget(ctx, issuance.AdmissionRef(in.Admission), storage.TargetAt(in.At), checked.next)
		return opResults(t, ctx, err, resolutionToWire(resolution))
	}),
	"oid4vci.receive_offer_admitted": candidateOp("VCIClient", "ReceiveOfferAdmitted", func(t *OpTable, ctx context.Context, w *opWallet, in opReceiveOfferAdmittedInput) ([]any, error) {
		ref, err := admissionOf(in.Admission)
		if err != nil {
			return nil, err
		}
		f, err := w.vci.ReceiveOfferAdmitted(ctx, in.OfferURL, ref)
		return opResults(t, ctx, err, f)
	}),
	"oid4vci.begin_issuance_admitted": candidateOp("VCIClient", "BeginIssuanceAdmitted", func(t *OpTable, ctx context.Context, w *opWallet, in opBeginIssuanceAdmittedInput) ([]any, error) {
		ref, err := admissionOf(in.Admission)
		if err != nil {
			return nil, err
		}
		f, err := w.vci.BeginIssuanceAdmitted(ctx, in.Request, ref)
		return opResults(t, ctx, err, f)
	}),
	"oid4vci.begin_refresh_admitted": candidateOp("VCIClient", "BeginRefreshAdmitted", func(t *OpTable, ctx context.Context, w *opWallet, in opAdmissionInput) ([]any, error) {
		ref, err := admissionOf(in.Admission)
		if err != nil {
			return nil, err
		}
		f, err := w.vci.BeginRefreshAdmitted(ctx, ref)
		return opResults(t, ctx, err, f)
	}),
	"flow.admission": {receiver: "*Flow", method: "Admission", input: opFlowAdmissionInput{}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		if _, err := candidateInput[opFlowAdmissionInput](data); err != nil {
			return nil, err
		}
		f, err := opObject[*oid4vci.Flow](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		admitted, ok := f.Admission()
		var out *wireRecordAdmits
		if ok {
			out = &wireRecordAdmits{Ref: wireAdmissionRef(admitted.Ref), Deadline: formatInstant(admitted.Deadline)}
		}
		return opResults(t, ctx, nil, out, ok)
	}},
}
