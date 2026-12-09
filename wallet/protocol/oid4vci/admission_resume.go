package oid4vci

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
)

// resumeTarget consumes the same repository decision at both request entries.
func (f *Flow) resumeTarget(ctx context.Context, entry wallet.TargetEntry) (handled bool, err error) {
	if f == nil || f.admission == nil {
		return false, nil
	}
	if err := f.validateSaved(); err != nil {
		return true, err
	}
	if err := f.client.validate(); err != nil {
		return true, err
	}
	at := wallet.TargetAt{Position: f.targetIndex}
	if f.issuance != nil && !(f.targetIndex == len(f.targets) && (f.stage == ended || f.hasUnusedInitialKeys())) {
		at.Child = f.issuance.ID()
	}
	operations, err := f.admissions()
	if err != nil {
		return true, err
	}
	query := wallet.TargetRequest{Ref: f.admission.Ref, FlowID: f.id, Entry: entry, Observed: at}
	resolution, err := operations.ReserveTarget(ctx, query)
	if err != nil {
		return true, err
	}
	if err := f.matchResolution(resolution); err != nil {
		return true, err
	}
	if f.hasUnusedInitialKeys() && (resolution.Reason == wallet.ReasonPlanDone ||
		resolution.Plan == nil && resolution.Slot == nil ||
		resolution.End != nil && resolution.End.State == issuance.StateFailed && resolution.End.ID == at.Child) {
		return entry == wallet.EntryDeferred && (f.issuance == nil || f.issuance.State() != issuance.StateCompleted), nil
	}
	if resolution.Superseded && entry == wallet.EntryDeferred {
		f.adoptTargetPosition(resolution)
		return true, nil
	}
	if resolution.Superseded && f.refresh != nil && resolution.Position != len(f.targets) {
		return true, wallet.ErrConflict
	}
	switch resolution.Reason {
	case wallet.ReasonNoPlan:
		if entry == wallet.EntryDeferred {
			return true, f.proceed(ctx, resolution)
		}
		return false, nil
	case wallet.ReasonNoCandidate:
		f.adoptTargetPosition(resolution)
		return false, nil
	case wallet.ReasonPlanDone:
		f.adoptTargetPosition(resolution)
		return true, nil
	}
	if resolution.Disposition == wallet.TargetFinish && resolution.Reason != wallet.ReasonDeferred {
		return true, nil
	}
	if resolution.Disposition != wallet.TargetContinue && resolution.Reason != wallet.ReasonDeferred {
		if resolution.Reason == wallet.ReasonDispatchUnknown && f.pendingBatch == nil {
			return true, fmt.Errorf("%w: %w: the dispatch outcome is unknown", ErrState, wallet.ErrConflict)
		}
		return true, f.proceed(ctx, resolution)
	}
	if resolution.Slot == nil || resolution.Position >= len(f.targets) {
		return true, wallet.ErrConflict
	}
	next := *f
	next.adoptTargetPosition(resolution)
	slot := resolution.Slot
	saved := next.issuance
	if saved != nil && saved.ID() != slot.Child.ID {
		return true, wallet.ErrConflict
	}
	child := slot.Child
	if saved != nil {
		prior := saved.Record()
		if (prior.Refresh == nil) != (child.Refresh == nil) {
			return true, wallet.ErrConflict
		}
		child.BoundKeys = prior.BoundKeys
		if prior.Refresh != nil && (resolution.Action == wallet.ActionReceive || resolution.Action == wallet.ActionPoll || resolution.Action == wallet.ActionRequest) {
			if prior.Refresh.GrantID != child.Refresh.GrantID || prior.Refresh.Dataset != child.Refresh.Dataset ||
				(next.pendingToken != nil && next.pendingToken.Disposition == "current" && prior.Refresh.Version != resolution.RefreshVersion) {
				return true, wallet.ErrConflict
			}
			child.Refresh.Version = prior.Refresh.Version
		}
	}
	next.issuance, err = issuance.Restore(child)
	if err != nil {
		return true, err
	}
	matchAttempt := saved != nil && next.targetAttempt == slot.Attempt && (next.targetDispatch == "" || next.targetDispatch == slot.Dispatch)
	switch resolution.Action {
	case wallet.ActionReceive:
		if !matchAttempt || next.pendingBatch == nil {
			return true, fmt.Errorf("%w: no matching saved response", ErrState)
		}
		if slot.Response != next.receivedResponse(slot.Attempt, slot.Dispatch).Digest() {
			return true, wallet.ErrConflict
		}
		if err := next.matchPendingTarget(resolution); err != nil {
			return true, err
		}
		next.issuance = saved
		next.targetDispatch, next.bound = "", true
		*f = next
		_, err := f.receiveBatch(ctx)
		return true, err
	case wallet.ActionSettle, wallet.ActionAdvance:
		return true, f.resumeTargetEnd(ctx, next, resolution, saved)
	case wallet.ActionRequest:
		if next.pendingToken != nil && next.pendingToken.Disposition != "current" && next.pendingToken.Disposition != "initial_authorized" {
			return entry != wallet.EntryRequest, nil
		}
		if next.pendingBatch != nil || next.transactionID != "" || saved != nil && next.targetAttempt > slot.Attempt {
			return true, wallet.ErrConflict
		}
	case wallet.ActionPoll, wallet.ActionNone:
		if slot.Phase != wallet.TargetDeferred || next.pendingBatch != nil || saved == nil ||
			next.transactionID != "" && next.transactionID != slot.Transaction ||
			next.transactionID == "" && !matchAttempt || next.targetAttempt > slot.Attempt {
			return true, fmt.Errorf("%w: no matching deferred continuation", ErrState)
		}
		child.State, child.NotBefore = issuance.StateDeferred, slot.NotBefore
		next.issuance, err = issuance.Restore(child)
		if err != nil {
			return true, err
		}
		next.transactionID = slot.Transaction
	default:
		return true, wallet.ErrConflict
	}
	next.stage, next.targetAttempt, next.targetDispatch = authorized, slot.Attempt, ""
	*f = next
	return resolution.Action == wallet.ActionNone, nil
}

func (f *Flow) matchResolution(r wallet.TargetDecision) error {
	fixed := f.reservedGrant
	if f.refresh != nil {
		fixed = f.grantID
	}
	if r.Ref != f.admission.Ref || r.GrantID != fixed ||
		(r.Kind == wallet.AdmissionRefresh) != (f.refresh != nil) || r.Position < f.targetIndex {
		return wallet.ErrConflict
	}
	if len(r.Plan) == 0 {
		if r.Slot != nil || r.Action != wallet.ActionNone {
			return wallet.ErrConflict
		}
		return nil
	}
	var types []string
	if f.refresh != nil && f.issuance != nil {
		types = f.issuance.Types()
	}
	plan := f.plan(r.Plan[0].PolicyDigest, types)
	if !slices.EqualFunc(plan, r.Plan, func(a, b wallet.Target) bool {
		return a.Issuer == b.Issuer && a.Configuration == b.Configuration && a.Kind == b.Kind &&
			a.Selector == b.Selector && a.Format == b.Format && a.PolicyDigest == b.PolicyDigest && slices.Equal(a.Types, b.Types)
	}) {
		return wallet.ErrConflict
	}
	if f.issuance != nil {
		digest, err := f.issuance.Policy().Digest()
		if err != nil || digest != r.Plan[0].PolicyDigest {
			return wallet.ErrConflict
		}
	}
	return nil
}

func (f *Flow) adoptTargetPosition(r wallet.TargetDecision) {
	if r.Position > f.targetIndex {
		f.targetIndex = r.Position
		f.pendingBatch, f.terminalRecovery, f.transactionID, f.notificationID = nil, nil, "", ""
		f.targetAttempt, f.targetDispatch, f.bound = 0, "", false
		f.stage = authorized
		if f.refresh == nil {
			f.issuance = nil
		}
	}
	if r.Position == len(f.targets) && r.Plan != nil {
		f.stage = ended
	}
	if f.refresh == nil && r.Join != nil {
		f.grantID, f.grantVersion = r.Join.GrantID, r.Join.GrantVersion
	}
}

func (f *Flow) resumeTargetEnd(ctx context.Context, next Flow, r wallet.TargetDecision, saved *issuance.Issuance) error {
	receipt := r.Receipt
	if next.pendingBatch != nil {
		if saved == nil || next.targetAttempt != r.Slot.Attempt || next.targetDispatch != "" && next.targetDispatch != r.Slot.Dispatch {
			return wallet.ErrConflict
		}
		// The saved response, when present, must agree with the durable one.
		if r.End == nil || r.End.State != issuance.StateFailed {
			if r.Slot.Response != next.receivedResponse(r.Slot.Attempt, r.Slot.Dispatch).Digest() {
				return wallet.ErrConflict
			}
			if err := next.matchPendingTarget(r); err != nil {
				return err
			}
		}
	}
	end := r.End
	if r.Action == wallet.ActionSettle {
		operations, ok := f.client.issuances.(interface {
			RecoverTargetEnd(context.Context, issuance.AdmissionRef, issuance.Record) (wallet.IssuanceEnd, error)
		})
		if !ok || receipt == nil {
			return wallet.ErrUnavailable
		}
		response := wallet.ReceivedResponse{
			Admission: r.Ref, Position: r.Position, Child: r.Slot.Child.ID,
			Attempt: r.Slot.Attempt, Dispatch: r.Slot.Dispatch, Credentials: receipt.Credentials,
		}
		if receipt.Issuance != r.Slot.Child.ID || receipt.Dataset != next.issuance.Dataset(next.targets[r.Position].Identifier) ||
			len(receipt.Credentials) == 0 || response.Digest() != r.Slot.Response ||
			receipt.GrantVersion != 0 && receipt.GrantID != r.GrantID ||
			r.Kind == wallet.AdmissionRefresh && (receipt.GrantID != r.GrantID || receipt.GrantVersion == 0 || receipt.GrantVersion != r.RefreshVersion) {
			return wallet.ErrConflict
		}
		result, err := operations.RecoverTargetEnd(ctx, f.admission.Ref, r.Slot.Child)
		if err != nil {
			return err
		}
		end = &result
	}
	if end == nil || end.ID != r.Slot.Child.ID {
		return wallet.ErrConflict
	}
	if end.State == issuance.StateCompleted {
		if receipt == nil || end.Dataset != receipt.Dataset || !slices.Equal(end.CredentialIDs, receipt.Credentials) {
			return wallet.ErrConflict
		}
		if receipt.GrantVersion != 0 {
			next.grantID, next.grantVersion = receipt.GrantID, receipt.GrantVersion
		}
	}
	if saved != nil {
		if next.refresh != nil {
			next.issuance = saved
		}
		record := saved.Record()
		if len(record.Issued) == len(end.CredentialIDs) && slices.EqualFunc(record.Issued, end.CredentialIDs, func(a issuance.IssuedCredential, b credential.ID) bool { return a.ID == b }) {
			record.State, record.NotBefore = end.State, time.Time{}
			if projected, err := issuance.Restore(record); err == nil {
				next.issuance = projected
			}
		}
	}
	if err := next.advanceTarget(ctx, end.ID); err != nil {
		return err
	}
	projected := next.issuance
	next.adoptTargetPosition(wallet.TargetDecision{Position: r.Position + 1, Plan: r.Plan})
	if next.stage == ended && projected != nil && projected.State() == end.State {
		next.issuance = projected
	}
	*f = next
	return nil
}

// matchPendingTarget checks the request context supplied with the saved response.
func (f *Flow) matchPendingTarget(r wallet.TargetDecision) error {
	batch, target := f.pendingBatch, r.Plan[r.Position]
	if batch.ConfigurationID != target.Configuration || batch.Format != target.Format ||
		batch.CredentialIdentifier != f.targets[r.Position].Identifier {
		return wallet.ErrConflict
	}
	grant, err := f.refreshBytes(f.token)
	if err != nil {
		return err
	}
	if !bytes.Equal(grant, batch.Grant) {
		return wallet.ErrConflict
	}
	var join uint64
	if r.Join != nil {
		join = r.Join.GrantVersion
	}
	if f.refresh == nil && len(grant) > 0 && batch.GrantJoinVersion != join {
		return wallet.ErrConflict
	}
	return nil
}
