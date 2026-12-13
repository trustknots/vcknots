package repository

import (
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// EndOutcome distinguishes the results of an admitted End.
type EndOutcome uint8

const (
	// EndDecided returns the End PutIssuanceEnd decided or replayed.
	EndDecided EndOutcome = iota + 1
	// EndExpired wrote no End; the admission is expired.
	EndExpired
)

// PutIssuanceEndAdmitted decides an issuance's End under its admission. A
// stored End replays under PutIssuanceEnd's rules whatever the admission's
// status, because it changes nothing the admission controls. A first End
// needs the admission and, for a child reserved for a target, the same
// admission and its current occurrence; after the deadline it commits the
// expiry and writes no End, record, grant or key change.
func PutIssuanceEndAdmitted(a AdmissionState, s State, ref issuance.AdmissionRef, request storage.IssuanceEndRequest, txn Txn) (EndOutcome, storage.IssuanceEnd, AdmittedChange, error) {
	if err := ref.Validate(); err != nil {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, err
	}
	if err := storage.ValidateAdmittedEnd(request); err != nil {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, err
	}
	if txn.Generation != a.Generation {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, storage.ErrStaleWriter
	}
	if err := ValidateAdmissionState(a, s); err != nil {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, err
	}
	row, err := held(a, ref)
	if err != nil {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, err
	}
	id := request.Record.ID
	owner, position, bound := TargetOwner(a, id)
	if bound && owner != ref {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, storage.ErrConflict
	}
	if request.Mode == storage.EndModeRecoverTarget {
		if !bound || request.Record.Admission == nil || request.Record.Admission.Ref != ref ||
			!request.Record.Admission.Deadline.Equal(row.Admission.Deadline) {
			return 0, storage.IssuanceEnd{}, AdmittedChange{}, storage.ErrConflict
		}
		if err := fits(request.Record, row.Targets.Plan[position], row.Admission); err != nil {
			return 0, storage.IssuanceEnd{}, AdmittedChange{}, err
		}
		if end, ended := LookupIssuanceEnd(s, id); ended {
			_, ok := row.Adds[id]
			attributed, err := attribution(row, end)
			if err != nil || !ok || !attributed || end.State != issuance.StateCompleted {
				return 0, storage.IssuanceEnd{}, AdmittedChange{}, storage.ErrConflict
			}
			return EndDecided, end, AdmittedChange{}, nil
		}
	}
	if _, ended := s.Ends[id]; ended {
		change, end, err := PutIssuanceEnd(s, request)
		return EndDecided, end, admittedStore(change, err), err
	}
	if bound && position != row.Targets.Position() {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, issuance.ErrTransition
	}
	effective, err := open(a, s, txn)
	if err != nil {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, err
	}
	decision, observed := observe(a, row, effective)
	if decision.result.Status == storage.AdmissionExpired {
		return EndExpired, storage.IssuanceEnd{}, AdmittedChange{Admission: observed}, nil
	}
	if request.Mode == storage.EndModeRecoverTarget {
		receipt, ok := recoveryReceipt(row, s, position)
		if !ok {
			return 0, storage.IssuanceEnd{}, AdmittedChange{}, storage.ErrConflict
		}
		change, end, err := recoverSuccess(s, receipt)
		if err != nil {
			return 0, storage.IssuanceEnd{}, AdmittedChange{}, err
		}
		return EndDecided, end, AdmittedChange{Store: &change, Admission: observed}, nil
	}
	change, end, err := PutIssuanceEnd(s, request)
	if err != nil {
		return 0, end, AdmittedChange{}, err
	}
	return EndDecided, end, AdmittedChange{Store: &change, Admission: observed}, nil
}

// admittedStore wraps a replayed End's change, which writes nothing new.
func admittedStore(change Change, err error) AdmittedChange {
	if err != nil {
		return AdmittedChange{}
	}
	return AdmittedChange{Store: &change}
}

// EndResult maps an admitted End's outcome to the public contract.
func EndResult(outcome EndOutcome, end storage.IssuanceEnd, err error) (storage.IssuanceEnd, error) {
	if err == nil && outcome == EndExpired {
		return storage.IssuanceEnd{}, storage.ErrAdmissionExpired
	}
	return end, err
}

// recoveryReceipt binds the answer to the original record incarnations.
func recoveryReceipt(row AdmissionRow, s State, position int) (storage.AddReceipt, bool) {
	slot := row.Targets.Slots[position]
	receipt, ok := row.Adds[slot.Child.ID]
	first := row.FirstAddedVersions[slot.Child.ID]
	if !ok || first == 0 || !receivedBefore(slot) {
		return storage.AddReceipt{}, false
	}
	records := make([]credential.Record, len(receipt.Credentials))
	for n, id := range receipt.Credentials {
		record, ok := s.Records[id]
		if !ok || record.Dataset != receipt.Dataset || record.AddedVersion != first+uint64(n) {
			return storage.AddReceipt{}, false
		}
		records[n] = record
	}
	if !receivedBatch(row.Admission.Ref, position, slot, records) || !ofTarget(slot, row.Targets.Plan[position], receipt.Dataset, records) {
		return storage.AddReceipt{}, false
	}
	if row.Admission.Kind == storage.AdmissionRefresh &&
		(receipt.GrantID != row.Admission.GrantID || row.Refresh == nil || receipt.GrantVersion != row.Refresh.Version) {
		return storage.AddReceipt{}, false
	}
	receipt.Credentials = slices.Clone(receipt.Credentials)
	return receipt, true
}

// recoverSuccess records the success already proved by Add. Only existing
// allocation members can contribute unused holder keys to the pending End.
func recoverSuccess(s State, receipt storage.AddReceipt) (Change, storage.IssuanceEnd, error) {
	end := storage.IssuanceEnd{
		NewDecision: true, ID: receipt.Issuance, Mode: issuance.EndModeReconcile,
		State: issuance.StateCompleted, Failure: issuance.EndFailureNone, Dataset: receipt.Dataset, CredentialIDs: receipt.Credentials,
	}
	change := Change{Version: s.Version}
	owner := storage.IssuanceKeyOwner(receipt.Issuance)
	seen := make(map[key.AllocationID]bool)
	for _, credentialID := range receipt.Credentials {
		allocation, ok := allocationOf(s, s.Records[credentialID].BoundKey)
		if !ok || seen[allocation.ID] || allocation.Owner != owner || allocation.Spec.Use != key.UseCredentialBinding ||
			allocation.State != storage.KeyAllocationAdopted {
			continue
		}
		seen[allocation.ID] = true
		for _, id := range allocation.Keys {
			if !hasKeyReference(s, change, id) && retireMember(s, &change, id) {
				end.HolderKeys = append(end.HolderKeys, id)
			}
		}
	}
	slices.Sort(end.HolderKeys)
	if err := storage.ValidateIssuanceEnd(end); err != nil {
		return Change{}, storage.IssuanceEnd{}, err
	}
	stored := end
	stored.NewDecision = false
	change.Ends = map[issuance.ID]storage.IssuanceEnd{end.ID: stored}
	return change, end, nil
}
