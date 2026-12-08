package repository

import (
	"crypto/sha256"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// The target decisions below are candidates like the admission decisions:
// no Wallet path calls them yet. They keep an admitted Flow's ordered request
// targets, the child Issuance that owns each occurrence and its progress in
// the admission row, so one transaction decides and writes them together.

// The target values are the storage port's; these names keep the decisions readable.
type (
	SelectorKind      = storage.SelectorKind
	Target            = storage.Target
	TargetPhase       = storage.TargetPhase
	TargetOperation   = storage.TargetOperation
	TargetSlot        = storage.TargetSlot
	TargetProgress    = storage.TargetProgress
	TargetEntry       = storage.TargetEntry
	TargetAt          = storage.TargetAt
	TargetRequest     = storage.TargetRequest
	TargetAction      = storage.TargetAction
	TargetDisposition = storage.TargetDisposition
	TargetReason      = storage.TargetReason
	TargetDecision    = storage.TargetDecision
	ClaimOutcome      = storage.ClaimOutcome
	OutcomeKind       = storage.OutcomeKind
	TargetOutcome     = storage.TargetOutcome
)

const (
	SelectorIdentifier    = storage.SelectorIdentifier
	SelectorConfiguration = storage.SelectorConfiguration
	TargetReserved        = storage.TargetReserved
	TargetDispatched      = storage.TargetDispatched
	TargetDeferred        = storage.TargetDeferred
	TargetReceived        = storage.TargetReceived
	TargetEnded           = storage.TargetEnded
	OperationRequest      = storage.OperationRequest
	OperationPoll         = storage.OperationPoll
	EntryRequest          = storage.EntryRequest
	EntryDeferred         = storage.EntryDeferred
	ActionNone            = storage.ActionNone
	ActionRequest         = storage.ActionRequest
	ActionPoll            = storage.ActionPoll
	ActionReceive         = storage.ActionReceive
	ActionSettle          = storage.ActionSettle
	ActionAdvance         = storage.ActionAdvance
	TargetContinue        = storage.TargetContinue
	TargetFinish          = storage.TargetFinish
	TargetHold            = storage.TargetHold
	ReasonNone            = storage.ReasonNone
	ReasonNoPlan          = storage.ReasonNoPlan
	ReasonNoCandidate     = storage.ReasonNoCandidate
	ReasonExpired         = storage.ReasonExpired
	ReasonDispatchUnknown = storage.ReasonDispatchUnknown
	ReasonReceiptMissing  = storage.ReasonReceiptMissing
	ReasonEndMissing      = storage.ReasonEndMissing
	ReasonDeferred        = storage.ReasonDeferred
	ReasonNothingToPoll   = storage.ReasonNothingToPoll
	ReasonPlanDone        = storage.ReasonPlanDone
	ReasonSuperseded      = storage.ReasonSuperseded
	ClaimGranted          = storage.ClaimGranted
	ClaimReplayed         = storage.ClaimReplayed
	ClaimExpired          = storage.ClaimExpired
	ClaimEarly            = storage.ClaimEarly
	OutcomeDeferred       = storage.OutcomeDeferred
	OutcomeReceived       = storage.OutcomeReceived
	OutcomeRetry          = storage.OutcomeRetry
)

// ReserveTarget answers both Flow entries before they act. It pins the first
// verified plan, compares the host's observation with the durable position,
// and reserves the caller's candidate for an unreserved occurrence under an
// active admission. An equal retry returns the same child; another plan, an
// observation the store never committed, or a candidate for other facts refuses.
func ReserveTarget(a AdmissionState, s State, q TargetRequest, txn Txn) (TargetDecision, AdmissionChange, error) {
	if err := q.Ref.Validate(); err != nil {
		return TargetDecision{}, AdmissionChange{}, err
	}
	if q.Entry != EntryRequest && q.Entry != EntryDeferred {
		return TargetDecision{}, AdmissionChange{}, fmt.Errorf("%w: target entry %d", credential.ErrMalformed, q.Entry)
	}
	if q.Plan != nil {
		if err := validatePlan(q.Plan); err != nil {
			return TargetDecision{}, AdmissionChange{}, err
		}
	}
	if q.FlowID != "" && storage.ValidateID(q.FlowID) != nil {
		return TargetDecision{}, AdmissionChange{}, credential.ErrMalformed
	}
	if err := validateAt(q.Observed, true); err != nil {
		return TargetDecision{}, AdmissionChange{}, err
	}
	row, active, change, err := openTarget(a, s, q.Ref, txn)
	if err != nil {
		return TargetDecision{}, AdmissionChange{}, err
	}
	progress := row.Targets
	if q.Candidate != nil && q.FlowID == "" || progress != nil && (progress.FlowID != "" && progress.FlowID != q.FlowID ||
		progress.FlowID == "" && q.Observed.Child == "") {
		return TargetDecision{}, AdmissionChange{}, storage.ErrConflict
	}
	if progress == nil && q.Plan != nil && row.Admission.Kind == storage.AdmissionRefresh && len(q.Plan) != 1 {
		return TargetDecision{}, AdmissionChange{}, fmt.Errorf("%w: a refresh plan has one target", credential.ErrMalformed)
	}
	pinned := false
	switch {
	case progress == nil && q.Plan != nil && active && q.Candidate != nil && q.Entry == EntryRequest:
		progress, pinned = &TargetProgress{Plan: cloneTargets(q.Plan), FlowID: q.FlowID}, true
	case progress != nil && q.Plan != nil && !samePlan(progress.Plan, q.Plan):
		return TargetDecision{}, AdmissionChange{}, storage.ErrConflict
	}
	if err := checkObserved(progress, q.Observed); err != nil {
		return TargetDecision{}, AdmissionChange{}, err
	}
	// A candidate describes the observed occurrence. Once the position moved
	// past it, the call is stale: the candidate is dropped, neither compared
	// with nor reserved for the successor, and the current position returns.
	stale := progress != nil && q.Observed.Position < progress.Position()
	reserved := false
	if progress != nil && q.Candidate != nil && !stale {
		position := progress.Position()
		switch {
		case position < len(progress.Slots):
			// The occurrence has its winner; the candidate must describe the same facts.
			if err := fits(*q.Candidate, progress.Plan[position], row.Admission); err != nil {
				return TargetDecision{}, AdmissionChange{}, err
			}
		case position < len(progress.Plan) && active && q.Entry == EntryRequest:
			if err := reservable(a, s, *q.Candidate, progress.Plan[position], row.Admission); err != nil {
				return TargetDecision{}, AdmissionChange{}, err
			}
			grown := cloneProgress(*progress)
			grown.Slots = append(grown.Slots, TargetSlot{Child: cloneRecord(*q.Candidate), Phase: TargetReserved})
			progress, reserved = &grown, true
		}
	}
	if pinned || reserved {
		updated := cloneRow(row)
		updated.Targets = cloneOptionalProgress(progress)
		row = updated
		change.Admissions = map[string]*AdmissionRow{q.Ref.ID: &updated}
	}
	resolution := resolve(row, s, q.Entry, active)
	resolution.Superseded = stale
	if resolution.Superseded && q.Entry == EntryDeferred && resolution.Disposition != TargetFinish {
		// The successor's snapshot stays for reconciliation, but this call
		// directs none of its polls, settlements or advances.
		resolution.Action, resolution.Disposition, resolution.Reason = ActionNone, TargetFinish, ReasonSuperseded
		resolution.Receipt, resolution.End = nil, nil
	}
	return resolution, change, nil
}

// ClaimTargetDispatch fences a send before it goes out: a credential request
// from a reserved child, or a poll from a deferred one whose next attempt is
// not after the effective time. observed is the slot's Attempt the caller
// read. A grant commits the next attempt once; the same claim repeated, with
// the same observed attempt and dispatch, confirms it; a claim from any other
// observation refuses. It returns the outcome and the slot as committed. A
// repeated claim never changes the dispatch facts, but like every timed
// decision it may still commit the effective time and a first expiry; at or
// after the deadline it answers ClaimExpired even for a claim it once granted.
func ClaimTargetDispatch(a AdmissionState, s State, ref issuance.AdmissionRef, at TargetAt, observed uint64, operation TargetOperation, dispatch string, txn Txn) (ClaimOutcome, TargetSlot, AdmissionChange, error) {
	if err := ref.Validate(); err != nil {
		return 0, TargetSlot{}, AdmissionChange{}, err
	}
	if err := validateAt(at, false); err != nil {
		return 0, TargetSlot{}, AdmissionChange{}, err
	}
	if operation != OperationRequest && operation != OperationPoll {
		return 0, TargetSlot{}, AdmissionChange{}, fmt.Errorf("%w: target operation %d", credential.ErrMalformed, operation)
	}
	if err := storage.ValidateID(dispatch); err != nil {
		return 0, TargetSlot{}, AdmissionChange{}, err
	}
	effective, err := open(a, s, txn)
	if err != nil {
		return 0, TargetSlot{}, AdmissionChange{}, err
	}
	row, active, change, err := rowAt(a, ref, effective)
	if err != nil {
		return 0, TargetSlot{}, AdmissionChange{}, err
	}
	slot, err := current(row, at)
	if err != nil {
		return 0, TargetSlot{}, AdmissionChange{}, err
	}
	replay := slot.Attempt != 0 && observed == slot.Attempt-1 && slot.Dispatch == dispatch && slot.Operation == operation
	switch {
	case replay && active:
		return ClaimReplayed, ownedSlot(slot), change, nil
	case replay:
		return ClaimExpired, ownedSlot(slot), change, nil
	case observed != slot.Attempt, slot.Attempt == math.MaxUint64, slot.Dispatch == dispatch,
		operation == OperationRequest && slot.Phase != TargetReserved,
		operation == OperationPoll && slot.Phase != TargetDeferred:
		return 0, TargetSlot{}, AdmissionChange{}, storage.ErrConflict
	}
	if _, ended := s.Ends[slot.Child.ID]; ended || hasReceipt(row, slot.Child.ID) {
		return 0, TargetSlot{}, AdmissionChange{}, storage.ErrConflict
	}
	switch {
	case !active:
		return ClaimExpired, ownedSlot(slot), change, nil
	case operation == OperationPoll && effective.Before(slot.NotBefore):
		return ClaimEarly, ownedSlot(slot), change, nil
	}
	slot.Phase, slot.Attempt, slot.Dispatch, slot.Operation, slot.Answer = TargetDispatched, slot.Attempt+1, dispatch, operation, 0
	row = withSlot(row, at.Position, slot)
	change.Admissions = map[string]*AdmissionRow{ref.ID: &row}
	return ClaimGranted, ownedSlot(slot), change, nil
}

// RecordTargetOutcome keeps the evidence of an answer already attributed to
// the committed attempt that sent it. It reads no clock and permits nothing
// new: whether the child may act next is ReserveTarget's timed decision, and
// a retry only makes the next claim eligible. It checks the writer
// generation, the occurrence, its child, the attempt and its dispatch; the
// same outcome replays without a write, and an answer to an older attempt or
// any other answer conflicts. It returns the slot as committed.
func RecordTargetOutcome(a AdmissionState, s State, ref issuance.AdmissionRef, at TargetAt, attempt uint64, dispatch string, outcome TargetOutcome, generation uint64) (TargetSlot, AdmissionChange, error) {
	if err := ref.Validate(); err != nil {
		return TargetSlot{}, AdmissionChange{}, err
	}
	if err := validateAt(at, false); err != nil {
		return TargetSlot{}, AdmissionChange{}, err
	}
	if err := storage.ValidateID(dispatch); err != nil {
		return TargetSlot{}, AdmissionChange{}, err
	}
	outcome, err := normalizeOutcome(outcome)
	if err != nil {
		return TargetSlot{}, AdmissionChange{}, err
	}
	if generation != a.Generation {
		return TargetSlot{}, AdmissionChange{}, storage.ErrStaleWriter
	}
	if err := ValidateAdmissionState(a, s); err != nil {
		return TargetSlot{}, AdmissionChange{}, err
	}
	row, err := held(a, ref)
	if err != nil {
		return TargetSlot{}, AdmissionChange{}, err
	}
	row = cloneRow(row)
	slot, err := current(row, at)
	if err != nil {
		return TargetSlot{}, AdmissionChange{}, err
	}
	if attempt == 0 || attempt != slot.Attempt || slot.Dispatch != dispatch {
		return TargetSlot{}, AdmissionChange{}, storage.ErrConflict
	}
	recorded := answered(slot, outcome)
	if slot.Answer != 0 {
		if !sameProgress(slot, recorded) {
			return TargetSlot{}, AdmissionChange{}, storage.ErrConflict
		}
		return ownedSlot(slot), AdmissionChange{}, nil
	}
	if outcome.Kind == OutcomeDeferred && slot.Operation == OperationPoll && outcome.Transaction != slot.Transaction {
		return TargetSlot{}, AdmissionChange{}, storage.ErrConflict
	}
	row = withSlot(row, at.Position, recorded)
	return ownedSlot(recorded), AdmissionChange{Admissions: map[string]*AdmissionRow{ref.ID: &row}}, nil
}

func ownedSlot(slot TargetSlot) TargetSlot {
	slot.Child = cloneRecord(slot.Child)
	return slot
}

// AdvanceTarget moves past the current child once its End is durable. A
// completed End needs this admission's Add receipt for the child, with the
// same Dataset and credentials; a missing End or receipt holds with no write.
// The same transaction reserves next for the following occurrence when the
// admission is active. A repeated advance returns the committed position.
func AdvanceTarget(a AdmissionState, s State, ref issuance.AdmissionRef, at TargetAt, next *issuance.Record, txn Txn) (TargetDecision, AdmissionChange, error) {
	if err := ref.Validate(); err != nil {
		return TargetDecision{}, AdmissionChange{}, err
	}
	if err := validateAt(at, false); err != nil {
		return TargetDecision{}, AdmissionChange{}, err
	}
	row, active, change, err := openTarget(a, s, ref, txn)
	if err != nil {
		return TargetDecision{}, AdmissionChange{}, err
	}
	progress := row.Targets
	if progress != nil && at.Position < progress.Position() && progress.Slots[at.Position].Child.ID == at.Child {
		return resolve(row, s, EntryRequest, active), change, nil
	}
	slot, err := current(row, at)
	if err != nil {
		return TargetDecision{}, AdmissionChange{}, err
	}
	end, ended := s.Ends[slot.Child.ID]
	if !ended {
		resolution := resolve(row, s, EntryRequest, active)
		resolution.Action, resolution.Disposition, resolution.Reason = ActionNone, TargetHold, ReasonEndMissing
		resolution.Receipt = nil
		return resolution, change, nil
	}
	attributed, err := attribution(row, end)
	if err != nil {
		return TargetDecision{}, AdmissionChange{}, err
	}
	if !attributed {
		return resolve(row, s, EntryRequest, active), change, nil
	}
	slot.Phase, slot.Outcome = TargetEnded, end.State
	row = withSlot(row, at.Position, slot)
	if next != nil {
		following := at.Position + 1
		if following >= len(progress.Plan) {
			return TargetDecision{}, AdmissionChange{}, storage.ErrConflict
		}
		if active {
			if err := reservable(a, s, *next, progress.Plan[following], row.Admission); err != nil {
				return TargetDecision{}, AdmissionChange{}, err
			}
			row.Targets.Slots = append(row.Targets.Slots, TargetSlot{Child: cloneRecord(*next), Phase: TargetReserved})
		}
	}
	change.Admissions = map[string]*AdmissionRow{ref.ID: &row}
	return resolve(row, s, EntryRequest, active), change, nil
}

// TargetOwner derives a child's reverse ownership from the stored facts: the
// admission and occurrence it was reserved for.
func TargetOwner(a AdmissionState, child issuance.ID) (issuance.AdmissionRef, int, bool) {
	for id, row := range a.Admissions {
		if row.Targets == nil {
			continue
		}
		for position, slot := range row.Targets.Slots {
			if slot.Child.ID == child {
				return issuance.AdmissionRef{Namespace: a.Namespace, ID: id}, position, true
			}
		}
	}
	return issuance.AdmissionRef{}, 0, false
}

// openTarget opens a timed decision on ref and returns its row at the
// effective time, whether it is active, and the expiry or time change.
func openTarget(a AdmissionState, s State, ref issuance.AdmissionRef, txn Txn) (AdmissionRow, bool, AdmissionChange, error) {
	effective, err := open(a, s, txn)
	if err != nil {
		return AdmissionRow{}, false, AdmissionChange{}, err
	}
	return rowAt(a, ref, effective)
}

// rowAt returns a clone of ref's row at effective time, whether it is
// active, and the change that commits the time and a first expiry.
func rowAt(a AdmissionState, ref issuance.AdmissionRef, effective time.Time) (AdmissionRow, bool, AdmissionChange, error) {
	row, err := held(a, ref)
	if err != nil {
		return AdmissionRow{}, false, AdmissionChange{}, err
	}
	decision, change := observe(a, row, effective)
	if expired, ok := change.Admissions[ref.ID]; ok {
		row = *expired
	}
	return cloneRow(row), decision.result.Status == storage.AdmissionActive, change, nil
}

// current returns the slot at, which must be the current occurrence's reserved child.
func current(row AdmissionRow, at TargetAt) (TargetSlot, error) {
	progress := row.Targets
	if progress == nil || at.Position != progress.Position() || at.Position >= len(progress.Slots) || progress.Slots[at.Position].Child.ID != at.Child {
		return TargetSlot{}, storage.ErrConflict
	}
	return progress.Slots[at.Position], nil
}

// withSlot returns row with the slot at position replaced; row is already a clone.
func withSlot(row AdmissionRow, position int, slot TargetSlot) AdmissionRow {
	row.Targets.Slots[position] = slot
	return row
}

// answered is slot after outcome. A retried poll returns to its deferral with
// the transaction and next attempt it had.
func answered(slot TargetSlot, outcome TargetOutcome) TargetSlot {
	slot.Answer = outcome.Kind
	if outcome.Kind == OutcomeRetry && slot.Operation == OperationPoll {
		slot.Phase = TargetDeferred
		return slot
	}
	slot.Transaction, slot.NotBefore, slot.Response = "", time.Time{}, [sha256.Size]byte{}
	switch outcome.Kind {
	case OutcomeDeferred:
		slot.Phase, slot.Transaction, slot.NotBefore = TargetDeferred, outcome.Transaction, outcome.NotBefore
	case OutcomeReceived:
		slot.Phase, slot.Response = TargetReceived, outcome.Response
	case OutcomeRetry:
		slot.Phase = TargetReserved
	}
	return slot
}

// sameProgress compares everything but the child, which never changes.
func sameProgress(a, b TargetSlot) bool {
	a.Child, b.Child = issuance.Record{}, issuance.Record{}
	return a.Phase == b.Phase && a.Attempt == b.Attempt && a.Dispatch == b.Dispatch && a.Answer == b.Answer && a.Operation == b.Operation && a.Transaction == b.Transaction &&
		a.NotBefore.Equal(b.NotBefore) && a.Response == b.Response && a.Outcome == b.Outcome
}

func normalizeOutcome(outcome TargetOutcome) (TargetOutcome, error) {
	malformed := fmt.Errorf("%w: target outcome", credential.ErrMalformed)
	switch outcome.Kind {
	case OutcomeDeferred:
		if storage.ValidateID(outcome.Transaction) != nil || outcome.NotBefore.IsZero() || !storage.RepresentableTime(outcome.NotBefore) || outcome.Response != ([sha256.Size]byte{}) {
			return TargetOutcome{}, malformed
		}
		outcome.NotBefore = outcome.NotBefore.Round(0).UTC()
	case OutcomeReceived:
		if outcome.Transaction != "" || !outcome.NotBefore.IsZero() || outcome.Response == ([sha256.Size]byte{}) {
			return TargetOutcome{}, malformed
		}
	case OutcomeRetry:
		if outcome != (TargetOutcome{Kind: OutcomeRetry}) {
			return TargetOutcome{}, malformed
		}
	default:
		return TargetOutcome{}, malformed
	}
	return outcome, nil
}

// resolve builds the resolution of row for entry. It reads only durable facts:
// the slot's phase, the child's End and this admission's receipts.
func resolve(row AdmissionRow, s State, entry TargetEntry, active bool) TargetDecision {
	admission := row.Admission
	resolution := TargetDecision{
		Ref: admission.Ref, Kind: admission.Kind, Status: row.Status,
		GrantID: admission.GrantID, GrantVersion: admission.GrantVersion,
	}
	if row.Refresh != nil {
		resolution.RefreshVersion = row.Refresh.Version
	}
	decide := func(action TargetAction, disposition TargetDisposition, reason TargetReason) TargetDecision {
		resolution.Action, resolution.Disposition, resolution.Reason = action, disposition, reason
		return resolution
	}
	progress := row.Targets
	switch {
	case progress == nil && !active:
		return decide(ActionNone, TargetHold, ReasonExpired)
	case progress == nil:
		return decide(ActionNone, TargetHold, ReasonNoPlan)
	}
	position := progress.Position()
	resolution.Plan, resolution.Position = cloneTargets(progress.Plan), position
	for i := position - 1; i >= 0; i-- {
		if receipt, ok := row.Adds[progress.Slots[i].Child.ID]; ok && receipt.GrantID != "" {
			receipt.Credentials = slices.Clone(receipt.Credentials)
			resolution.Join = &receipt
			break
		}
	}
	switch {
	case position == len(progress.Plan):
		return decide(ActionNone, TargetFinish, ReasonPlanDone)
	case position == len(progress.Slots) && !active:
		return decide(ActionNone, TargetHold, ReasonExpired)
	case position == len(progress.Slots) && entry == EntryDeferred:
		return decide(ActionNone, TargetFinish, ReasonNothingToPoll)
	case position == len(progress.Slots):
		return decide(ActionNone, TargetHold, ReasonNoCandidate)
	}
	slot := progress.Slots[position]
	child := slot.Child.ID
	slot.Child = cloneRecord(slot.Child)
	resolution.Slot = &slot
	if end, ok := s.Ends[child]; ok {
		attributed, err := attribution(row, end)
		if err != nil || !attributed {
			return decide(ActionNone, TargetHold, ReasonReceiptMissing)
		}
		end, _ := LookupIssuanceEnd(s, child)
		resolution.End = &end
		if receipt, ok := row.Adds[child]; ok {
			receipt.Credentials = slices.Clone(receipt.Credentials)
			resolution.Receipt = &receipt
		}
		return decide(ActionAdvance, TargetContinue, ReasonNone)
	}
	if hasReceipt(row, child) {
		receipt, ok := recoveryReceipt(row, s, position)
		if !ok {
			return decide(ActionNone, TargetHold, ReasonReceiptMissing)
		}
		resolution.Receipt = &receipt
		return decide(ActionSettle, TargetContinue, ReasonNone)
	}
	switch slot.Phase {
	case TargetDispatched:
		return decide(ActionNone, TargetHold, ReasonDispatchUnknown)
	case TargetDeferred:
		if entry == EntryRequest {
			return decide(ActionNone, TargetFinish, ReasonDeferred)
		}
		if !active {
			return decide(ActionNone, TargetHold, ReasonExpired)
		}
		return decide(ActionPoll, TargetContinue, ReasonNone)
	case TargetReceived:
		if !active {
			return decide(ActionNone, TargetHold, ReasonExpired)
		}
		return decide(ActionReceive, TargetContinue, ReasonNone)
	default: // TargetReserved
		if entry == EntryDeferred {
			return decide(ActionNone, TargetFinish, ReasonNothingToPoll)
		}
		if !active {
			return decide(ActionNone, TargetHold, ReasonExpired)
		}
		return decide(ActionRequest, TargetContinue, ReasonNone)
	}
}

func hasReceipt(row AdmissionRow, child issuance.ID) bool {
	_, ok := row.Adds[child]
	return ok
}

// receivedBefore reports whether a slot whose child has a receipt kept the
// received answer its first Add required, before and after its End.
func receivedBefore(slot TargetSlot) bool {
	return (slot.Phase == TargetReceived || slot.Phase == TargetEnded) && slot.Answer == OutcomeReceived
}

// endedBy reports whether an ended slot still has the evidence AdvanceTarget
// required: its child's End with the slot's outcome, attributed as attribution
// requires. No lifecycle deletes an End, so the evidence stays.
func endedBy(row AdmissionRow, s State, slot TargetSlot) bool {
	end, ok := s.Ends[slot.Child.ID]
	if !ok || end.State != slot.Outcome {
		return false
	}
	attributed, err := attribution(row, end)
	return err == nil && attributed
}

// attribution reports whether a durable End may advance its occurrence. A
// failed End needs no receipt. A completed one needs this admission's receipt
// for the child; a receipt for another Dataset or credentials conflicts.
func attribution(row AdmissionRow, end storage.IssuanceEnd) (bool, error) {
	switch end.State {
	case issuance.StateFailed:
		return true, nil
	case issuance.StateCompleted:
	default:
		return false, nil
	}
	receipt, ok := row.Adds[end.ID]
	if !ok {
		return false, nil
	}
	got, want := slices.Clone(receipt.Credentials), slices.Clone(end.CredentialIDs)
	slices.Sort(got)
	slices.Sort(want)
	if receipt.Dataset != end.Dataset || !slices.Equal(got, want) {
		return false, storage.ErrConflict
	}
	return true, nil
}

// checkObserved refuses an observation the store never committed: a position
// ahead of the durable one, or a child other than the one reserved there.
func checkObserved(progress *TargetProgress, observed TargetAt) error {
	if progress == nil {
		if observed != (TargetAt{}) {
			return storage.ErrConflict
		}
		return nil
	}
	if observed.Position > progress.Position() {
		return storage.ErrConflict
	}
	if observed.Child != "" && (observed.Position >= len(progress.Slots) || progress.Slots[observed.Position].Child.ID != observed.Child) {
		return storage.ErrConflict
	}
	return nil
}

func validateAt(at TargetAt, childOptional bool) error {
	if at.Position < 0 {
		return fmt.Errorf("%w: target position %d", credential.ErrMalformed, at.Position)
	}
	if at.Child == "" && childOptional {
		return nil
	}
	return storage.ValidateID(string(at.Child))
}

// reservable checks a candidate against its target and admission, then the
// one ownership gate: its ID names nothing the store holds.
func reservable(a AdmissionState, s State, candidate issuance.Record, target Target, admission storage.Admission) error {
	if err := fits(candidate, target, admission); err != nil {
		return err
	}
	if takenIDs(a, s)[string(candidate.ID)] {
		return storage.ErrConflict
	}
	return nil
}

// fits checks that a candidate is a starting Record for target under admission.
// A malformed Record is malformed; a well-formed one for other facts conflicts.
func fits(candidate issuance.Record, target Target, admission storage.Admission) error {
	if candidate.Schema != issuance.RecordSchema || candidate.State != issuance.StateStarted || len(candidate.BoundKeys) > 0 ||
		len(candidate.Issued) > 0 || candidate.CredentialIdentifier != "" || !candidate.NotBefore.IsZero() {
		return fmt.Errorf("%w: a child starts as a fresh Record", credential.ErrMalformed)
	}
	if err := storage.ValidateID(string(candidate.ID)); err != nil {
		return err
	}
	if _, err := issuance.Restore(candidate); err != nil {
		return fmt.Errorf("%w: %w", credential.ErrMalformed, err)
	}
	digest, err := candidate.Policy.Digest()
	if err != nil {
		return fmt.Errorf("%w: %w", credential.ErrMalformed, err)
	}
	if candidate.CredentialIssuer != target.Issuer || !slices.Equal(candidate.Types, target.Types) || digest != target.PolicyDigest {
		return storage.ErrConflict
	}
	refresh := candidate.Refresh
	switch admission.Kind {
	case storage.AdmissionRefresh:
		if refresh == nil || refresh.GrantID != admission.GrantID || refresh.Version != admission.GrantVersion || refresh.Dataset != admission.Dataset ||
			refresh.ConfigurationID != target.Configuration || refresh.Format != target.Format {
			return storage.ErrConflict
		}
	default:
		if refresh != nil {
			return storage.ErrConflict
		}
	}
	return nil
}

func validatePlan(plan []Target) error {
	if len(plan) == 0 {
		return fmt.Errorf("%w: empty target plan", credential.ErrMalformed)
	}
	for _, target := range plan {
		if err := validateTarget(target); err != nil {
			return err
		}
	}
	return nil
}

func validateTarget(t Target) error {
	text := func(value string) bool {
		return value != "" && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
	}
	ok := text(t.Issuer) && text(t.Configuration) && text(t.Selector) && text(t.Format) && text(t.PolicyDigest)
	switch t.Kind {
	case SelectorIdentifier:
	case SelectorConfiguration:
		ok = ok && t.Selector == t.Configuration
	default:
		ok = false
	}
	for _, name := range t.Types {
		ok = ok && text(name)
	}
	if !ok {
		return fmt.Errorf("%w: target", credential.ErrMalformed)
	}
	return nil
}

func samePlan(a, b []Target) bool {
	return slices.EqualFunc(a, b, func(x, y Target) bool {
		return x.Issuer == y.Issuer && x.Configuration == y.Configuration && x.Kind == y.Kind && x.Selector == y.Selector &&
			x.Format == y.Format && slices.Equal(x.Types, y.Types) && x.PolicyDigest == y.PolicyDigest
	})
}

// takenIDs is every ID a new child may not spell: grants, terminal issuances,
// allocations and their owners with the issuance or Flow ID inside, admission
// and reserved grant IDs, every reserved child and every receipt's child. A
// spelling never shows where an ID came from, so any equal ID is taken.
func takenIDs(a AdmissionState, s State) map[string]bool {
	taken := make(map[string]bool, len(s.Grants)+len(s.Ends)+3*len(s.Allocations)+2*len(a.Admissions))
	for id := range s.Grants {
		taken[id] = true
	}
	for id := range s.Ends {
		taken[string(id)] = true
	}
	for id, allocation := range s.Allocations {
		taken[string(id)] = true
		taken[allocation.Owner] = true
		for _, prefix := range []string{"issuance/", "issuance-flow/"} {
			if rest, ok := strings.CutPrefix(allocation.Owner, prefix); ok {
				taken[rest] = true
			}
		}
	}
	for id := range a.Reservations {
		taken[id] = true
	}
	for id, row := range a.Admissions {
		taken[id] = true
		taken[row.Admission.GrantID] = true
		for child := range row.Adds {
			taken[string(child)] = true
		}
		if row.Targets != nil {
			for _, slot := range row.Targets.Slots {
				taken[string(slot.Child.ID)] = true
			}
		}
	}
	delete(taken, "")
	return taken
}

// validateTargets refuses target state no decision leaves: a plan or slot
// that does not fit its admission, a phase without its evidence, an ended
// completed child without its receipt, or a child bound twice or under a
// receipt of another admission.
func validateTargets(a AdmissionState, s State, schema func(string, ...any) error) error {
	bound := make(map[issuance.ID]string) // reserved child to its admission
	for id, row := range a.Admissions {
		progress := row.Targets
		if progress != nil && progress.FlowID != "" && (storage.ValidateID(progress.FlowID) != nil || len(progress.Slots) == 0) {
			return schema("admission %q target flow owner", id)
		}
		if progress == nil {
			continue
		}
		if validatePlan(progress.Plan) != nil || row.Admission.Kind == storage.AdmissionRefresh && len(progress.Plan) != 1 ||
			len(progress.Slots) > len(progress.Plan) || progress.Slots != nil && len(progress.Slots) == 0 {
			return schema("admission %q target plan", id)
		}
		position := progress.Position()
		for i, slot := range progress.Slots {
			child := slot.Child.ID
			if _, twice := bound[child]; twice || fits(slot.Child, progress.Plan[i], row.Admission) != nil ||
				i > position || !slotCoherent(slot) || slot.Phase == TargetEnded && !endedBy(row, s, slot) ||
				hasReceipt(row, child) && !receivedBefore(slot) {
				return schema("admission %q target %d", id, i)
			}
			bound[child] = id
		}
	}
	// Every receipt is checked against the reservations, so a reserved child
	// with a receipt under another admission is refused in any read order.
	// A receipt for a child no target reserved is a direct write and stays.
	for id, row := range a.Admissions {
		for child := range row.Adds {
			if owner, ok := bound[child]; ok && owner != id {
				return schema("target child %q receipt under %q", child, id)
			}
		}
	}
	for child := range bound {
		if _, ok := a.Admissions[string(child)]; ok {
			return schema("target child %q", child)
		}
		if _, ok := a.Reservations[string(child)]; ok {
			return schema("target child %q", child)
		}
		if _, ok := s.Grants[string(child)]; ok {
			return schema("target child %q", child)
		}
	}
	return nil
}

// slotCoherent checks that a slot's fields are exactly those its phase keeps.
func slotCoherent(slot TargetSlot) bool {
	none := [sha256.Size]byte{}
	dispatched := slot.Dispatch != "" && storage.ValidateID(slot.Dispatch) == nil && (slot.Operation == OperationRequest || slot.Operation == OperationPoll)
	deferred := storage.ValidateID(slot.Transaction) == nil && utc(slot.NotBefore)
	quiet := slot.Transaction == "" && slot.NotBefore.IsZero() && slot.Response == none
	if slot.Phase != TargetEnded && slot.Outcome != 0 || (slot.Attempt == 0) != (slot.Dispatch == "") {
		return false
	}
	switch slot.Phase {
	case TargetReserved:
		return quiet && (slot.Dispatch == "" && slot.Operation == 0 && slot.Answer == 0 ||
			dispatched && slot.Operation == OperationRequest && slot.Answer == OutcomeRetry)
	case TargetDispatched:
		if slot.Operation == OperationPoll {
			return dispatched && deferred && slot.Response == none && slot.Answer == 0
		}
		return dispatched && quiet && slot.Answer == 0
	case TargetDeferred:
		return dispatched && deferred && slot.Response == none &&
			(slot.Answer == OutcomeDeferred || slot.Answer == OutcomeRetry && slot.Operation == OperationPoll)
	case TargetReceived:
		return dispatched && slot.Transaction == "" && slot.NotBefore.IsZero() && slot.Response != none && slot.Answer == OutcomeReceived
	case TargetEnded:
		// An ended slot keeps the fields of the phase it ended from; the
		// answer and the dispatch name that phase.
		before := slot
		before.Phase, before.Outcome = endedFrom(slot), 0
		return (slot.Outcome == issuance.StateCompleted || slot.Outcome == issuance.StateFailed) && slotCoherent(before)
	}
	return false
}

// endedFrom names the phase an ended slot left: its recorded answer, or with
// none the dispatch it was waiting on.
func endedFrom(slot TargetSlot) TargetPhase {
	switch {
	case slot.Answer == OutcomeReceived:
		return TargetReceived
	case slot.Answer == OutcomeDeferred, slot.Answer == OutcomeRetry && slot.Operation == OperationPoll:
		return TargetDeferred
	case slot.Answer == OutcomeRetry, slot.Dispatch == "":
		return TargetReserved
	default:
		return TargetDispatched
	}
}

func cloneTargets(plan []Target) []Target {
	if plan == nil {
		return nil
	}
	clone := make([]Target, len(plan))
	for i, target := range plan {
		target.Types = slices.Clone(target.Types)
		clone[i] = target
	}
	return clone
}

func cloneProgress(p TargetProgress) TargetProgress {
	clone := TargetProgress{Plan: cloneTargets(p.Plan), FlowID: p.FlowID}
	if p.Slots != nil {
		clone.Slots = make([]TargetSlot, len(p.Slots))
		for i, slot := range p.Slots {
			slot.Child = cloneRecord(slot.Child)
			clone.Slots[i] = slot
		}
	}
	return clone
}

func cloneOptionalProgress(p *TargetProgress) *TargetProgress {
	if p == nil {
		return nil
	}
	clone := cloneProgress(*p)
	return &clone
}

func cloneRecord(r issuance.Record) issuance.Record {
	r.Policy = r.Policy.Clone()
	r.Types = slices.Clone(r.Types)
	r.BoundKeys = slices.Clone(r.BoundKeys)
	r.Issued = slices.Clone(r.Issued)
	if r.Refresh != nil {
		refresh := *r.Refresh
		r.Refresh = &refresh
	}
	return r
}
