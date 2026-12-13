package repository

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
)

// The admission decisions below are candidates: no adapter or Wallet path
// calls them yet. Each one reads a decoded snapshot and the adapter's clock
// sample taken in the same transaction, and returns the rows to write.
//
// Every write compares the caller's writer generation with the store's.
// Generation 0 is a store without a writer fence, written by legacy callers
// that also pass 0.

// AdmissionRow is the stored admission with its mutable status and receipts.
type AdmissionRow struct {
	Admission storage.Admission
	Status    storage.AdmissionStatus
	// RecoveryPending holds the row's metadata; only trusted recovery clears it,
	// and only after expiry.
	RecoveryPending    bool
	Refresh            *storage.RefreshReceipt
	Adds               map[issuance.ID]storage.AddReceipt
	FirstAddedVersions map[issuance.ID]uint64
	// Targets is the pinned request plan and its children, nil before a plan.
	Targets *TargetProgress
}

// CreationMemo binds one immutable creation request to the admission it created.
// Rows and memos correspond one to one.
type CreationMemo struct {
	Request   storage.CreationRequest
	Admission string
}

// Reservation is an initial admission's grant before its first Add activates it.
type Reservation struct {
	Admission string
	Version   uint64
}

// AdmissionState is the admission part of a store snapshot.
type AdmissionState struct {
	Namespace string
	// Generation is the current writer generation.
	Generation uint64
	// Allocator is the last admission sequence used; it never repeats.
	Allocator uint64
	// HighTime is the latest effective time a committed transaction observed.
	HighTime     time.Time
	Admissions   map[string]AdmissionRow
	Creations    map[string]CreationMemo // by RetryID
	Reservations map[string]Reservation  // by grant ID
}

// AdmissionChange holds admission rows to write. Nil map values delete;
// a zero Allocator or HighTime leaves it unchanged.
type AdmissionChange struct {
	Admissions   map[string]*AdmissionRow
	Creations    map[string]*CreationMemo
	Reservations map[string]*Reservation
	Allocator    uint64
	HighTime     time.Time
}

// Empty reports whether the change writes nothing.
func (c AdmissionChange) Empty() bool {
	return len(c.Admissions) == 0 && len(c.Creations) == 0 && len(c.Reservations) == 0 && c.Allocator == 0 && c.HighTime.IsZero()
}

// AdmittedChange is one transaction's store and admission writes. A nil Store
// writes no record, grant or key and keeps the store version; a non-nil one is
// applied as any other Change, its Version becoming the store version.
type AdmittedChange struct {
	Store     *Change
	Admission AdmissionChange
}

// Txn is what the adapter observed when it opened the transaction.
type Txn struct {
	// Sample is the adapter's clock reading; zero means it was unavailable.
	Sample time.Time
	// Generation is the writer generation the caller captured.
	Generation uint64
}

// Decision is a timed admission decision. Only Allocate, UpdateAdmissionStatus and AddAdmitted
// make one, and its result holds only once the decision's change commits.
type Decision struct {
	result storage.AdmissionResult
}

// Result returns the admission and its status after the decision.
func (d Decision) Result() storage.AdmissionResult { return d.result }

// Disposition permits normal effects only for an active result.
func (d Decision) Disposition() Disposition {
	if d.result.Status == storage.AdmissionActive {
		return DispositionNormal
	}
	return DispositionRecovery
}

// Observation is an untimed read of an admission for recovery.
type Observation struct {
	Admission       storage.Admission
	Status          storage.AdmissionStatus
	RecoveryPending bool
}

// Disposition never permits normal effects: the read did not check the deadline.
func (Observation) Disposition() Disposition { return DispositionRecovery }

// Disposition is what a caller may do next.
type Disposition uint8

const (
	// DispositionNormal permits normal effects under an active admission.
	DispositionNormal Disposition = iota + 1
	// DispositionRecovery permits only effect-free recovery and attributable old results.
	DispositionRecovery
	// DispositionRefuse ends the operation on a definite refusal.
	DispositionRefuse
	// DispositionHold keeps every hold: the outcome may be unknown.
	DispositionHold
)

// Failure maps a decision or read error to a disposition. Any cause that
// leaves the outcome unknown holds, also when it is joined with a refusal.
func Failure(err error) Disposition {
	for _, uncertain := range []error{porterr.ErrUnavailable, context.Canceled, context.DeadlineExceeded, credential.ErrSchema} {
		if errors.Is(err, uncertain) {
			return DispositionHold
		}
	}
	for _, definite := range []error{
		storage.ErrAdmissionClosed, storage.ErrAdmissionExpired, storage.ErrStaleWriter, storage.ErrConflict, storage.ErrNotFound,
		credential.ErrMalformed, issuance.ErrMalformed, issuance.ErrTransition, issuance.ErrBoundKey, errconfig.ErrConfig,
	} {
		if errors.Is(err, definite) {
			return DispositionRefuse
		}
	}
	return DispositionHold
}

// AdmissionLifetime returns the effective lifetime of a policy.
func AdmissionLifetime(policy storage.AdmissionPolicy) (time.Duration, error) {
	switch {
	case policy.Lifetime == 0:
		return storage.DefaultAdmissionLifetime, nil
	case policy.Lifetime < 0 || policy.Lifetime > storage.MaxAdmissionLifetime:
		return 0, fmt.Errorf("%w: admission lifetime %v outside (0, %v]", errconfig.ErrConfig, policy.Lifetime, storage.MaxAdmissionLifetime)
	}
	return policy.Lifetime, nil
}

// CreationOutcome distinguishes a new creation from an exact retry.
type CreationOutcome uint8

const (
	CreationNew CreationOutcome = iota + 1
	CreationIdentical
)

// Allocate decides one creation request. An existing memo answers first,
// even after its window has closed; otherwise the request must satisfy
// effective < NotAfter <= effective + lifetime.
func Allocate(a AdmissionState, s State, request storage.CreationRequest, policy storage.AdmissionPolicy, txn Txn) (Decision, CreationOutcome, AdmittedChange, error) {
	lifetime, err := AdmissionLifetime(policy)
	if err != nil {
		return Decision{}, 0, AdmittedChange{}, err
	}
	if err := storage.ValidateCreationRequest(request); err != nil {
		return Decision{}, 0, AdmittedChange{}, err
	}
	effective, err := open(a, s, txn)
	if err != nil {
		return Decision{}, 0, AdmittedChange{}, err
	}
	if request.Namespace != a.Namespace {
		return Decision{}, 0, AdmittedChange{}, storage.ErrAdmissionClosed
	}
	if memo, ok := a.Creations[request.RetryID]; ok {
		if !storage.SameCreation(memo.Request, request) {
			return Decision{}, 0, AdmittedChange{}, storage.ErrConflict
		}
		decision, change := observe(a, a.Admissions[memo.Admission], effective)
		return decision, CreationIdentical, AdmittedChange{Admission: change}, nil
	}
	if !effective.Before(request.NotAfter) {
		return Decision{}, 0, AdmittedChange{}, storage.ErrAdmissionClosed
	}
	deadline := effective.Add(lifetime)
	if !storage.RepresentableTime(deadline) {
		return Decision{}, 0, AdmittedChange{}, fmt.Errorf("%w: admission deadline is not representable", porterr.ErrUnavailable)
	}
	if request.NotAfter.After(deadline) {
		return Decision{}, 0, AdmittedChange{}, fmt.Errorf("%w: creation NotAfter exceeds the current lifetime", credential.ErrMalformed)
	}
	admission := storage.Admission{Origin: effective, Deadline: deadline, Kind: request.Kind, Dataset: request.Dataset, Generation: a.Generation}
	if request.Kind == storage.AdmissionRefresh {
		grant, ok := LookupGrant(s, request.Dataset)
		if !ok {
			return Decision{}, 0, AdmittedChange{}, storage.ErrNotFound
		}
		for _, id := range [2]string{grant.KeyID, grant.ClientInstanceKeyID} {
			if id != "" && s.GrantKeys[id] {
				return Decision{}, 0, AdmittedChange{}, storage.ErrConflict
			}
		}
		members := slices.Clone(grant.Datasets)
		slices.Sort(members)
		admission.GrantID, admission.GrantVersion, admission.GrantDatasets = grant.ID, grant.Version, members
	}
	sequence, grantID, err := freshIdentity(a, s)
	if err != nil {
		return Decision{}, 0, AdmittedChange{}, err
	}
	admission.Ref = issuance.AdmissionRef{Namespace: a.Namespace, ID: issuance.AdmissionID(sequence)}
	change := AdmittedChange{Admission: AdmissionChange{
		Creations: map[string]*CreationMemo{request.RetryID: {Request: normalizeRequest(request), Admission: admission.Ref.ID}},
		Allocator: sequence,
		HighTime:  advance(a, effective),
	}}
	if request.Kind == storage.AdmissionInitial {
		reserved, err := version(s, 1)
		if err != nil {
			return Decision{}, 0, AdmittedChange{}, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
		}
		admission.GrantID = grantID
		change.Admission.Reservations = map[string]*Reservation{grantID: {Admission: admission.Ref.ID, Version: reserved}}
		change.Store = &Change{Version: reserved}
	}
	change.Admission.Admissions = map[string]*AdmissionRow{admission.Ref.ID: {Admission: admission, Status: storage.AdmissionActive, RecoveryPending: true}}
	return Decision{storage.AdmissionResult{Admission: cloneAdmission(admission), Status: storage.AdmissionActive}}, CreationNew, change, nil
}

// UpdateAdmissionStatus decides whether normal effects may proceed now. It commits a first
// expiry as a result; an expired admission stays expired with no write.
func UpdateAdmissionStatus(a AdmissionState, s State, ref issuance.AdmissionRef, txn Txn) (Decision, AdmissionChange, error) {
	if err := ref.Validate(); err != nil {
		return Decision{}, AdmissionChange{}, err
	}
	effective, err := open(a, s, txn)
	if err != nil {
		return Decision{}, AdmissionChange{}, err
	}
	row, err := held(a, ref)
	if err != nil {
		return Decision{}, AdmissionChange{}, err
	}
	decision, change := observe(a, row, effective)
	return decision, change, nil
}

// GetAdmission reads the persisted admission without reading time or writing.
func GetAdmission(a AdmissionState, s State, ref issuance.AdmissionRef) (Observation, error) {
	if err := ref.Validate(); err != nil {
		return Observation{}, err
	}
	if err := ValidateAdmissionState(a, s); err != nil {
		return Observation{}, err
	}
	row, err := held(a, ref)
	if err != nil {
		return Observation{}, err
	}
	return Observation{Admission: cloneAdmission(row.Admission), Status: row.Status, RecoveryPending: row.RecoveryPending}, nil
}

// LookupAddReceipt reads one child's committed Add receipt, whatever the
// admission's status or the child's terminal decision.
func LookupAddReceipt(a AdmissionState, s State, ref issuance.AdmissionRef, child issuance.ID) (storage.AddReceipt, bool, error) {
	if err := ref.Validate(); err != nil {
		return storage.AddReceipt{}, false, err
	}
	if err := storage.ValidateID(string(child)); err != nil {
		return storage.AddReceipt{}, false, err
	}
	if err := ValidateAdmissionState(a, s); err != nil {
		return storage.AddReceipt{}, false, err
	}
	row, err := held(a, ref)
	if err != nil {
		return storage.AddReceipt{}, false, err
	}
	receipt, ok := row.Adds[child]
	if !ok {
		return storage.AddReceipt{}, false, nil
	}
	receipt.Credentials = slices.Clone(receipt.Credentials)
	return receipt, true, nil
}

// AddOutcome distinguishes the results of an admitted Add.
type AddOutcome uint8

const (
	// AddCommitted wrote the batch, or accepted an empty one without writing.
	AddCommitted AddOutcome = iota + 1
	// AddReplayed returned this child's receipt for the same request, with no write.
	AddReplayed
	// AddExpired wrote no record; the admission is expired.
	AddExpired
)

// AddResult reports an admitted Add and its grant version.
type AddResult struct {
	Outcome      AddOutcome
	GrantVersion uint64
}

// AddAdmitted decides an Add under an admission. A zero ref with no grant and
// no issuance ID is a grant-free import: it follows Add unchanged under the
// writer fence and uses no clock or admission row. An empty batch keeps Add's
// terminal check and writes nothing. A nonempty issuance Add is refused, in
// order, for its shape, the writer, clock or stored state, the terminal
// decision, an unknown admission, a different request for the same child, a
// target child's first batch before its received outcome, other than the
// one that outcome recorded or outside its pinned target's Dataset, format,
// issuer, configuration or policy, a write outside the admission's own grant or
// Dataset; it then commits expiry
// before Add's record and key checks run.
func AddAdmitted(a AdmissionState, s State, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID, txn Txn) (AddResult, AdmittedChange, error) {
	batch, err := AcceptAdd(records, grant, id)
	if err != nil {
		return AddResult{}, AdmittedChange{}, err
	}
	if GrantFree(ref, grant, id) {
		if batch == nil {
			return AddResult{Outcome: AddCommitted}, AdmittedChange{}, nil
		}
		if txn.Generation != a.Generation {
			return AddResult{}, AdmittedChange{}, storage.ErrStaleWriter
		}
		change, err := Add(s, *batch)
		if err != nil {
			return AddResult{}, AdmittedChange{}, err
		}
		return AddResult{Outcome: AddCommitted, GrantVersion: change.GrantVersion}, AdmittedChange{Store: &change}, nil
	}
	if !ref.IsZero() {
		if err := ref.Validate(); err != nil {
			return AddResult{}, AdmittedChange{}, err
		}
	}
	if batch == nil || len(batch.records) == 0 {
		if batch != nil {
			if _, ended := s.Ends[batch.id]; ended {
				return AddResult{}, AdmittedChange{}, issuance.ErrTransition
			}
		}
		return AddResult{Outcome: AddCommitted}, AdmittedChange{}, nil
	}
	if ref.IsZero() || id == "" {
		return AddResult{}, AdmittedChange{}, fmt.Errorf("%w: an issuance Add requires both its admission and issuance ID", credential.ErrMalformed)
	}
	request, err := addRequest(ref, id, records, grant)
	if err != nil {
		return AddResult{}, AdmittedChange{}, err
	}
	effective, err := open(a, s, txn)
	if err != nil {
		return AddResult{}, AdmittedChange{}, err
	}
	if _, ended := s.Ends[id]; ended {
		return AddResult{}, AdmittedChange{}, issuance.ErrTransition
	}
	row, err := held(a, ref)
	if err != nil {
		return AddResult{}, AdmittedChange{}, err
	}
	// A child reserved for another admission's target cannot write under this one.
	owner, position, bound := TargetOwner(a, id)
	if bound && owner != ref {
		return AddResult{}, AdmittedChange{}, storage.ErrConflict
	}
	if previous, ok := row.Adds[id]; ok {
		if previous.Request != request {
			return AddResult{}, AdmittedChange{}, storage.ErrConflict
		}
		return AddResult{Outcome: AddReplayed, GrantVersion: previous.GrantVersion}, AdmittedChange{}, nil
	}
	// A target's child writes its first batch only once its current
	// occurrence recorded a received outcome; direct writes keep no slot.
	if bound && (position != row.Targets.Position() || row.Targets.Slots[position].Phase != TargetReceived) {
		return AddResult{}, AdmittedChange{}, issuance.ErrTransition
	}
	// The records must be the batch of the response that attempt recorded;
	// the phase alone does not say which response that was.
	if bound && !receivedBatch(ref, position, row.Targets.Slots[position], records) {
		return AddResult{}, AdmittedChange{}, storage.ErrConflict
	}
	// The child and its pinned target decide the batch's Dataset and target
	// facts, not the caller.
	if bound && !ofTarget(row.Targets.Slots[position], row.Targets.Plan[position], batch.dataset, records) {
		return AddResult{}, AdmittedChange{}, storage.ErrConflict
	}
	if err := ownWrite(a, s, row, batch.dataset, grant); err != nil {
		return AddResult{}, AdmittedChange{}, err
	}
	if decision, change := observe(a, row, effective); decision.result.Status == storage.AdmissionExpired {
		return AddResult{Outcome: AddExpired}, AdmittedChange{Admission: change}, nil
	}
	store, err := Add(s, *batch)
	if err != nil {
		return AddResult{}, AdmittedChange{}, err
	}
	receipt := storage.AddReceipt{Request: request, Issuance: id, Dataset: batch.dataset, GrantVersion: store.GrantVersion}
	for _, record := range records {
		receipt.Credentials = append(receipt.Credentials, ID(record.Raw))
	}
	if store.GrantVersion != 0 {
		receipt.GrantID = grant.ID
	}
	updated := cloneRow(row)
	updated.Adds[id] = receipt
	if bound {
		if updated.FirstAddedVersions == nil {
			updated.FirstAddedVersions = make(map[issuance.ID]uint64)
		}
		updated.FirstAddedVersions[id] = store.Records[receipt.Credentials[0]].AddedVersion
	}
	change := AdmittedChange{Store: &store, Admission: AdmissionChange{
		Admissions: map[string]*AdmissionRow{ref.ID: &updated},
		HighTime:   advance(a, effective),
	}}
	if _, reserved := a.Reservations[grant.ID]; reserved && store.Grants[grant.ID] != nil {
		change.Admission.Reservations = map[string]*Reservation{grant.ID: nil}
	}
	return AddResult{Outcome: AddCommitted, GrantVersion: store.GrantVersion}, change, nil
}

// receivedBatch reports whether records, in order, are the batch of the
// response slot recorded at position.
func receivedBatch(ref issuance.AdmissionRef, position int, slot TargetSlot, records []credential.Record) bool {
	response := storage.ReceivedResponse{Admission: ref, Position: position, Child: slot.Child.ID, Attempt: slot.Attempt, Dispatch: slot.Dispatch}
	for _, record := range records {
		response.Credentials = append(response.Credentials, ID(record.Raw))
	}
	return slot.Response == response.Digest()
}

// ofTarget reports whether records, all in dataset, belong to the target a
// slot's child was reserved for: the Dataset the immutable starting Record
// derives for the pinned selector, and the target's format, issuer,
// configuration and policy. Stored slots hold restorable Records, so a slot
// that fails to restore matches nothing.
func ofTarget(slot TargetSlot, target Target, dataset credential.DatasetID, records []credential.Record) bool {
	child, err := issuance.Restore(slot.Child)
	if err != nil {
		return false
	}
	identifier := ""
	if target.Kind == SelectorIdentifier {
		identifier = target.Selector
	}
	if dataset != child.Dataset(identifier) {
		return false
	}
	for _, record := range records {
		if record.Format != target.Format || record.Issuance.CredentialIssuer != target.Issuer ||
			record.Issuance.ConfigurationID != target.Configuration || record.PolicyDigest != target.PolicyDigest {
			return false
		}
	}
	return true
}

// GrantFree reports whether an Add is a grant-free import, which decides
// without an admission row or a clock sample.
func GrantFree(ref issuance.AdmissionRef, grant storage.GrantWrite, id issuance.ID) bool {
	return ref.IsZero() && id == "" && grant.Value == nil && !grant.ReferenceOnly
}

// AdmittedVersion maps an admitted Add's result to the public contract: a
// committed expiry becomes ErrAdmissionExpired once its change has committed.
func AdmittedVersion(result AddResult, err error) (uint64, error) {
	if err != nil {
		return 0, err
	}
	if result.Outcome == AddExpired {
		return 0, storage.ErrAdmissionExpired
	}
	return result.GrantVersion, nil
}

// PutAdmittedRefreshGrant decides a refresh admission's one grant update through the
// existing complete-membership CAS, bound to the grant ID, version and members
// the admission captured. It is allowed after expiry while the recovery hold is
// pending. An exact retry returns the receipt's version without writing; any
// other update for the same admission conflicts.
func PutAdmittedRefreshGrant(a AdmissionState, s State, ref issuance.AdmissionRef, update storage.GrantUpdate, txn Txn) (uint64, AdmittedChange, error) {
	if err := ref.Validate(); err != nil {
		return 0, AdmittedChange{}, err
	}
	if err := storage.ValidateGrantUpdate(update); err != nil {
		return 0, AdmittedChange{}, err
	}
	if txn.Generation != a.Generation {
		return 0, AdmittedChange{}, storage.ErrStaleWriter
	}
	if err := ValidateAdmissionState(a, s); err != nil {
		return 0, AdmittedChange{}, err
	}
	row, err := held(a, ref)
	if err != nil {
		return 0, AdmittedChange{}, err
	}
	admission := row.Admission
	if admission.Kind != storage.AdmissionRefresh {
		return 0, AdmittedChange{}, storage.ErrConflict
	}
	request := digest(update)
	if row.Refresh != nil {
		if row.Refresh.Request != request {
			return 0, AdmittedChange{}, storage.ErrConflict
		}
		return row.Refresh.Version, AdmittedChange{}, nil
	}
	if !row.RecoveryPending || update.ID != admission.GrantID || update.Expect != admission.GrantVersion || !slices.Equal(update.ExpectDatasets, admission.GrantDatasets) {
		return 0, AdmittedChange{}, storage.ErrConflict
	}
	store, err := PutGrant(s, update)
	if err != nil {
		return 0, AdmittedChange{}, err
	}
	updated := cloneRow(row)
	updated.Refresh = &storage.RefreshReceipt{Request: request, Version: store.Version}
	return store.Version, AdmittedChange{Store: &store, Admission: AdmissionChange{Admissions: map[string]*AdmissionRow{ref.ID: &updated}}}, nil
}

// GrantState is a grant ID's lifecycle as the admission decisions see it.
type GrantState uint8

const (
	GrantAbsent GrantState = iota
	GrantReserved
	GrantLive
	GrantRetired
)

// StateOfGrant derives a grant ID's state. A stored row without members is
// retired, as Delete and DeleteGrant leave it.
func StateOfGrant(a AdmissionState, s State, id string) GrantState {
	if grant, ok := s.Grants[id]; ok {
		if len(grant.Datasets) == 0 {
			return GrantRetired
		}
		return GrantLive
	}
	if _, ok := a.Reservations[id]; ok {
		return GrantReserved
	}
	return GrantAbsent
}

// ownWrite allows an Add only on the admission's own grant and Dataset. An
// initial admission activates its reservation or joins its live grant, and
// stores records only on a nil grant. A refresh admission, after its grant
// receipt, writes only its selected Dataset and references only the version
// its own receipt assigned.
func ownWrite(a AdmissionState, s State, row AdmissionRow, dataset credential.DatasetID, grant storage.GrantWrite) error {
	admission := row.Admission
	if admission.Kind == storage.AdmissionRefresh {
		if row.Refresh == nil || dataset != admission.Dataset || grant.Value != nil ||
			grant.ReferenceOnly && (grant.ID != admission.GrantID || grant.Expect != row.Refresh.Version) {
			return storage.ErrConflict
		}
		return nil
	}
	if grant.Value == nil && !grant.ReferenceOnly {
		return nil
	}
	if grant.ReferenceOnly || grant.ID != admission.GrantID {
		return storage.ErrConflict
	}
	switch StateOfGrant(a, s, grant.ID) {
	case GrantReserved:
		if grant.JoinVersion != 0 {
			return storage.ErrConflict
		}
	case GrantLive:
	default:
		return storage.ErrConflict
	}
	return nil
}

// addRequest digests the immutable Add request: parent, child, the records in
// order without the versions the store assigns, and the grant write.
func addRequest(ref issuance.AdmissionRef, id issuance.ID, records []credential.Record, grant storage.GrantWrite) ([sha256.Size]byte, error) {
	type encoded struct{ Envelope, Payload []byte }
	request := struct {
		Ref      issuance.AdmissionRef
		Issuance issuance.ID
		Records  []encoded
		Grant    storage.GrantWrite
	}{Ref: ref, Issuance: id, Grant: grant}
	for _, record := range records {
		record.Version, record.AddedVersion = 1, 1
		bytes, err := recordcodec.EncodeRecord(ID(record.Raw), record)
		if err != nil {
			return [sha256.Size]byte{}, err
		}
		request.Records = append(request.Records, encoded{bytes.Envelope, bytes.Payload})
	}
	return digest(request), nil
}

func digest(value any) [sha256.Size]byte {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err) // Requests contain only strings, byte slices, integers and encoded records.
	}
	return sha256.Sum256(encoded)
}

// open checks the writer generation, the clock sample and the stored state,
// and returns the effective time max(sample, HighTime).
func open(a AdmissionState, s State, txn Txn) (time.Time, error) {
	if txn.Generation != a.Generation {
		return time.Time{}, storage.ErrStaleWriter
	}
	if txn.Sample.IsZero() || !storage.RepresentableTime(txn.Sample) {
		return time.Time{}, fmt.Errorf("%w: clock sample unavailable", porterr.ErrUnavailable)
	}
	if err := ValidateAdmissionState(a, s); err != nil {
		return time.Time{}, err
	}
	effective := txn.Sample.Round(0).UTC()
	if effective.Before(a.HighTime) {
		effective = a.HighTime
	}
	return effective, nil
}

func held(a AdmissionState, ref issuance.AdmissionRef) (AdmissionRow, error) {
	row, ok := a.Admissions[ref.ID]
	if ref.Namespace != a.Namespace || !ok {
		return AdmissionRow{}, storage.ErrAdmissionClosed
	}
	return row, nil
}

// observe returns the row's status at effective time, committing a first
// expiry. An active row records the time advance; an expired row writes nothing.
func observe(a AdmissionState, row AdmissionRow, effective time.Time) (Decision, AdmissionChange) {
	result := storage.AdmissionResult{Admission: cloneAdmission(row.Admission), Status: row.Status}
	change := AdmissionChange{}
	switch {
	case row.Status == storage.AdmissionActive && !effective.Before(row.Admission.Deadline):
		expired := cloneRow(row)
		expired.Status = storage.AdmissionExpired
		result.Status = storage.AdmissionExpired
		change.Admissions = map[string]*AdmissionRow{row.Admission.Ref.ID: &expired}
		change.HighTime = advance(a, effective)
	case row.Status == storage.AdmissionActive:
		change.HighTime = advance(a, effective)
	}
	return Decision{result}, change
}

func advance(a AdmissionState, effective time.Time) time.Time {
	if effective.After(a.HighTime) {
		return effective
	}
	return time.Time{}
}

// freshIdentity takes the next sequence whose admission ID and grant ID name
// nothing stored, as takenIDs lists it, so no target child is spelled either.
func freshIdentity(a AdmissionState, s State) (uint64, string, error) {
	taken := takenIDs(a, s)
	for sequence := a.Allocator; ; {
		if sequence == math.MaxUint64 {
			return 0, "", fmt.Errorf("%w: admission sequence exhausted", porterr.ErrUnavailable)
		}
		sequence++
		admissionID, grantID := issuance.AdmissionID(sequence), GrantID(a.Namespace, sequence)
		_, admitted := a.Admissions[admissionID]
		_, reserved := a.Reservations[grantID]
		if !admitted && !reserved && !taken[admissionID] && !taken[grantID] {
			return sequence, grantID, nil
		}
	}
}

// GrantID is the grant ID an initial admission with this sequence reserves.
func GrantID(namespace string, sequence uint64) string {
	return namespace + "/g/" + strconv.FormatUint(sequence, 10)
}

func normalizeRequest(request storage.CreationRequest) storage.CreationRequest {
	request.NotAfter = request.NotAfter.Round(0).UTC()
	return request
}

func cloneAdmission(admission storage.Admission) storage.Admission {
	admission.GrantDatasets = slices.Clone(admission.GrantDatasets)
	return admission
}

// CloneRow returns a row that shares no mutable value with row, so an adapter
// keeps no alias of a caller's value and hands out none of its own.
func CloneRow(row AdmissionRow) AdmissionRow { return cloneRow(row) }

func cloneRow(row AdmissionRow) AdmissionRow {
	clone := row
	clone.FirstAddedVersions = maps.Clone(row.FirstAddedVersions)
	clone.Targets = cloneOptionalProgress(row.Targets)
	clone.Admission = cloneAdmission(row.Admission)
	clone.Adds = make(map[issuance.ID]storage.AddReceipt, len(row.Adds)+1)
	for id, receipt := range row.Adds {
		receipt.Credentials = slices.Clone(receipt.Credentials)
		clone.Adds[id] = receipt
	}
	if row.Refresh != nil {
		receipt := *row.Refresh
		clone.Refresh = &receipt
	}
	return clone
}

func utc(t time.Time) bool {
	return !t.IsZero() && storage.RepresentableTime(t) && t.Location() == time.UTC && t.Equal(t.Round(0))
}

// ValidateAdmissionState refuses an admission snapshot, together with the
// store snapshot of the same transaction, that no admission decision leaves.
func ValidateAdmissionState(a AdmissionState, s State) error {
	schema := func(format string, args ...any) error {
		return fmt.Errorf("%w: admission state: %s", credential.ErrSchema, fmt.Sprintf(format, args...))
	}
	if issuance.ValidateNamespace(a.Namespace) != nil {
		return schema("namespace")
	}
	if len(a.Admissions) > 0 && !utc(a.HighTime) || !a.HighTime.IsZero() && !utc(a.HighTime) {
		return schema("high time")
	}
	memos := make(map[string]int, len(a.Creations))
	for retry, memo := range a.Creations {
		request := memo.Request
		row, ok := a.Admissions[memo.Admission]
		if request.RetryID != retry || storage.ValidateCreationRequest(request) != nil || request.Namespace != a.Namespace || !utc(request.NotAfter) || !ok ||
			row.Admission.Kind != request.Kind || row.Admission.Dataset != request.Dataset ||
			!row.Admission.Origin.Before(request.NotAfter) || request.NotAfter.After(row.Admission.Deadline) {
			return schema("creation memo")
		}
		memos[memo.Admission]++
	}
	for id, row := range a.Admissions {
		admission := row.Admission
		sequence, err := issuance.AdmissionSequence(id)
		if err != nil || admission.Ref != (issuance.AdmissionRef{Namespace: a.Namespace, ID: id}) || sequence > a.Allocator || memos[id] != 1 {
			return schema("admission %q identity", id)
		}
		if admission.Generation > a.Generation || !utc(admission.Origin) || !utc(admission.Deadline) || !admission.Deadline.After(admission.Origin) ||
			admission.Deadline.Sub(admission.Origin) > storage.MaxAdmissionLifetime || admission.Origin.After(a.HighTime) {
			return schema("admission %q dates", id)
		}
		switch {
		case row.Status == storage.AdmissionActive && row.RecoveryPending:
		case row.Status == storage.AdmissionExpired && !admission.Deadline.After(a.HighTime):
		default:
			return schema("admission %q status", id)
		}
		switch admission.Kind {
		case storage.AdmissionInitial:
			_, reserved := a.Reservations[admission.GrantID]
			_, stored := s.Grants[admission.GrantID]
			if admission.GrantID != GrantID(a.Namespace, sequence) || admission.GrantVersion != 0 || admission.GrantDatasets != nil || admission.Dataset != "" ||
				row.Refresh != nil || reserved == stored {
				return schema("initial admission %q grant", id)
			}
		case storage.AdmissionRefresh:
			_, stored := s.Grants[admission.GrantID]
			if storage.ValidateID(admission.GrantID) != nil || admission.GrantVersion == 0 || admission.GrantVersion > s.Version || !stored ||
				len(admission.GrantDatasets) == 0 || !slices.IsSorted(admission.GrantDatasets) || len(slices.Compact(slices.Clone(admission.GrantDatasets))) != len(admission.GrantDatasets) ||
				!slices.Contains(admission.GrantDatasets, admission.Dataset) ||
				row.Refresh != nil && (row.Refresh.Version <= admission.GrantVersion || row.Refresh.Version > s.Version) {
				return schema("refresh admission %q grant", id)
			}
		default:
			return schema("admission %q kind", id)
		}
		for child, first := range row.FirstAddedVersions {
			receipt := row.Adds[child]
			if len(receipt.Credentials) == 0 || first == 0 || first > s.Version || uint64(len(receipt.Credentials)-1) > s.Version-first {
				return schema("admission %q first added version", id)
			}
		}
		for child, receipt := range row.Adds {
			if receipt.Issuance != child || storage.ValidateID(string(child)) != nil || receipt.Request == ([sha256.Size]byte{}) ||
				len(receipt.Credentials) == 0 || storage.ValidateID(string(receipt.Dataset)) != nil ||
				(receipt.GrantID == "") != (receipt.GrantVersion == 0) || receipt.GrantID != "" && receipt.GrantID != admission.GrantID ||
				receipt.GrantVersion > s.Version || admission.Kind == storage.AdmissionRefresh && (row.Refresh == nil || receipt.Dataset != admission.Dataset) {
				return schema("admission %q receipt", id)
			}
			// A receipt names the records its write stored; they may since have been deleted.
			credentials := make(map[credential.ID]bool, len(receipt.Credentials))
			for _, stored := range receipt.Credentials {
				if !canonicalCredentialID(stored) || credentials[stored] {
					return schema("admission %q receipt credential", id)
				}
				credentials[stored] = true
			}
			// A receipt that names the grant is bound to the write that made it
			// current: the refresh receipt's version, or an activated initial grant.
			if receipt.GrantID == "" {
				continue
			}
			_, stored := s.Grants[receipt.GrantID]
			if admission.Kind == storage.AdmissionRefresh && receipt.GrantVersion != row.Refresh.Version ||
				admission.Kind == storage.AdmissionInitial && !stored {
				return schema("admission %q receipt grant", id)
			}
		}
	}
	for id, reservation := range a.Reservations {
		row, ok := a.Admissions[reservation.Admission]
		if !ok || row.Admission.Kind != storage.AdmissionInitial || row.Admission.GrantID != id || reservation.Version == 0 || reservation.Version > s.Version {
			return schema("reservation %q", id)
		}
	}
	return validateTargets(a, s, schema)
}

// canonicalCredentialID reports whether id is the one spelling ID gives a raw credential.
func canonicalCredentialID(id credential.ID) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(string(id))
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == string(id)
}
