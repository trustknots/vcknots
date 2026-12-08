// Package storage defines the Wallet's atomic persistence contract.
package storage

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

var (
	ErrNotFound = errors.New("wallet: not found")
	ErrConflict = errors.New("wallet: version conflict")
)

// Grant is one token response shared by its Datasets, with opaque bytes and a store-assigned version.
// KeyID and ClientInstanceKeyID refer to keys managed by the Wallet for this grant.
type Grant struct {
	ID                  string
	KeyID               string
	ClientInstanceKeyID string `json:",omitempty"`
	Datasets            []credential.DatasetID
	Value               []byte
	Version             uint64
}

// IssuanceKeyOwner is the allocation owner of an issuance's holder keys.
// Only an Add for that issuance adopts them.
func IssuanceKeyOwner(id issuance.ID) string { return "issuance/" + string(id) }

// FlowKeyOwner is the allocation owner of a protocol flow's grant keys. Only
// an Add whose GrantWrite names that flow in KeyFlow adopts them.
func FlowKeyOwner(flow string) string { return "issuance-flow/" + flow }

// GrantWrite creates, joins or references a shared grant without rotating its value.
// A stale join stores credentials without a grant association.
type GrantWrite struct {
	ID                  string
	KeyID               string
	ClientInstanceKeyID string `json:",omitempty"`
	// KeyFlow names the flow that allocated KeyID and ClientInstanceKeyID; an
	// attached grant adopts only that flow's Pending allocations.
	KeyFlow       string `json:",omitempty"`
	Expect        uint64
	Value         []byte
	ReferenceOnly bool
	JoinVersion   uint64
}

// GrantUpdate replaces opaque bytes at an exact version and complete membership.
type GrantUpdate struct {
	ID             string
	Expect         uint64
	ExpectDatasets []credential.DatasetID
	Value          []byte
}

// RefreshDataset captures one member's issuance identity.
type RefreshDataset struct {
	ID       credential.DatasetID
	Issuance credential.IssuanceSnapshot
}

// RefreshGrant captures the complete shared grant and its member identities.
type RefreshGrant struct {
	Grant    Grant
	Datasets []RefreshDataset
}

// EndModeRecoverTarget is a candidate admission command. An ordinary End rejects it.
const EndModeRecoverTarget issuance.EndMode = "recover_target"

// ValidateAdmittedEnd validates the candidate command or an ordinary admitted End.
func ValidateAdmittedEnd(request IssuanceEndRequest) error {
	if request.Mode == EndModeRecoverTarget {
		if request.HasCause || len(request.CandidateGrantKeys) != 0 ||
			request.Record.State != issuance.StateStarted || len(request.Record.Issued) != 0 || len(request.Record.BoundKeys) != 0 {
			return fmt.Errorf("%w: invalid receipt recovery input", issuance.ErrMalformed)
		}
		request.Mode = issuance.EndModeReconcile
	}
	return request.Validate()
}

// IssuanceEndRequest requests one authoritative terminal decision.
type IssuanceEndRequest struct {
	Record             issuance.Record
	Mode               issuance.EndMode
	HasCause           bool
	CandidateGrantKeys []string `json:",omitempty"`
	// CandidateKeyFlow names the flow that allocated the candidate grant keys.
	// A candidate key that an allocation records is removed only when that
	// allocation belongs to this flow; a key no allocation records keeps the
	// earlier ID-based path.
	CandidateKeyFlow string `json:",omitempty"`
}

// Validate checks the decision and its prospective grant keys.
func (request IssuanceEndRequest) Validate() error {
	if err := issuance.ValidateEnd(request.Record, request.Mode, request.HasCause); err != nil {
		return err
	}
	if len(request.CandidateGrantKeys) > 0 && (request.Mode != issuance.EndModeReconcile || request.Record.Refresh != nil || len(request.CandidateGrantKeys) > 2) {
		return fmt.Errorf("%w: candidate keys outside initial batch reconciliation", issuance.ErrMalformed)
	}
	if request.CandidateKeyFlow != "" {
		if len(request.CandidateGrantKeys) == 0 {
			return fmt.Errorf("%w: candidate key flow without candidate keys", issuance.ErrMalformed)
		}
		if err := ValidateID(request.CandidateKeyFlow); err != nil {
			return err
		}
	}
	return validateKeyIDs(request.CandidateGrantKeys)
}

// IssuanceEnd contains an immutable terminal decision and its pending key work.
type IssuanceEnd struct {
	NewDecision   bool
	ID            issuance.ID
	Mode          issuance.EndMode
	State         issuance.State
	Dataset       credential.DatasetID
	CredentialIDs []credential.ID
	ByUser        bool
	Failure       issuance.EndFailure
	HolderKeys    []string
	GrantKeys     []string
}

// IssuanceKeyDeletions identifies the terminal keys already deleted.
type IssuanceKeyDeletions struct {
	ID         issuance.ID
	HolderKeys []string
	GrantKeys  []string
}

// KeyAllocationState is where the one decision about a key allocation stands.
type KeyAllocationState uint8

const (
	// KeyAllocationPending awaits adoption or abort; its keys may exist.
	KeyAllocationPending KeyAllocationState = iota + 1
	// KeyAllocationAdopted holds keys that stored references own; each leaves by retirement.
	KeyAllocationAdopted
	// KeyAllocationAborted is abandoned and awaits one acknowledged
	// key.Allocator.Release; ListKeyReleases lists it until then.
	KeyAllocationAborted
	// KeyAllocationReleased is aborted and its Release acknowledged; it never changes.
	KeyAllocationReleased
)

var keyAllocationStates = []string{KeyAllocationPending: "pending", KeyAllocationAdopted: "adopted", KeyAllocationAborted: "aborted", KeyAllocationReleased: "released"}

// MarshalText encodes the state as pending, adopted, aborted or released.
func (s KeyAllocationState) MarshalText() ([]byte, error) {
	if int(s) == 0 || int(s) >= len(keyAllocationStates) {
		return nil, fmt.Errorf("%w: allocation state %d", credential.ErrMalformed, s)
	}
	return []byte(keyAllocationStates[s]), nil
}

// UnmarshalText decodes the form MarshalText writes.
func (s *KeyAllocationState) UnmarshalText(text []byte) error {
	for state, name := range keyAllocationStates {
		if state != 0 && name == string(text) {
			*s = KeyAllocationState(state)
			return nil
		}
	}
	return fmt.Errorf("%w: allocation state %q", credential.ErrMalformed, text)
}

// KeyAllocation is the durable intent behind one key.Allocator batch. The
// Wallet records it before the first Allocate, records the batch's key IDs
// once, and it moves from Pending to Adopted or Aborted exactly once. An
// aborted allocation moves to Released once its Release is acknowledged. A
// Repository keeps the record at least as long as any key of its batch can
// exist, because it is the only authority to release or retire them.
type KeyAllocation struct {
	ID key.AllocationID
	// Owner is the issuance (IssuanceKeyOwner) or Flow (FlowKeyOwner) that alone
	// may adopt or abort the allocation.
	Owner string
	Spec  key.Spec
	State KeyAllocationState
	// Keys are the batch's key IDs in Allocate order, once recorded.
	Keys []string `json:",omitempty"`
}

// ErrAdmissionExpired reports a committed expiry. The decision that observed
// the deadline wrote no record, grant, End or allocation, and later normal
// effects under the same admission refuse.
var ErrAdmissionExpired = errors.New("wallet: admission expired")

// AdmissionObservation is an untimed read of an admission. It never permits
// normal effects: the read did not compare the deadline with a clock.
type AdmissionObservation struct {
	Admission       Admission
	Status          AdmissionStatus
	RecoveryPending bool
}

// AdmissionRepository is a Repository that decides admissions in the same
// transaction as its writes. It is a candidate: only fresh, isolated
// namespaces implement it, and the adapter, not the caller, reads the clock.
type AdmissionRepository interface {
	Repository
	// AdmissionNamespace returns the namespace every admission ref and
	// creation request of this repository carries.
	AdmissionNamespace(ctx context.Context) (string, error)
	// AllocateAdmission creates the admission of a new creation request, or
	// returns the one an identical request already created. A different
	// request with the same RetryID conflicts.
	AllocateAdmission(ctx context.Context, request CreationRequest, policy AdmissionPolicy) (AdmissionResult, error)
	// UpdateAdmissionStatus reports whether normal effects may proceed now, committing a
	// first expiry before it returns.
	UpdateAdmissionStatus(ctx context.Context, ref issuance.AdmissionRef) (AdmissionResult, error)
	// GetAdmission reads the admission without a clock or a write.
	GetAdmission(ctx context.Context, ref issuance.AdmissionRef) (AdmissionObservation, error)
	// LookupAddReceipt reads a child's committed Add receipt without a clock,
	// whatever the admission's status or the child's End.
	LookupAddReceipt(ctx context.Context, ref issuance.AdmissionRef, child issuance.ID) (AddReceipt, bool, error)
	// AddAdmitted is Add under an admission. An exact retry returns the
	// receipt's grant version without writing; after the deadline it commits
	// the expiry, writes no record and returns ErrAdmissionExpired. A zero ref
	// with an empty id and no grant is a grant-free import under Add's rules.
	AddAdmitted(ctx context.Context, ref issuance.AdmissionRef, records []credential.Record, grant GrantWrite, id issuance.ID) (uint64, error)
	// PutIssuanceEndAdmitted is PutIssuanceEnd under the issuance's admission.
	// A stored End replays whatever the admission's status. A first End needs
	// the admission, and for a child reserved for a target the same admission
	// and its current occurrence; after the deadline it commits the expiry,
	// writes no End and returns ErrAdmissionExpired.
	PutIssuanceEndAdmitted(ctx context.Context, ref issuance.AdmissionRef, request IssuanceEndRequest) (IssuanceEnd, error)
	// PutAdmittedRefreshGrant settles a refresh admission's one grant update at the
	// grant ID, version and membership it captured, without a clock. An exact
	// retry returns the original version; any other update conflicts.
	PutAdmittedRefreshGrant(ctx context.Context, ref issuance.AdmissionRef, update GrantUpdate) (uint64, error)
	// ReserveTarget pins the first verified plan and reserves a proposed child
	// for an active, unreserved occurrence. A call without a candidate can
	// record expiry and reports the current position.
	ReserveTarget(ctx context.Context, request TargetRequest) (TargetDecision, error)
	// ClaimTargetDispatch fences one send for the current child. Only
	// ClaimGranted permits the send, once; every retry claims again.
	ClaimTargetDispatch(ctx context.Context, ref issuance.AdmissionRef, at TargetAt, observed uint64, operation TargetOperation, dispatch string) (ClaimOutcome, TargetSlot, error)
	// RecordTargetOutcome keeps the evidence of the answer to a committed
	// attempt without a clock; it permits nothing new.
	RecordTargetOutcome(ctx context.Context, ref issuance.AdmissionRef, at TargetAt, attempt uint64, dispatch string, outcome TargetOutcome) (TargetSlot, error)
	// AdvanceTarget moves past the current child once its End is durable
	// and attributed, reserving next for the following occurrence while the
	// admission is active.
	AdvanceTarget(ctx context.Context, ref issuance.AdmissionRef, at TargetAt, next *issuance.Record) (TargetDecision, error)
}

// Repository atomically stores records and shared grants with store-wide versions that never repeat.
// Records use base64url(sha256(Raw)); refusals change nothing, other errors leave a whole-or-nothing outcome,
// and writes refuse corrupt state or records that change under Restore normalization.
type Repository interface {
	// ReserveKeyCleanup admits one cleanup owner for this key in the repository.
	// A busy key returns ErrConflict. Release only after the key operation and
	// its acknowledgement return.
	ReserveKeyCleanup(ctx context.Context, id string) (release func(), err error)
	// ReserveKeyUse admits concurrent users of this repository and excludes
	// cleanup until release. Cleanup already in progress returns ErrConflict.
	ReserveKeyUse(ctx context.Context, id string) (release func(), err error)
	// Get returns the named record, or ErrNotFound.
	Get(ctx context.Context, id credential.ID) (credential.Record, error)
	// List returns every stored record.
	List(ctx context.Context) ([]credential.Record, error)
	// Add atomically admits one Dataset's batch and returns its shared grant version, or zero without an association.
	// Empty id denotes import; a nonempty id checks the terminal fence, including for an empty batch.
	// The same write adopts each Pending allocation holding a key that a stored record or the attached
	// grant now references, when the allocation's owner and Spec.Use match the reference:
	// IssuanceKeyOwner(id) and credential_binding for a record's BoundKey, FlowKeyOwner(grant.KeyFlow)
	// and dpop or client_instance for the grant's KeyID or ClientInstanceKeyID. A Pending key with
	// another owner or use, including any for an import, and a key of an aborted or released allocation
	// return ErrConflict without any change.
	// A record may reference a stored record's BoundKey only when it is an import's single record and both are
	// standalone (Dataset is the record's ID, no CredentialIssuer) with equal normalized HolderPublic; two absent
	// HolderPublic values, as for JWK bindings, are equal. Any other reference returns issuance.ErrBoundKey.
	Add(ctx context.Context, records []credential.Record, grant GrantWrite, id issuance.ID) (uint64, error)
	// PutIssuanceEnd commits the first terminal decision and its record removals atomically.
	// On repeat, it returns the stored decision. A matching mode with pending key
	// cleanup succeeds; otherwise it returns the decision with issuance.ErrTransition.
	// The same write aborts the issuance's Pending allocations (IssuanceKeyOwner) and, for a
	// failure, those holding its candidate grant keys; each then awaits release.
	PutIssuanceEnd(ctx context.Context, request IssuanceEndRequest) (IssuanceEnd, error)
	// LookupIssuanceEnd returns a coherent terminal decision and its pending key work.
	LookupIssuanceEnd(ctx context.Context, id issuance.ID) (IssuanceEnd, bool, error)
	// AcknowledgeIssuanceKeyDeletions acknowledges only this decision's successfully deleted keys.
	AcknowledgeIssuanceKeyDeletions(ctx context.Context, keys IssuanceKeyDeletions) error
	// Put replaces a record, assigns Version and keeps AddedVersion, ignoring input versions.
	// Refusals are invalid record arguments, ErrNotFound, ErrConflict, then changed Dataset, BoundKey or normalized HolderPublic (including all JWK metadata and nullness).
	Put(ctx context.Context, r credential.Record, expect uint64) (uint64, error)
	// Delete deletes the record if AddedVersion matches and detaches the Dataset with its last record; an unreferenced grant retires its key atomically.
	// An absent record returns ErrNotFound as a naming exception; a different AddedVersion returns ErrConflict.
	Delete(ctx context.Context, id credential.ID, added uint64) error
	// RetireCredential deletes the named generation and queues its holder key if the last reference is removed.
	RetireCredential(ctx context.Context, id credential.ID, added uint64) error
	// ListPendingKeyDeletions lists unreferenced holder and grant keys awaiting idempotent deletion.
	ListPendingKeyDeletions(ctx context.Context) ([]string, error)
	// RetireUnallocatedKey queues for deletion, in one write, a key that no allocation records,
	// no record or grant references, and no terminal decision lists, even as acknowledged history;
	// ListPendingKeyDeletions then lists it, and Add and RecordAllocatedKeys refuse it until AcknowledgeKeyDeletion.
	// A key already queued that no terminal decision lists succeeds unchanged. Any other key
	// returns ErrConflict without any change.
	RetireUnallocatedKey(ctx context.Context, keyID string) error
	// AcknowledgeKeyDeletion acknowledges a successful key deletion; absent keys are already acknowledged.
	AcknowledgeKeyDeletion(ctx context.Context, id string) error
	// PutGrant replaces bytes only at the exact live version and complete membership.
	PutGrant(ctx context.Context, update GrantUpdate) (uint64, error)
	// LookupGrant returns the Dataset's grant and whether it exists.
	LookupGrant(ctx context.Context, d credential.DatasetID) (Grant, bool, error)
	// DeleteGrant removes the shared grant from every Dataset at the read version, retiring its last key reference atomically.
	DeleteGrant(ctx context.Context, d credential.DatasetID, expect uint64) error
	// BeginKeyAllocation records a Pending allocation without Keys, or returns the stored
	// allocation for an equal Owner and Spec. Another Owner or Spec returns ErrConflict.
	BeginKeyAllocation(ctx context.Context, a KeyAllocation) (KeyAllocation, error)
	// RecordAllocatedKeys records once the batch Allocate returned for a Pending allocation.
	// Another batch, or a key that another allocation, a stored reference or pending cleanup
	// holds, returns ErrConflict. An allocation already decided returns it with issuance.ErrTransition.
	RecordAllocatedKeys(ctx context.Context, id key.AllocationID, keys []string) (KeyAllocation, error)
	// AbortKeyAllocation records the owner's abort of a Pending allocation and succeeds again once
	// aborted. Another owner returns ErrConflict; an adopted one returns it with issuance.ErrTransition.
	AbortKeyAllocation(ctx context.Context, id key.AllocationID, owner string) (KeyAllocation, error)
	// LookupKeyAllocation returns the named allocation and whether it exists.
	LookupKeyAllocation(ctx context.Context, id key.AllocationID) (KeyAllocation, bool, error)
	// KeyAllocationOf returns the allocation whose recorded batch holds the key, and whether one does.
	KeyAllocationOf(ctx context.Context, keyID string) (KeyAllocation, bool, error)
	// ListKeyReleases lists the aborted allocations whose key.Allocator.Release is not yet acknowledged.
	ListKeyReleases(ctx context.Context) ([]key.AllocationID, error)
	// AcknowledgeKeyRelease records that Release of an aborted allocation succeeded, and succeeds
	// again once released. An absent allocation returns ErrNotFound; a Pending or Adopted one
	// returns it with issuance.ErrTransition.
	AcknowledgeKeyRelease(ctx context.Context, id key.AllocationID) (KeyAllocation, error)
	// KeyReferenced reports whether a record or grant references the key or its deletion is pending.
	KeyReferenced(ctx context.Context, keyID string) (bool, error)
}

// ValidateKeyAllocation checks an allocation's identity, Spec, state and recorded batch.
func ValidateKeyAllocation(a KeyAllocation) error {
	if err := ValidateID(string(a.ID)); err != nil {
		return fmt.Errorf("allocation ID: %w", err)
	}
	if err := ValidateID(a.Owner); err != nil {
		return fmt.Errorf("allocation owner: %w", err)
	}
	if err := a.Spec.Validate(); err != nil || !slices.Contains(key.Algorithms(), a.Spec.Algorithm) {
		return fmt.Errorf("%w: allocation Spec", credential.ErrMalformed)
	}
	switch a.State {
	case KeyAllocationPending, KeyAllocationAborted, KeyAllocationReleased:
	case KeyAllocationAdopted:
		if a.Keys == nil {
			return fmt.Errorf("%w: adopted allocation without keys", credential.ErrMalformed)
		}
	default:
		return fmt.Errorf("%w: allocation state %d", credential.ErrMalformed, a.State)
	}
	if a.Keys == nil {
		return nil
	}
	return ValidateAllocatedKeys(a.Spec, a.Keys)
}

// ValidateAllocatedKeys checks that keys are spec.Count distinct valid key IDs.
func ValidateAllocatedKeys(spec key.Spec, keys []string) error {
	if len(keys) != spec.Count {
		return fmt.Errorf("%w: allocation records %d keys, want %d", credential.ErrMalformed, len(keys), spec.Count)
	}
	sorted := slices.Sorted(slices.Values(keys))
	if len(slices.Compact(sorted)) != len(keys) {
		return fmt.Errorf("%w: allocation repeats a key", credential.ErrMalformed)
	}
	for _, id := range keys {
		if err := ValidateID(id); err != nil {
			return err
		}
	}
	return nil
}

// ValidateID requires 1 to 32768 bytes of UTF-8 in a repository identifier.
func ValidateID(id string) error {
	if len(id) == 0 || len(id) > 32768 || !utf8.ValidString(id) {
		return fmt.Errorf("%w: ID requires valid UTF-8 and 1..32768 bytes (got %d bytes)", credential.ErrMalformed, len(id))
	}
	return nil
}

// ValidateGrantWrite validates grant arguments before reading stored state.
func ValidateGrantWrite(records []credential.Record, grant GrantWrite) error {
	if grant.ReferenceOnly {
		if grant.Expect == 0 || grant.Value != nil || grant.JoinVersion != 0 {
			return fmt.Errorf("%w: invalid reference-only grant", credential.ErrMalformed)
		}
	} else if grant.Value == nil && (grant.Expect != 0 || grant.ID != "" || grant.KeyID != "" || grant.ClientInstanceKeyID != "" || grant.KeyFlow != "" || grant.JoinVersion != 0) {
		return fmt.Errorf("%w: grant metadata requires a value", credential.ErrMalformed)
	}
	if len(records) == 0 {
		return nil
	}
	if grant.KeyFlow != "" {
		if grant.KeyID == "" && grant.ClientInstanceKeyID == "" {
			return fmt.Errorf("%w: grant key flow without grant keys", credential.ErrMalformed)
		}
		if err := ValidateID(grant.KeyFlow); err != nil {
			return err
		}
	}
	for _, id := range [2]string{grant.KeyID, grant.ClientInstanceKeyID} {
		if id == "" {
			continue
		}
		if err := ValidateID(id); err != nil {
			return err
		}
	}
	if grant.Value != nil || grant.ReferenceOnly {
		if err := ValidateID(grant.ID); err != nil {
			return err
		}
	}
	for _, record := range records {
		if err := ValidateID(string(record.Dataset)); err != nil {
			return err
		}
	}
	return nil
}

// ValidateGrantUpdate validates the original CAS expectation before stored state is read.
func ValidateGrantUpdate(update GrantUpdate) error {
	if err := ValidateID(update.ID); err != nil {
		return err
	}
	for _, dataset := range update.ExpectDatasets {
		if err := ValidateID(string(dataset)); err != nil {
			return err
		}
	}
	if update.Expect == 0 || update.Value == nil || len(update.ExpectDatasets) == 0 || !slices.IsSorted(update.ExpectDatasets) || len(slices.Compact(slices.Clone(update.ExpectDatasets))) != len(update.ExpectDatasets) {
		return fmt.Errorf("wallet: grant update requires a version, value and canonical complete membership")
	}
	return nil
}

// ValidateIssuanceEnd validates a terminal row's immutable relationships and pending keys.
func ValidateIssuanceEnd(end IssuanceEnd) error {
	if strings.ContainsRune(string(end.ID), 0) {
		return fmt.Errorf("%w: terminal issuance ID contains NUL", credential.ErrSchema)
	}
	if err := ValidateID(string(end.ID)); err != nil {
		return fmt.Errorf("%w: terminal ID: %w", credential.ErrSchema, err)
	}
	if err := ValidateID(string(end.Dataset)); err != nil {
		return fmt.Errorf("%w: terminal Dataset: %w", credential.ErrSchema, err)
	}
	if end.ByUser != (end.Mode == issuance.EndModeFailByUser) {
		return fmt.Errorf("%w: terminal user refusal differs", credential.ErrSchema)
	}
	switch end.Mode {
	case issuance.EndModeReconcile, issuance.EndModeFail, issuance.EndModeFailByUser:
	default:
		return fmt.Errorf("%w: terminal mode", credential.ErrSchema)
	}
	switch end.State {
	case issuance.StateCompleted:
		if end.Mode != issuance.EndModeReconcile || len(end.CredentialIDs) == 0 || end.Failure != issuance.EndFailureNone {
			return fmt.Errorf("%w: completed terminal result", credential.ErrSchema)
		}
	case issuance.StateFailed:
		if len(end.CredentialIDs) != 0 {
			return fmt.Errorf("%w: failed terminal IDs", credential.ErrSchema)
		}
		switch end.Failure {
		case issuance.EndFailureMissingBatch, issuance.EndFailureDifferentRecord:
			if end.Mode != issuance.EndModeReconcile {
				return fmt.Errorf("%w: terminal failure mode", credential.ErrSchema)
			}
		case issuance.EndFailureObservedFailure:
		default:
			return fmt.Errorf("%w: terminal failure", credential.ErrSchema)
		}
	default:
		return fmt.Errorf("%w: nonterminal result", credential.ErrSchema)
	}
	seen := map[credential.ID]bool{}
	for _, id := range end.CredentialIDs {
		if err := ValidateID(string(id)); err != nil {
			return fmt.Errorf("%w: %w", credential.ErrSchema, err)
		}
		if seen[id] {
			return fmt.Errorf("%w: repeated terminal credential", credential.ErrSchema)
		}
		seen[id] = true
	}
	for _, ids := range [][]string{end.HolderKeys, end.GrantKeys} {
		if err := validateKeyIDs(ids); err != nil {
			return fmt.Errorf("%w: %w", credential.ErrSchema, err)
		}
	}
	return nil
}

func validateKeyIDs(ids []string) error {
	if !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != len(ids) {
		return fmt.Errorf("wallet: keys must be canonical and distinct")
	}
	for _, id := range ids {
		if err := ValidateID(id); err != nil {
			return err
		}
	}
	return nil
}

// ValidatePendingIssuanceEnds checks a listing of terminal decisions with key
// work: distinct issuance IDs of 1..32768 bytes of valid UTF-8 without NUL,
// strictly ascending in byte order. Its error carries no class; each caller
// states whose fault the listing is.
func ValidatePendingIssuanceEnds(ids []issuance.ID) error {
	for n, id := range ids {
		if ValidateID(string(id)) != nil || strings.ContainsRune(string(id), 0) {
			return errors.New("invalid pending issuance ID")
		}
		if n > 0 && ids[n-1] >= id {
			return errors.New("pending issuance IDs are not strictly ascending")
		}
	}
	return nil
}

// ValidateIssuanceKeyDeletions validates a canonical acknowledgment before storage access.
func ValidateIssuanceKeyDeletions(keys IssuanceKeyDeletions) error {
	if err := ValidateID(string(keys.ID)); err != nil {
		return err
	}
	if err := validateKeyIDs(keys.HolderKeys); err != nil {
		return err
	}
	return validateKeyIDs(keys.GrantKeys)
}

// The target types below describe an admitted Flow's ordered request
// targets and the progress of the child that owns each occurrence. They are
// candidates with the admission port: the Repository compares them exactly
// and interprets none of the protocol fields.

// SelectorKind says how the outbound request names its target.
type SelectorKind uint8

const (
	// SelectorIdentifier names a credential identifier.
	SelectorIdentifier SelectorKind = iota + 1
	// SelectorConfiguration names only the configuration; Selector repeats it.
	SelectorConfiguration
)

// Target is one verified request target. The protocol adapter resolves and
// checks it; storage compares the fields exactly and interprets none of them.
type Target struct {
	Issuer        string
	Configuration string
	Kind          SelectorKind
	Selector      string
	Format        string
	// Types are the expected types or docType, as the child's Record holds them.
	Types []string
	// PolicyDigest is the digest of the Wallet's issuance policy for the child.
	PolicyDigest string
}

// TargetPhase is where the current child of an occurrence stands.
type TargetPhase uint8

const (
	// TargetReserved binds the child; no send is in flight.
	TargetReserved TargetPhase = iota + 1
	// TargetDispatched fences a send whose outcome is unknown.
	TargetDispatched
	// TargetDeferred holds the issuer's transaction for a later poll.
	TargetDeferred
	// TargetReceived binds an authenticated response; only its Add may follow.
	TargetReceived
	// TargetEnded records the child's durable End; the position moved past it.
	TargetEnded
)

// TargetOperation is the kind of send a dispatch claims.
type TargetOperation uint8

const (
	OperationRequest TargetOperation = iota + 1
	OperationPoll
)

// TargetSlot is one occurrence: its child's starting Record and progress.
// The position of a slot in TargetProgress.Slots is its occurrence.
type TargetSlot struct {
	// Child is the starting Record reserved for the occurrence; it never changes.
	Child issuance.Record
	Phase TargetPhase
	// Attempt counts the claims committed for the child; zero before the
	// first. A claim names the attempt it observed and an answer the attempt
	// it answers, so an old observation or answer matches nothing current.
	Attempt uint64
	// Dispatch is the caller's ID for the current attempt. It stays after its
	// outcome, so a replay matches and the next claim cannot reuse it.
	Dispatch string
	// Answer is the kind of the answer recorded for the current attempt, zero
	// until one is. A replay must repeat this answer, not only its next phase.
	Answer      OutcomeKind
	Operation   TargetOperation
	Transaction string    // while deferred, and while its poll is dispatched
	NotBefore   time.Time // the next poll attempt while deferred
	// Response is the received outcome's [ReceivedResponse] digest; it stays
	// after the End.
	Response [sha256.Size]byte
	// Outcome is the child's End state once ended: completed or failed.
	Outcome issuance.State
}

// TargetProgress is an admission's pinned plan and the slots reserved so far.
// Ended slots form a prefix; at most the last slot is not ended.
type TargetProgress struct {
	// FlowID records the candidate caller that first reserved this plan.
	FlowID string
	Plan   []Target
	Slots  []TargetSlot
}

// Position is the occurrence the Flow is at: the number of ended slots. It
// equals len(Plan) once every target ended.
func (p TargetProgress) Position() int {
	for i, slot := range p.Slots {
		if slot.Phase != TargetEnded {
			return i
		}
	}
	return len(p.Slots)
}

// TargetEntry is the Flow operation that asks.
type TargetEntry uint8

const (
	// EntryRequest is a normal credential request call.
	EntryRequest TargetEntry = iota + 1
	// EntryDeferred is a deferred credential call.
	EntryDeferred
)

// TargetAt names an occurrence and the child the caller holds for it.
type TargetAt struct {
	Position int
	Child    issuance.ID
}

// TargetRequest requests a reservation or its current decision. Plan is nil when the caller has no
// verified plan; Observed is the host's last saved position, its Child empty
// when the host saw no child there; Candidate is the starting Record the
// caller proposes if the occurrence has no child yet.
type TargetRequest struct {
	// FlowID is the authenticated caller’s Flow observation on candidate entries.
	FlowID    string
	Ref       issuance.AdmissionRef
	Entry     TargetEntry
	Plan      []Target
	Observed  TargetAt
	Candidate *issuance.Record
}

// TargetAction is what the caller may do next for the current child.
type TargetAction uint8

const (
	ActionNone TargetAction = iota
	// ActionRequest sends the credential request for the child.
	ActionRequest
	// ActionPoll polls the deferred transaction.
	ActionPoll
	// ActionReceive adds the batch of the received response.
	ActionReceive
	// ActionSettle decides the child's End; its Add committed.
	ActionSettle
	// ActionAdvance moves past the child; its End is durable.
	ActionAdvance
)

// TargetDisposition says whether the call may act, ends, or holds.
type TargetDisposition uint8

const (
	TargetContinue TargetDisposition = iota + 1
	// TargetFinish ends this call without an effect.
	TargetFinish
	// TargetHold keeps every hold: the evidence to act is missing.
	TargetHold
)

// TargetReason explains a finish or hold.
type TargetReason uint8

const (
	ReasonNone TargetReason = iota
	ReasonNoPlan
	ReasonNoCandidate
	ReasonExpired
	ReasonDispatchUnknown
	ReasonReceiptMissing
	ReasonEndMissing
	ReasonDeferred
	ReasonNothingToPoll
	ReasonPlanDone
	// ReasonSuperseded finishes a deferred call whose observed occurrence
	// already advanced; the successor belongs to its own call.
	ReasonSuperseded
)

// TargetDecision is one immutable answer: the plan, the confirmed position,
// the current child and its progress, the facts a successor joins with, and
// the disposition. The caller owns every value in it.
type TargetDecision struct {
	Ref    issuance.AdmissionRef
	Kind   AdmissionKind
	Status AdmissionStatus
	// GrantID and GrantVersion are the admission's grant: the reserved one, or
	// the refresh grant and the version it captured.
	GrantID      string
	GrantVersion uint64
	// RefreshVersion is the version the refresh receipt assigned, zero before it.
	RefreshVersion uint64
	Plan           []Target
	Position       int
	// Superseded reports that the host's observation is behind Position.
	Superseded bool
	// Slot is the current occurrence's child and progress, nil when unreserved.
	Slot *TargetSlot
	// Join is the latest ended predecessor's receipt that associated the grant.
	Join *AddReceipt
	// Receipt is the attributed Add for ActionSettle or the original Add for ActionAdvance.
	Receipt *AddReceipt
	// End is the already durable decision for ActionAdvance.
	End         *IssuanceEnd
	Action      TargetAction
	Disposition TargetDisposition
	Reason      TargetReason
}

// ClaimOutcome is the one answer that permits a send. A resolution's Request
// or Poll action only names the candidate; only a fresh ClaimGranted permits
// the send, once. No other outcome permits a send.
type ClaimOutcome uint8

const (
	// ClaimGranted committed a new claim; its send may go out once.
	ClaimGranted ClaimOutcome = iota + 1
	// ClaimReplayed confirms the same claim was committed before the deadline.
	// It changes no dispatch fact and permits no further send: whether the
	// granted send went out is reconciled from its outcome.
	ClaimReplayed
	// ClaimExpired permits no send: the admission is expired. A claim already
	// committed stays as it was, and the reply carries no permission.
	ClaimExpired
	// ClaimEarly permits no send: the deferred poll's next attempt is later
	// than the effective time. Nothing about the dispatch is written.
	ClaimEarly
)

// OutcomeKind is what an authenticated issuer answer proved.
type OutcomeKind uint8

const (
	// OutcomeDeferred carries the transaction and its next attempt.
	OutcomeDeferred OutcomeKind = iota + 1
	// OutcomeReceived carries the [ReceivedResponse] digest of the batch.
	OutcomeReceived
	// OutcomeRetry is a verified challenge: the same child may claim again,
	// a request from its reservation and a poll from its deferral.
	OutcomeRetry
)

// TargetOutcome is the evidence of one dispatch's answer.
type TargetOutcome struct {
	Kind        OutcomeKind
	Transaction string
	NotBefore   time.Time
	Response    [sha256.Size]byte
}

// ReceivedResponse is the normalized identity of an authenticated credential
// response that holds a batch. The admission, occurrence, child, attempt and
// dispatch are the slot's durable facts; Credentials are the content IDs of
// the raw credentials in response order. It leaves out the target, which the
// pinned plan fixes at the occurrence, the Dataset and grant, which the
// admission's ownership checks decide, and verification metadata, which a
// retry may recompute.
type ReceivedResponse struct {
	Admission   issuance.AdmissionRef
	Position    int
	Child       issuance.ID
	Attempt     uint64
	Dispatch    string
	Credentials []credential.ID
}

// receivedResponseV1 names the digest's input layout; a new layout takes a new tag.
const receivedResponseV1 = "vcknots/wallet/received-response/v1"

// Digest is the value a received outcome records. Its input is the version
// tag, then each field in declaration order, strings and the credential list
// prefixed with their big-endian uint64 length and integers as big-endian
// uint64.
func (r ReceivedResponse) Digest() [sha256.Size]byte {
	h := sha256.New()
	var n [8]byte
	number := func(v uint64) {
		binary.BigEndian.PutUint64(n[:], v)
		h.Write(n[:])
	}
	text := func(s string) {
		number(uint64(len(s)))
		h.Write([]byte(s))
	}
	text(receivedResponseV1)
	text(r.Admission.Namespace)
	text(r.Admission.ID)
	number(uint64(r.Position))
	text(string(r.Child))
	number(r.Attempt)
	text(r.Dispatch)
	number(uint64(len(r.Credentials)))
	for _, id := range r.Credentials {
		text(string(id))
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}
