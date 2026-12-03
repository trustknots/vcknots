// Package storage defines the Wallet's atomic persistence contract.
package storage

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
)

var (
	ErrNotFound = errors.New("wallet: not found")
	ErrConflict = errors.New("wallet: version conflict")
)

// Grant is one token response shared by its Datasets, with opaque bytes and a store-assigned version.
type Grant struct {
	ID       string
	KeyID    string
	Datasets []credential.DatasetID
	Value    []byte
	Version  uint64
}

// GrantWrite creates, joins or references a shared grant without rotating its value.
// A stale join stores credentials without a grant association.
type GrantWrite struct {
	ID            string
	KeyID         string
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

// IssuanceEndRequest requests one authoritative terminal decision.
type IssuanceEndRequest struct {
	Record   issuance.Record
	Mode     issuance.EndMode
	HasCause bool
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

// IssuanceKeys acknowledges successfully deleted terminal keys.
type IssuanceKeys struct {
	ID         issuance.ID
	HolderKeys []string
	GrantKeys  []string
}

// Repository atomically stores records and shared grants with store-wide versions that never repeat.
// Records use base64url(sha256(Raw)); refusals change nothing, other errors leave a whole-or-nothing outcome,
// and writes refuse corrupt state or records that change under Restore normalization.
type Repository interface {
	// ReserveKeyCleanup admits one cleanup owner for this key in the repository.
	// A busy key returns ErrConflict. Release only after the key operation and
	// its acknowledgement return.
	ReserveKeyCleanup(ctx context.Context, id string) (release func(), err error)
	// Get returns the named record, or ErrNotFound.
	Get(ctx context.Context, id credential.ID) (credential.Record, error)
	// List returns every stored record.
	List(ctx context.Context) ([]credential.Record, error)
	// Add atomically admits one Dataset's batch and returns its shared grant version, or zero without an association.
	// Empty id denotes import; a nonempty id checks the terminal fence, including for an empty batch.
	Add(ctx context.Context, records []credential.Record, grant GrantWrite, id issuance.ID) (uint64, error)
	// PutIssuanceEnd commits the first terminal decision and its record removals atomically.
	// On repeat, it returns the stored decision. A matching mode with pending key
	// cleanup succeeds; otherwise it returns the decision with issuance.ErrTransition.
	PutIssuanceEnd(ctx context.Context, request IssuanceEndRequest) (IssuanceEnd, error)
	// LookupIssuanceEnd returns a coherent terminal decision and its pending key work.
	LookupIssuanceEnd(ctx context.Context, id issuance.ID) (IssuanceEnd, bool, error)
	// DeleteIssuanceKeys acknowledges only this decision's successfully deleted keys.
	DeleteIssuanceKeys(ctx context.Context, keys IssuanceKeys) error
	// Put replaces a record, assigns Version and keeps AddedVersion, ignoring input versions.
	// Refusals are invalid record arguments, ErrNotFound, ErrConflict, then changed Dataset, BoundKey or normalized HolderPublic (including all JWK metadata and nullness).
	Put(ctx context.Context, r credential.Record, expect uint64) (uint64, error)
	// Delete deletes the record if AddedVersion matches and detaches the Dataset with its last record; an unreferenced grant retires its key atomically.
	// An absent record returns ErrNotFound as a naming exception; a different AddedVersion returns ErrConflict.
	Delete(ctx context.Context, id credential.ID, added uint64) error
	// RetireCredential deletes the named generation and queues its holder key if the last reference is removed.
	RetireCredential(ctx context.Context, id credential.ID, added uint64) error
	// ListGrantKeys lists unreferenced holder and grant keys awaiting idempotent deletion.
	ListGrantKeys(ctx context.Context) ([]string, error)
	// DeleteGrantKey acknowledges a successful key deletion; absent keys are already acknowledged.
	DeleteGrantKey(ctx context.Context, id string) error
	// PutGrant replaces bytes only at the exact live version and complete membership.
	PutGrant(ctx context.Context, update GrantUpdate) (uint64, error)
	// LookupGrant returns the Dataset's grant and whether it exists.
	LookupGrant(ctx context.Context, d credential.DatasetID) (Grant, bool, error)
	// DeleteGrant removes the shared grant from every Dataset at the read version, retiring its last key reference atomically.
	DeleteGrant(ctx context.Context, d credential.DatasetID, expect uint64) error
}

// ValidateGrantKey validates a Dataset, grant or key ID as 1..32768 UTF-8 bytes, returning credential.ErrMalformed on refusal.
func ValidateGrantKey(id string) error {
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
	} else if grant.Value == nil && (grant.Expect != 0 || grant.ID != "" || grant.KeyID != "" || grant.JoinVersion != 0) {
		return fmt.Errorf("%w: grant metadata requires a value", credential.ErrMalformed)
	}
	if len(records) == 0 {
		return nil
	}
	if grant.KeyID != "" {
		if err := ValidateGrantKey(grant.KeyID); err != nil {
			return err
		}
	}
	if grant.Value != nil || grant.ReferenceOnly {
		if err := ValidateGrantKey(grant.ID); err != nil {
			return err
		}
	}
	for _, record := range records {
		if err := ValidateGrantKey(string(record.Dataset)); err != nil {
			return err
		}
	}
	return nil
}

// ValidateGrantUpdate validates the original CAS expectation before stored state is read.
func ValidateGrantUpdate(update GrantUpdate) error {
	if err := ValidateGrantKey(update.ID); err != nil {
		return err
	}
	for _, dataset := range update.ExpectDatasets {
		if err := ValidateGrantKey(string(dataset)); err != nil {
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
	if err := ValidateGrantKey(string(end.ID)); err != nil {
		return fmt.Errorf("%w: terminal ID: %w", credential.ErrSchema, err)
	}
	if err := ValidateGrantKey(string(end.Dataset)); err != nil {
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
		if err := ValidateGrantKey(string(id)); err != nil {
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
		if err := ValidateGrantKey(id); err != nil {
			return err
		}
	}
	return nil
}

// ValidateIssuanceKeys validates a canonical acknowledgment before storage access.
func ValidateIssuanceKeys(keys IssuanceKeys) error {
	if err := ValidateGrantKey(string(keys.ID)); err != nil {
		return err
	}
	if err := validateKeyIDs(keys.HolderKeys); err != nil {
		return err
	}
	return validateKeyIDs(keys.GrantKeys)
}
