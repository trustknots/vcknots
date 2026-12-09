package issuance

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
)

// EndMode selects one terminal command.
type EndMode string

const (
	EndModeReconcile  EndMode = "reconcile"
	EndModeFail       EndMode = "fail"
	EndModeFailByUser EndMode = "fail_by_user"
)

// EndFailure classifies a persisted failure without retaining its original cause.
type EndFailure string

const (
	EndFailureNone            EndFailure = "none"
	EndFailureMissingBatch    EndFailure = "missing_batch"
	EndFailureDifferentRecord EndFailure = "different_record"
	EndFailureObservedFailure EndFailure = "observed_failure"
)

// EndDecision contains a terminal projection and the removals its snapshot permits.
type EndDecision struct {
	Record        Record
	Dataset       credential.DatasetID
	CredentialIDs []credential.ID
	Failure       EndFailure
	Remove        []credential.Record
	HolderKeys    []string
}

// ValidateEnd validates a saved terminal command before repository arbitration.
func ValidateEnd(record Record, mode EndMode, hasCause bool) error {
	if _, err := Restore(record); err != nil {
		return err
	}
	switch mode {
	case EndModeReconcile:
	case EndModeFail, EndModeFailByUser:
		if !hasCause {
			return fmt.Errorf("issuance: failure requires a cause")
		}
	default:
		return fmt.Errorf("%w: unknown end mode %q", ErrMalformed, mode)
	}
	return nil
}

// AcceptEnd computes a terminal decision from the complete stored snapshot.
// Reconciliation retains records. Explicit failure also identifies matching
// batch records to remove. HolderKeys excludes keys used by surviving records.
func AcceptEnd(record Record, records []credential.Record, mode EndMode, hasCause bool) (EndDecision, error) {
	if err := ValidateEnd(record, mode, hasCause); err != nil {
		return EndDecision{}, err
	}
	next, err := Restore(record)
	if err != nil {
		return EndDecision{}, err
	}
	decision := EndDecision{Dataset: next.Dataset(record.CredentialIdentifier), Failure: EndFailureNone}
	stored := make(map[credential.ID]credential.Record, len(records))
	used := make(map[string]bool, len(records))
	for _, r := range records {
		sum := sha256.Sum256(r.Raw)
		stored[credential.ID(base64.RawURLEncoding.EncodeToString(sum[:]))] = r
	}
	all := len(record.Issued) > 0
	if hasCause {
		decision.Failure = EndFailureObservedFailure
	}
	removed := make(map[credential.ID]bool)
	for _, issued := range record.Issued {
		r, ok := stored[issued.ID]
		matches := ok && r.Dataset == decision.Dataset && r.BoundKey == issued.BoundKey && r.PolicyDigest == issued.PolicyDigest
		all = all && matches
		if mode != EndModeReconcile && matches {
			decision.Remove = append(decision.Remove, r)
			removed[issued.ID] = true
		}
		if mode == EndModeReconcile && !hasCause && !matches && decision.Failure == EndFailureNone {
			decision.Failure = EndFailureMissingBatch
			if ok {
				decision.Failure = EndFailureDifferentRecord
			}
		}
	}
	for id, r := range stored {
		if !removed[id] {
			used[r.BoundKey] = true
		}
	}
	var refs []string
	if mode == EndModeReconcile && (all || len(record.Issued) == 0 && !hasCause) {
		completed, keys, err := next.Complete()
		if err != nil {
			return EndDecision{}, err
		}
		decision.CredentialIDs, decision.Failure = completed.CredentialIDs, EndFailureNone
		for _, k := range keys {
			refs = append(refs, k.ID)
		}
	} else {
		cause := errors.New("recorded issuance failure")
		keys := next.BoundKeys()
		if mode == EndModeFailByUser {
			_, _, err = next.FailByUser(cause)
		} else {
			_, _, err = next.Fail(cause)
		}
		if err != nil {
			return EndDecision{}, err
		}
		if decision.Failure == EndFailureNone {
			decision.Failure = EndFailureObservedFailure
		}
		for _, k := range keys {
			refs = append(refs, k.ID)
		}
	}
	for _, id := range refs {
		if !used[id] {
			decision.HolderKeys = append(decision.HolderKeys, id)
		}
	}
	slices.Sort(decision.HolderKeys)
	decision.Record = next.Record()
	return decision, nil
}
