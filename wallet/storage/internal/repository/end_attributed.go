package repository

import (
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// SettleAttributedSuccess is the isolated candidate for a first End after
// the deadline. No adapter or Wallet route calls it: adopting it as a public
// result is an owner decision. It records only a success the admission's own
// Add receipt attributes to this issuance in order. Only a cause-free
// reconcile qualifies, and a reconcile removes no record and changes no
// grant; it may still settle the issuance's key allocation, which is the
// cleanup of keys the admission already authorized. Every other case holds:
// it returns EndExpired and writes no End; its change only commits a first
// expiry, as any timed decision does.
func SettleAttributedSuccess(a AdmissionState, s State, ref issuance.AdmissionRef, request storage.IssuanceEndRequest, txn Txn) (EndOutcome, storage.IssuanceEnd, AdmittedChange, error) {
	if err := ref.Validate(); err != nil {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, err
	}
	if err := request.Validate(); err != nil {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, err
	}
	if request.Mode != issuance.EndModeReconcile || request.HasCause || len(request.CandidateGrantKeys) > 0 {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, fmt.Errorf("%w: only a cause-free reconcile can settle after the deadline", issuance.ErrTransition)
	}
	effective, err := open(a, s, txn)
	if err != nil {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, err
	}
	row, err := held(a, ref)
	if err != nil {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, err
	}
	id := request.Record.ID
	if owner, _, bound := TargetOwner(a, id); bound && owner != ref {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, storage.ErrConflict
	}
	if _, ended := s.Ends[id]; ended {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, fmt.Errorf("%w: a stored End replays through the admitted End", issuance.ErrTransition)
	}
	decision, observed := observe(a, row, effective)
	if decision.result.Status != storage.AdmissionExpired {
		return 0, storage.IssuanceEnd{}, AdmittedChange{}, fmt.Errorf("%w: an active admission ends through the admitted End", issuance.ErrTransition)
	}
	hold := AdmittedChange{Admission: observed}
	receipt := row.Adds[id]
	issued := make([]string, len(request.Record.Issued))
	for n, credential := range request.Record.Issued {
		issued[n] = string(credential.ID)
	}
	attributed := make([]string, len(receipt.Credentials))
	for n, credential := range receipt.Credentials {
		attributed[n] = string(credential)
	}
	if len(issued) == 0 || !slices.Equal(issued, attributed) {
		return EndExpired, storage.IssuanceEnd{}, hold, nil
	}
	change, end, err := PutIssuanceEnd(s, request)
	if err != nil || end.State != issuance.StateCompleted || end.Dataset != receipt.Dataset {
		return EndExpired, storage.IssuanceEnd{}, hold, nil
	}
	return EndDecided, end, AdmittedChange{Store: &change, Admission: observed}, nil
}
