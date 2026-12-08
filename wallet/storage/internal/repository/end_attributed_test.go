package repository

import (
	"errors"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// issuedRecord returns a started issuance record with the batch raws added,
// and the records an Add of that batch stores.
func issuedRecord(t *testing.T, id issuance.ID, raws ...string) (issuance.Record, []credential.Record) {
	t.Helper()
	is, err := issuance.Begin(id, "https://issuer.example", nil, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	started := is.Record()
	digest, err := started.Policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	records := make([]credential.Record, len(raws))
	for n, raw := range raws {
		records[n] = rec(raw, is.Dataset(""), "")
		records[n].PolicyDigest = digest
		started.Issued = append(started.Issued, issuance.IssuedCredential{ID: ID(records[n].Raw), PolicyDigest: digest})
	}
	if _, err := issuance.Restore(started); err != nil {
		t.Fatal(err)
	}
	return started, records
}

// The isolated success-only candidate settles after the deadline only a
// success the admission's own receipt attributes in order, and holds
// otherwise without an End.
func TestSettleAttributedSuccessCandidate(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	record, records := issuedRecord(t, "child-1", "one", "two")
	a, s, _ = mustAdd(t, a, s, ref, records, storage.GrantWrite{}, "child-1", epoch)
	expired := at(admission.Deadline)
	request := storage.IssuanceEndRequest{Record: record, Mode: issuance.EndModeReconcile}

	if _, _, _, err := SettleAttributedSuccess(a, s, ref, request, at(epoch)); !errors.Is(err, issuance.ErrTransition) {
		t.Fatalf("while active = %v; want the admitted End", err)
	}
	for name, r := range map[string]storage.IssuanceEndRequest{
		"fail":       {Record: record, Mode: issuance.EndModeFail, HasCause: true},
		"cause":      {Record: record, Mode: issuance.EndModeReconcile, HasCause: true},
		"grant keys": {Record: record, Mode: issuance.EndModeReconcile, CandidateGrantKeys: []string{"k"}},
	} {
		if _, _, _, err := SettleAttributedSuccess(a, s, ref, r, expired); !errors.Is(err, issuance.ErrTransition) {
			t.Errorf("%s after the deadline = %v", name, err)
		}
	}

	reordered := record
	reordered.Issued = slices.Clone(record.Issued)
	slices.Reverse(reordered.Issued)
	other, _ := issuedRecord(t, "child-2", "three")
	deleted := s
	deleted.Records = map[credential.ID]credential.Record{}
	for name, c := range map[string]struct {
		s       State
		request storage.IssuanceEndRequest
	}{
		"reordered batch": {s, storage.IssuanceEndRequest{Record: reordered, Mode: issuance.EndModeReconcile}},
		"no receipt":      {s, storage.IssuanceEndRequest{Record: other, Mode: issuance.EndModeReconcile}},
		"records deleted": {deleted, request},
	} {
		outcome, end, change, err := SettleAttributedSuccess(a, c.s, ref, c.request, expired)
		if err != nil || outcome != EndExpired || change.Store != nil || end.ID != "" {
			t.Errorf("%s = %d, %+v, %+v, %v; want a hold", name, outcome, end, change, err)
		}
	}

	outcome, end, change, err := SettleAttributedSuccess(a, s, ref, request, expired)
	if err != nil || outcome != EndDecided || !end.NewDecision || end.State != issuance.StateCompleted ||
		!slices.Equal(end.CredentialIDs, []credential.ID{ID([]byte("one")), ID([]byte("two"))}) || change.Store == nil {
		t.Fatalf("attributed success = %d, %+v, %v", outcome, end, err)
	}
	a, s = apply(a, s, change)
	if err := ValidateAdmissionState(a, s); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := SettleAttributedSuccess(a, s, ref, request, expired); !errors.Is(err, issuance.ErrTransition) {
		t.Fatalf("second settlement = %v; want replay through the admitted End", err)
	}
	if replay, end, _, err := PutIssuanceEndAdmitted(a, s, ref, request, expired); !errors.Is(err, issuance.ErrTransition) || replay != EndDecided || end.NewDecision {
		t.Fatalf("replay = %d, %+v, %v", replay, end, err)
	}
}
