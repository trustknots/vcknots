package repository

import (
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// A child reserved for a target ends only under the admission that reserved
// it, and only while that admission is active; a stored End replays.
func TestPutIssuanceEndAdmittedOwnsTargetChildren(t *testing.T) {
	a, s, admission := admitted(t)
	ref := admission.Ref
	plan := []Target{identifierTarget(t, "one")}
	candidate := starting(t, "child-1", plan[0])
	a, _ = mustResolve(t, a, s, resolveQuery(ref, plan, &candidate), epoch)
	a, s, other := mustAllocate(t, a, s, initial(2, epoch.Add(hour)), epoch)
	request := storage.IssuanceEndRequest{Record: candidate, Mode: issuance.EndModeFail, HasCause: true}

	if _, _, change, err := PutIssuanceEndAdmitted(a, s, other.Admission.Ref, request, at(epoch)); !errors.Is(err, storage.ErrConflict) || change.Store != nil || !change.Admission.Empty() {
		t.Fatalf("End under another admission = %+v, %v", change, err)
	}
	if _, _, _, err := PutIssuanceEndAdmitted(a, s, ref, request, at(admission.Deadline)); err != nil {
		t.Fatalf("End at the deadline = %v", err)
	}
	outcome, end, change, err := PutIssuanceEndAdmitted(a, s, ref, request, at(admission.Deadline))
	if err != nil || outcome != EndExpired || change.Store != nil || len(change.Admission.Admissions) != 1 {
		t.Fatalf("End at the deadline = %d, %+v, %+v, %v", outcome, end, change, err)
	}
	outcome, end, change, err = PutIssuanceEndAdmitted(a, s, ref, request, at(epoch))
	if err != nil || outcome != EndDecided || !end.NewDecision || end.State != issuance.StateFailed || change.Store == nil {
		t.Fatalf("End while active = %d, %+v, %v", outcome, end, err)
	}
	a, s = apply(a, s, change)
	if err := ValidateAdmissionState(a, s); err != nil {
		t.Fatalf("state after End = %v", err)
	}
	// The stored End answers with no clock sample, under PutIssuanceEnd's
	// rule that a finished decision refuses another call.
	replayed, end, _, err := PutIssuanceEndAdmitted(a, s, ref, request, Txn{Generation: 1})
	if !errors.Is(err, issuance.ErrTransition) || replayed != EndDecided || end.NewDecision || end.State != issuance.StateFailed {
		t.Fatalf("End replay = %d, %+v, %v", replayed, end, err)
	}
	if _, _, _, err := PutIssuanceEndAdmitted(a, s, ref, request, Txn{}); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("stale writer = %v", err)
	}
}
