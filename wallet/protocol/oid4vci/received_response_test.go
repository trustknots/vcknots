package oid4vci

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// lostAnswer intercepts the first received answer: it commits that answer,
// or the one rewrite gives, when commit is set, and loses the reply unless
// replied is set.
type lostAnswer struct {
	wallet.AdmissionRepository
	commit, replied bool
	rewrite         func(wallet.TargetOutcome) wallet.TargetOutcome
	lost            bool
}

func (r *lostAnswer) RecordTargetOutcome(ctx context.Context, ref issuance.AdmissionRef, at wallet.TargetAt, attempt uint64, dispatch string, outcome wallet.TargetOutcome) (wallet.TargetSlot, error) {
	if outcome.Kind != wallet.OutcomeReceived || r.lost {
		return r.AdmissionRepository.RecordTargetOutcome(ctx, ref, at, attempt, dispatch, outcome)
	}
	r.lost = true
	if r.rewrite != nil {
		outcome = r.rewrite(outcome)
	}
	if !r.commit {
		return wallet.TargetSlot{}, wallet.ErrUnavailable
	}
	slot, err := r.AdmissionRepository.RecordTargetOutcome(ctx, ref, at, attempt, dispatch, outcome)
	if err != nil || r.replied {
		return slot, err
	}
	return wallet.TargetSlot{}, wallet.ErrUnavailable
}

// A Flow keeps the normalized batch while the answer that binds it is
// unknown. After a restore, only the Repository's own received answer for
// the same attempt and batch lets that batch's Add follow; the checkpoint
// alone never records the first one, and nothing is sent again.
func TestRestoredBatchFollowsTheStoredAnswer(t *testing.T) {
	transport := func(outcome wallet.TargetOutcome) wallet.TargetOutcome {
		outcome.Response = sha256.Sum256([]byte("credential response body"))
		return outcome
	}
	for _, c := range []struct {
		name            string
		commit, replied bool
		rewrite         func(wallet.TargetOutcome) wallet.TargetOutcome
		// added is whether the restored Flow stores the batch.
		added bool
		want  error
		phase wallet.TargetPhase
	}{
		{name: "answer recorded", commit: true, added: true, phase: wallet.TargetEnded},
		// The answer is confirmed and the Add's reply lost before it wrote:
		// the restored Flow verifies again at a later time, and the new
		// verification metadata still match the recorded response.
		{name: "add lost", commit: true, replied: true, added: true, phase: wallet.TargetEnded},
		{name: "answer not recorded", want: ErrState, phase: wallet.TargetDispatched},
		{name: "transport hash recorded", commit: true, rewrite: transport, want: wallet.ErrConflict, phase: wallet.TargetReceived},
		// A Flow saved before the normalized identity: its answer was the
		// transport hash and confirmed, and its Add's reply was lost.
		{name: "transport hash confirmed", commit: true, replied: true, rewrite: transport, want: wallet.ErrConflict, phase: wallet.TargetReceived},
	} {
		t.Run(c.name, func(t *testing.T) {
			var lossy *lostAnswer
			x := newAdmittedFixture(t, func(x *admittedFixture) {
				repo, ok := x.repo.(wallet.AdmissionRepository)
				if !ok {
					t.Fatal("mem does not decide admissions")
				}
				var add wallet.AdmissionRepository = repo
				if c.replied {
					add = &failingAdd{AdmissionRepository: repo, armed: true}
				}
				lossy = &lostAnswer{AdmissionRepository: add, commit: c.commit, replied: c.replied, rewrite: c.rewrite}
				x.walletOptions.Repository = lossy
			})
			x.repo = lossy.AdmissionRepository
			if lost, ok := x.repo.(*failingAdd); ok {
				x.repo = lost.AdmissionRepository
			}
			f := x.authorizedAdmitted()
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || f.pendingBatch == nil || (f.targetDispatch == "") != c.replied {
				t.Fatalf("lost reply = %v, pending %v, dispatch %q", err, f.pendingBatch, f.targetDispatch)
			}
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			verified := x.walletOptions.Now()
			later := verified.Add(time.Second)
			x.walletOptions.Now = func() time.Time { return later }
			restored, err := x.restore(x.receiver(x.repo), raw)
			if err != nil {
				t.Fatal(err)
			}
			child, sent, stored := restored.issuance.ID(), x.credentialCalls, x.stored()
			err = restored.RequestCredentials(t.Context())
			if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("resume = %v, want %v", err, c.want)
			}
			if c.want != nil {
				if again := restored.RequestCredentials(t.Context()); !errors.Is(again, c.want) {
					t.Fatalf("second resume = %v, want %v", again, c.want)
				}
			}
			if x.credentialCalls != sent {
				t.Fatalf("resume sent %d credential requests", x.credentialCalls-sent)
			}
			_, receipt, err := x.wallet.Issuances().LookupAddReceipt(t.Context(), x.admission.Ref, child)
			if err != nil || receipt != c.added || (x.stored() > stored) != c.added {
				t.Fatalf("receipt %t, records %d -> %d, %v; want added %t", receipt, stored, x.stored(), err, c.added)
			}
			if _, ended, err := x.repo.LookupIssuanceEnd(t.Context(), child); err != nil || ended != c.added {
				t.Fatalf("End %t, %v; want %t", ended, err, c.added)
			}
			for _, issued := range restored.issuance.Record().Issued {
				if !c.added {
					break
				}
				record, err := x.repo.Get(t.Context(), issued.ID)
				if err != nil || !record.Verification.At.Equal(later) {
					t.Fatalf("stored record verified at %v, %v; want the resumed verification at %v", record.Verification.At, err, later)
				}
			}
			resolution, err := x.wallet.Issuances().ReserveTarget(t.Context(), wallet.TargetRequest{Ref: x.admission.Ref, FlowID: f.id, Entry: wallet.EntryRequest})
			if err != nil {
				t.Fatal(err)
			}
			phase := wallet.TargetEnded
			if resolution.Slot != nil {
				phase = resolution.Slot.Phase
			}
			if phase != c.phase {
				t.Fatalf("slot %+v; want phase %d", resolution.Slot, c.phase)
			}
		})
	}
}

// The answer a Flow records is the normalized identity of the batch it
// keeps, so a stored answer checks the batch, not the transport bytes.
func TestReceivedAnswerIsTheBatchIdentity(t *testing.T) {
	x := newAdmittedFixture(t)
	log := x.logTargets()
	f := x.authorizedAdmitted()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(log.answered) != 1 {
		t.Fatalf("answers %+v", log.answered)
	}
	slot := log.answered[0]
	response := storage.ReceivedResponse{Admission: x.admission.Ref, Child: f.issuance.ID(), Attempt: slot.Attempt, Dispatch: slot.Dispatch}
	for _, issued := range f.issuance.Record().Issued {
		response.Credentials = append(response.Credentials, issued.ID)
	}
	if slot.Response != response.Digest() {
		t.Fatalf("answer %x; batch identity %x", slot.Response, response.Digest())
	}
}

// A credential response the adapter cannot classify records no received
// answer: the stored attempt only ever binds a normalized batch.
func TestUnclassifiedResponseRecordsNoAnswer(t *testing.T) {
	x := newAdmittedFixture(t)
	log := x.logTargets()
	f := x.authorizedAdmitted()
	x.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/credential" {
			x.serve(w, r)
			return
		}
		x.credentialCalls++
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"credentials":[{"credential":"a"},{"credential":7}]}`)); err != nil {
			t.Error(err)
		}
	})
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, ErrMalformed) {
		t.Fatalf("unclassified response = %v", err)
	}
	for _, outcome := range log.outcomes {
		if outcome.Kind == wallet.OutcomeReceived {
			t.Fatalf("recorded %+v for an unclassified response", outcome)
		}
	}
	if _, ok, err := x.wallet.Issuances().LookupAddReceipt(t.Context(), x.admission.Ref, f.issuance.ID()); err != nil || ok {
		t.Fatalf("receipt %t, %v", ok, err)
	}
}
