package presentation_test

import (
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
)

func TestBeginSessionRevalidates(t *testing.T) {
	f := newPresentationFixture(t)
	id := f.put(t, "dataset", "credential", credential.ParsedCredential{KeyBinding: &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: f.ref.Public}}, time.Time{})
	req := presentationRequest("q")
	req.SessionTranscript = []byte{0x83, 0xf6, 0xf6, 0x01}
	req.Query.CredentialSets = []presentation.CredentialSetQuery{{Required: true, Options: [][]string{{"q"}}}}
	s := f.begin(t, req)
	for range 2 {
		if err := s.Select([]presentation.Selection{{QueryID: "q", CredentialID: id}}, []int{0}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
	snapshot := s.Snapshot()
	in := wallet.SessionInput{ID: s.ID(), Selections: snapshot.Selections, Choices: snapshot.Choices, SnapshotVersion: snapshot.Version, ApprovedVersion: snapshot.Version, ConsentDigest: snapshot.ConsentDigest}
	restored, err := f.w.Presentations().RestoreSession(t.Context(), req, in)
	if err != nil || restored.ID() != s.ID() || restored.State() != presentation.StateApproved {
		t.Fatalf("restored=%v err=%v", restored, err)
	}
	explicit := req
	explicit.ProofAudience = req.Audience()
	if got, err := f.w.Presentations().RestoreSession(t.Context(), explicit, in); err != nil || got.State() != presentation.StateApproved {
		t.Fatalf("same audience stated explicitly: %v, %v", got, err)
	}
	for _, change := range []func(*presentation.Request){
		func(r *presentation.Request) { r.Nonce = "another nonce" },
		func(r *presentation.Request) { r.Origin = "https://another-verifier.example" },
		func(r *presentation.Request) { r.ProofAudience = "another-proof-recipient" },
		func(r *presentation.Request) { r.SessionTranscript = []byte{0x83, 0xf6, 0xf6, 0x02} },
		func(r *presentation.Request) { r.IssuerAlgorithms = map[string][]string{"test": {"ES256"}} },
	} {
		other := req
		change(&other)
		if got, err := f.w.Presentations().RestoreSession(t.Context(), other, in); got != nil || !errors.Is(err, presentation.ErrStale) {
			t.Fatalf("different request restored consent: %v, %v", got, err)
		}
	}
	legacy := in
	legacy.ConsentDigest = ""
	if got, err := f.w.Presentations().RestoreSession(t.Context(), req, legacy); got != nil || !errors.Is(err, presentation.ErrStale) {
		t.Fatalf("unbound approval restored: %v, %v", got, err)
	}
	opts := f.options()
	opts.PresentationPolicy.AlwaysKeyBinding = true
	updated, err := wallet.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := updated.Presentations().RestoreSession(t.Context(), req, in); got != nil || !errors.Is(err, presentation.ErrStale) {
		t.Fatalf("changed proof requirement restored consent: %v, %v", got, err)
	}
	decision, err := restored.Decline(presentation.DeclineReasonDenied)
	if err != nil || decision.SessionID != s.ID() {
		t.Fatalf("restored event=%+v err=%v", decision, err)
	}
	in.ApprovedVersion--
	if _, err := f.w.Presentations().RestoreSession(t.Context(), req, in); !errors.Is(err, presentation.ErrStale) {
		t.Fatalf("old approval restored: %v", err)
	}
	in.ApprovedVersion = in.SnapshotVersion
	record, err := f.repo.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	record.Verification.Display = []credential.Display{{Name: "Different consent label"}}
	if _, err := f.repo.Put(t.Context(), record, record.Version); err != nil {
		t.Fatal(err)
	}
	if got, err := f.w.Presentations().RestoreSession(t.Context(), req, in); got != nil || !errors.Is(err, presentation.ErrStale) {
		t.Fatalf("changed display restored consent: %v, %v", got, err)
	}
	if err := f.repo.Delete(t.Context(), id, record.AddedVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := f.w.Presentations().RestoreSession(t.Context(), req, in); !errors.Is(err, presentation.ErrStale) || !errors.Is(err, presentation.ErrUnsatisfied) {
		t.Fatalf("missing credential restored: %v", err)
	}
}

func TestRestoreRejectsChangedRotationWinner(t *testing.T) {
	f := newPresentationFixture(t)
	id := f.put(t, "dataset", "unused", credential.ParsedCredential{}, time.Time{})
	f.put(t, "dataset", "already presented", credential.ParsedCredential{}, f.now.Add(-time.Hour))
	req := presentationRequest("q")
	s := f.begin(t, req)
	approvePresentation(t, s, []presentation.Selection{{QueryID: "q", CredentialID: id}})
	snapshot := s.Snapshot()
	in := wallet.SessionInput{ID: s.ID(), Selections: snapshot.Selections, SnapshotVersion: snapshot.Version, ApprovedVersion: snapshot.Version, ConsentDigest: snapshot.ConsentDigest}
	if restored, err := f.w.Presentations().RestoreSession(t.Context(), req, in); err != nil || restored.State() != presentation.StateApproved {
		t.Fatalf("unchanged winner: restored=%v, err=%v", restored, err)
	}
	if _, err := f.w.Presentations().CreateTokens(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	if restored, err := f.w.Presentations().RestoreSession(t.Context(), req, in); restored != nil || !errors.Is(err, presentation.ErrStale) || !errors.Is(err, presentation.ErrUnsatisfied) {
		t.Fatalf("changed winner: restored=%v, err=%v", restored, err)
	}
}
