package integration_test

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
	for _, change := range []func(*presentation.Request){
		func(r *presentation.Request) { r.Nonce = "another nonce" },
		func(r *presentation.Request) { r.Origin = "https://another-verifier.example" },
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
