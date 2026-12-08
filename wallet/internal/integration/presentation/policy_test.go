package presentation_test

import (
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
)

func TestPresentationExecutionPolicy(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		bound, oldBind, newBind bool
		requireByQuery          bool
		requireSignedRequest    bool
		wantStale               bool
	}{
		{name: "stricter verifier", bound: true, oldBind: true, requireSignedRequest: true, wantStale: true},
		{name: "stricter holder binding", bound: true, newBind: true, wantStale: true},
		{name: "equivalent policies", bound: true, oldBind: true, newBind: true},
		{name: "weaker holder policy keeps approved proof", bound: true, oldBind: true},
		{name: "stricter policy with already required proof", bound: true, newBind: true, requireByQuery: true},
		{name: "stricter policy with unbound credential", newBind: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newPresentationFixture(t)
			fields := credential.ParsedCredential{}
			if tc.bound {
				fields.KeyBinding = &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: f.ref.Public}
			}
			id := f.put(t, "dataset", "credential", fields, time.Time{})
			repo := &presentationRepository{Repository: f.repo}
			original := f.options()
			original.Repository = repo
			original.PresentationPolicy.AlwaysKeyBinding = tc.oldBind
			approver, err := wallet.New(original)
			if err != nil {
				t.Fatal(err)
			}
			current := original
			current.PresentationPolicy.AlwaysKeyBinding = tc.newBind
			current.PresentationPolicy.AllowUnsignedDCAPI = !tc.requireSignedRequest
			executor, err := wallet.New(current)
			if err != nil {
				t.Fatal(err)
			}

			req := presentationRequest("q")
			req.ProofAudience = "https://proof-recipient.example"
			req.Query.Credentials[0].RequireKeyBinding = tc.requireByQuery
			selections := []presentation.Selection{{QueryID: "q", CredentialID: id}}
			if tc.wantStale && !tc.requireSignedRequest {
				req.Query.Credentials = append(req.Query.Credentials, presentation.CredentialQuery{ID: "signed", Format: "test", RequireKeyBinding: true})
				selections = append([]presentation.Selection{{QueryID: "signed", CredentialID: id}}, selections...)
			}
			session, err := approver.Presentations().BeginSession(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			approvePresentation(t, session, selections)
			approved := session.Snapshot()
			wantProof := tc.oldBind || tc.requireByQuery
			if selected := approved.Selections[len(selections)-1]; selected.KeyBinding != wantProof {
				t.Fatalf("approved key binding = %v, want %v", selected.KeyBinding, wantProof)
			}
			saved := wallet.SessionInput{ID: session.ID(), Selections: approved.Selections, Choices: approved.Choices, SnapshotVersion: approved.Version, ApprovedVersion: approved.Version, ConsentDigest: approved.ConsentDigest}
			before, err := repo.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}

			presentations := executor.Presentations()
			restored, restoreErr := presentations.RestoreSession(ctx, req, saved)
			if tc.requireByQuery {
				legacy := saved
				legacy.Selections = selections
				if _, err := presentations.RestoreSession(ctx, req, legacy); err != nil {
					t.Fatalf("restore original Go selection inputs: %v", err)
				}
			}
			out, buildErr := presentations.CreateTokens(ctx, session)
			if tc.wantStale {
				for _, err := range []error{restoreErr, buildErr} {
					if !errors.Is(err, presentation.ErrStale) || tc.requireSignedRequest && !errors.Is(err, presentation.ErrUnauthenticated) {
						t.Errorf("policy refusal = %v", err)
					}
				}
				after, err := repo.Get(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				if restored != nil || out != nil || repo.puts != 0 || len(f.format.inputs) != 0 || len(f.format.signatures) != 0 ||
					after.Version != before.Version || !after.LastPresentationPreparedAt.Equal(before.LastPresentationPreparedAt) {
					t.Fatalf("refusal produced a session, tokens, format calls, signatures or writes: %v, %v, %d, %d, %d", restored, out, len(f.format.inputs), len(f.format.signatures), repo.puts)
				}
				return
			}
			if restoreErr != nil || buildErr != nil {
				t.Fatalf("restore: %v; build: %v", restoreErr, buildErr)
			}
			if restored.ID() != saved.ID || restored.Snapshot().ConsentDigest != saved.ConsentDigest ||
				restored.Request().Audience() != req.ProofAudience || restored.Snapshot().Selections[0].CredentialID != id {
				t.Fatal("restoration changed the approved session")
			}
			fromRestored, err := presentations.CreateTokens(ctx, restored)
			if err != nil {
				t.Fatal(err)
			}
			for _, result := range [][]presentation.Presentation{out, fromRestored} {
				if len(result) != 1 || result[0].CredentialID != id || result[0].KeyBound != wantProof || len(result[0].Token) == 0 {
					t.Fatalf("presentation = %+v, want token for %s with key binding %v", result, id, wantProof)
				}
			}
			for _, input := range f.format.inputs {
				if input.Audience != req.ProofAudience {
					t.Fatalf("audience = %q, want %q", input.Audience, req.ProofAudience)
				}
			}
			wantSignatures := 0
			if wantProof {
				wantSignatures = 2
			}
			if len(f.format.signatures) != wantSignatures {
				t.Fatalf("signatures = %d, want %d", len(f.format.signatures), wantSignatures)
			}
		})
	}
}
