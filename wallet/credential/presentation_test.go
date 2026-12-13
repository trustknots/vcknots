package credential_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/format"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

type corruptRepository struct {
	wallet.Repository
	corrupt bool
}

func (r *corruptRepository) Get(ctx context.Context, id credential.ID) (credential.Record, error) {
	record, err := r.Repository.Get(ctx, id)
	if r.corrupt {
		record.BoundKey = "orphan-key"
	}
	return record, err
}

func (r *corruptRepository) List(ctx context.Context) ([]credential.Record, error) {
	records, err := r.Repository.List(ctx)
	if r.corrupt {
		for i := range records {
			records[i].BoundKey = "orphan-key"
		}
	}
	return records, err
}

type unboundFormat struct{ fields credential.ParsedCredential }

func (f unboundFormat) ID() string { return f.fields.Format }

func (f unboundFormat) Parse(_ context.Context, raw []byte) (credential.ParsedCredential, error) {
	return credential.NewParsedCredential(raw, f.fields)
}

func (unboundFormat) VerifyProof(context.Context, []byte, []credential.ResolvedKeys, credential.VerificationTime) (credential.ProofVerification, error) {
	return credential.ProofVerification{}, errors.New("unexpected VerifyProof")
}

func (unboundFormat) CreatePresentation(context.Context, presentation.TokenInput, format.HolderSigner) (presentation.Presentation, error) {
	return presentation.Presentation{}, errors.New("unexpected Present")
}

func TestPresentRefusesStoredBoundKeyWithoutBinding(t *testing.T) {
	f := newFixture()
	f.p.RequireKeyBinding, f.e.BoundKeys, f.fields.KeyBinding = false, nil, nil
	c := f.mustAccept(t)
	repo := &corruptRepository{Repository: mem.New()}
	if _, err := repo.Add(t.Context(), []credential.Record{c.Record()}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	policy := f.p.Clone()
	policy.Issuers = nil
	w, err := wallet.New(wallet.Options{
		Repository: repo, Formats: []wallet.Format{unboundFormat{fields: f.fields}},
		CredentialPolicy: policy, Now: func() time.Time { return now },
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}, AllowUnsignedDCAPI: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := presentation.Request{
		Channel: presentation.ChannelDCAPI, Origin: "https://verifier.example", Nonce: "nonce",
		Query: presentation.Query{Credentials: []presentation.CredentialQuery{{ID: "q", Format: f.fields.Format}}},
	}
	s, err := w.Presentations().BeginSession(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Select([]presentation.Selection{{QueryID: "q", CredentialID: c.ID()}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
	repo.corrupt = true
	out, err := w.Presentations().CreateTokens(t.Context(), s)
	if !errors.Is(err, credential.ErrMalformed) || out != nil {
		t.Fatalf("Present = %+v, %v; want no tokens and ErrMalformed", out, err)
	}
	if _, err := w.Presentations().BeginSession(t.Context(), req); !errors.Is(err, credential.ErrMalformed) {
		t.Fatalf("Begin = %v, want ErrMalformed", err)
	}
}
