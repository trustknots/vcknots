package presentation_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	presentationusecase "github.com/trustknots/vcknots/wallet/internal/usecase/presentation"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

// presenter has only the methods presentationusecase.Format names.
type presenter struct {
	requiresBinding bool
	signers         []format.HolderSigner
}

func (p *presenter) CreatePresentation(_ context.Context, in presentation.TokenInput, sign format.HolderSigner) (presentation.Presentation, error) {
	p.signers = append(p.signers, sign)
	return presentation.Presentation{Token: json.RawMessage(`"token"`), Disclosed: in.Disclose}, nil
}

func (p *presenter) RequiresHolderBinding() bool { return p.requiresBinding }

var _ presentationusecase.Format = (*presenter)(nil)

func storedCredential(t *testing.T) (credential.Policy, credential.ParsedCredential, *mem.Repository, credential.ID) {
	t.Helper()
	parsed, err := credential.NewParsedCredential([]byte("credential"), credential.ParsedCredential{
		Format: "test", KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}}, Claims: credential.Claims{"name": "Ada"},
	})
	if err != nil {
		t.Fatal(err)
	}
	policy := credential.Policy{Formats: []string{"test"}, SigningAlgorithms: []string{"ES256"}, Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}}}
	c, err := credential.Accept(parsed, credential.Verification{
		RawDigest: parsed.Digest(), Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example"},
		KeyResolution: credential.KeyResolutionX5C, Algorithm: "ES256", At: fixture.Now,
	}, nil, policy, credential.Expectation{Dataset: "identity"}, fixture.Now)
	if err != nil {
		t.Fatal(err)
	}
	repo := mem.New()
	if _, err := repo.Add(t.Context(), []credential.Record{c.Record()}, storage.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	return policy, parsed, repo, c.ID()
}

func presentRequest() presentation.Request {
	return presentation.Request{
		Channel: presentation.ChannelRedirect, Nonce: "nonce",
		Verifier: presentation.Verifier{Authentications: []presentation.Authentication{{Prefix: presentation.PrefixX509Hash, ClientID: "verifier"}}},
		Query:    presentation.Query{Credentials: []presentation.CredentialQuery{{ID: "identity", Format: "test"}}},
	}
}

func service(policy credential.Policy, repo *mem.Repository, parsed credential.ParsedCredential, f *presenter) presentationusecase.Service {
	return presentationusecase.Service{
		Repository: repo, CredentialPolicy: policy,
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}},
		Now:                func() time.Time { return fixture.Now }, NewID: func() string { return "session" },
		RestoreCredential: func(_ context.Context, record credential.Record) (credential.Credential, presentationusecase.Format, error) {
			c, err := credential.Restore(record, parsed)
			return c, f, err
		},
	}
}

func TestPresentsWithInjectedRestoration(t *testing.T) {
	policy, parsed, repo, id := storedCredential(t)
	f := &presenter{}
	p := service(policy, repo, parsed, f)
	s, err := p.BeginSession(t.Context(), presentRequest())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Select([]presentation.Selection{{QueryID: "identity", CredentialID: id}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
	out, err := p.CreateTokens(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].CredentialID != id || string(out[0].Token) != `"token"` {
		t.Fatalf("presentations = %+v", out)
	}
	if len(f.signers) != 1 || f.signers[0] != nil {
		t.Fatalf("Present calls = %d, want one with a nil signer", len(f.signers))
	}
}

func TestFormatHolderBindingExcludesCandidateWithoutSigner(t *testing.T) {
	policy, parsed, repo, _ := storedCredential(t)
	for _, requiresBinding := range []bool{false, true} {
		f := &presenter{requiresBinding: requiresBinding}
		s, err := service(policy, repo, parsed, f).BeginSession(t.Context(), presentRequest())
		if err != nil {
			t.Fatal(err)
		}
		matched := len(s.Matches().Queries) == 1 && len(s.Matches().Queries[0].Answers) > 0
		if matched == requiresBinding {
			t.Fatalf("RequiresHolderBinding = %t: matched = %t", requiresBinding, matched)
		}
	}
}
