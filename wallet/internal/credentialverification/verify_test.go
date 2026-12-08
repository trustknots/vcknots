package credentialverification_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/credentialverification"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
)

var errProof = errors.New("proof refused")

// proofFormat has only the methods credentialverification.Format names.
type proofFormat struct {
	parsed   credential.ParsedCredential
	verified [][]byte
}

func (f *proofFormat) Parse(context.Context, []byte) (credential.ParsedCredential, error) {
	return f.parsed, nil
}

func (f *proofFormat) VerifyProof(_ context.Context, raw []byte, _ []credential.ResolvedKeys, _ credential.VerificationTime) (credential.ProofVerification, error) {
	f.verified = append(f.verified, raw)
	return credential.ProofVerification{}, errProof
}

var _ credentialverification.Format = (*proofFormat)(nil)

func TestVerifyUsesParseAndVerifyProofFormat(t *testing.T) {
	raw := []byte("credential")
	parsed, err := credential.NewParsedCredential(raw, credential.ParsedCredential{
		Format: "test", KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := &proofFormat{parsed: parsed}
	s := credentialverification.Service{
		Format: func(string) (credentialverification.Format, error) { return f, nil },
		ResolveIssuer: func(context.Context, credential.IssuerRule, credential.ResolveRequest) (credential.ResolvedKeys, error) {
			return credential.ResolvedKeys{}, nil
		},
	}
	policy := credential.Policy{Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}}}
	_, err = s.Verify(t.Context(), raw, "test", credential.Expectation{}, policy, credential.VerificationTime{Now: fixture.Now})
	if !errors.Is(err, errProof) {
		t.Fatalf("Verify = %v, want the VerifyProof error", err)
	}
	if len(f.verified) != 1 || !slices.Equal(f.verified[0], raw) {
		t.Fatalf("VerifyProof received %q", f.verified)
	}
}

func TestVerifyKeepsFormatLookupError(t *testing.T) {
	missing := errors.New("no format")
	s := credentialverification.Service{Format: func(string) (credentialverification.Format, error) { return nil, missing }}
	_, err := s.Verify(t.Context(), []byte("credential"), "test", credential.Expectation{}, credential.Policy{}, credential.VerificationTime{Now: fixture.Now})
	if !errors.Is(err, missing) {
		t.Fatalf("Verify = %v, want the lookup error", err)
	}
}
