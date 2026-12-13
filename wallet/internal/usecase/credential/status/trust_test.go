package status

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/credentialproof"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
)

var errProof = errors.New("proof refused")

// proofFormat has only the methods credentialproof.Format names.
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

var _ credentialproof.Format = (*proofFormat)(nil)

func TestStatusListVerifiesWithParseAndVerifyProofFormat(t *testing.T) {
	raw := []byte("status list")
	parsed, err := credential.NewParsedCredential(raw, credential.ParsedCredential{
		Format: "test", KeyLocators: []credential.KeyLocator{{KeyID: "status issuer"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := &proofFormat{parsed: parsed}
	var requested []string
	trust := statusListTrust{
		service: Service{
			Format: func(id string) (credentialproof.Format, error) {
				requested = append(requested, id)
				return f, nil
			},
			ResolveIssuer: func(context.Context, credential.IssuerRule, credential.ResolveRequest) (credential.ResolvedKeys, error) {
				return credential.ResolvedKeys{}, nil
			},
		},
		rule: credential.IssuerRule{KeyResolution: credential.KeyResolutionX5C},
	}
	_, _, err = trust.VerifyCredential(t.Context(), raw, "test", credential.VerificationTime{Now: fixture.Now})
	if !errors.Is(err, errProof) {
		t.Fatalf("VerifyCredential = %v, want the VerifyProof error", err)
	}
	if !slices.Equal(requested, []string{"test"}) || len(f.verified) != 1 || !slices.Equal(f.verified[0], raw) {
		t.Fatalf("lookups = %q, VerifyProof received %q", requested, f.verified)
	}
}

func TestStatusListKeepsFormatLookupError(t *testing.T) {
	missing := errors.New("no format")
	trust := statusListTrust{service: Service{Format: func(string) (credentialproof.Format, error) { return nil, missing }}}
	if _, _, err := trust.VerifyCredential(t.Context(), []byte("status list"), "test", credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, missing) {
		t.Fatalf("VerifyCredential = %v, want the lookup error", err)
	}
}
