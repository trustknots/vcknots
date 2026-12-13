package inventory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/usecase/credential/inventory"
)

// parser has only the method inventory.Parser names.
type parser struct{ parsed credential.ParsedCredential }

func (p parser) Parse(context.Context, []byte) (credential.ParsedCredential, error) {
	return p.parsed, nil
}

type reader struct{ record credential.Record }

func (r reader) Get(context.Context, credential.ID) (credential.Record, error) { return r.record, nil }

func (r reader) List(context.Context) ([]credential.Record, error) {
	return []credential.Record{r.record}, nil
}

func TestRestoresWithParserOnlyFormat(t *testing.T) {
	parsed, err := credential.NewParsedCredential([]byte("credential"), credential.ParsedCredential{
		Format: "test", KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}},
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
	var requested []string
	s := inventory.Service{Repository: reader{c.Record()}, Parser: func(id string) (inventory.Parser, error) {
		requested = append(requested, id)
		return parser{parsed}, nil
	}}
	got, err := s.Get(t.Context(), c.ID())
	if err != nil || got.ID() != c.ID() {
		t.Fatalf("Get = %v, %v", got.ID(), err)
	}
	listed, err := s.List(t.Context())
	if err != nil || len(listed) != 1 || listed[0].ID() != c.ID() {
		t.Fatalf("List = %d credentials, %v", len(listed), err)
	}
	if len(requested) != 2 || requested[0] != "test" || requested[1] != "test" {
		t.Fatalf("parser lookups = %q", requested)
	}
}

func TestMissingParserKeepsLookupError(t *testing.T) {
	missing := errors.New("no parser")
	s := inventory.Service{
		Repository: reader{credential.Record{Raw: []byte("credential"), Format: "test"}},
		Parser:     func(string) (inventory.Parser, error) { return nil, missing },
	}
	if _, err := s.Get(t.Context(), "id"); !errors.Is(err, missing) {
		t.Fatalf("Get = %v, want the lookup error", err)
	}
}
