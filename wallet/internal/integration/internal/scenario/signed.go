// Package scenario provides fixtures shared by Wallet integration suites.
package scenario

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/testkit"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust"
)

// Payload is the signed credential's test data.
type Payload struct {
	Name       string
	Issuer     string
	Types      []string
	Holder     *credential.KeyBinding
	Status     []credential.StatusReference
	ProofCount int
}

// SignedToken carries the test payload and its Ed25519 signature.
type SignedToken struct {
	Payload   json.RawMessage
	Signature []byte
}

// SignedFormat implements the test credential and presentation format.
type SignedFormat struct {
	Trace    *[]string
	RefuseAt string
}

func (f *SignedFormat) record(step string) {
	if f.Trace != nil {
		*f.Trace = append(*f.Trace, step)
	}
}

func (*SignedFormat) ID() string { return "signed" }

func (f *SignedFormat) Parse(_ context.Context, raw []byte) (credential.ParsedCredential, error) {
	f.record("Parse")
	if f.RefuseAt == "Parse" {
		return credential.ParsedCredential{}, credential.ErrRefused
	}
	var token SignedToken
	if err := json.Unmarshal(raw, &token); err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	var payload Payload
	if err := json.Unmarshal(token.Payload, &payload); err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	locators := make([]credential.KeyLocator, max(1, payload.ProofCount))
	for n := range locators {
		locators[n].KeyID = strconv.Itoa(n)
	}
	return credential.NewParsedCredential(raw, credential.ParsedCredential{
		Format: f.ID(), ClaimedIssuer: payload.Issuer, Types: payload.Types,
		Claims: credential.Claims{"name": payload.Name}, KeyBinding: payload.Holder,
		StatusReferences: payload.Status, KeyLocators: locators,
	})
}

func (f *SignedFormat) VerifyProof(_ context.Context, raw []byte, keys []credential.ResolvedKeys, at credential.VerificationTime) (credential.ProofVerification, error) {
	f.record("VerifyProof")
	if f.RefuseAt == "VerifyProof" {
		return credential.ProofVerification{}, credential.ErrRefused
	}
	var token SignedToken
	if err := json.Unmarshal(raw, &token); err != nil {
		return credential.ProofVerification{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	var payload Payload
	if err := json.Unmarshal(token.Payload, &payload); err != nil {
		return credential.ProofVerification{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	if len(keys) != max(1, payload.ProofCount) {
		return credential.ProofVerification{}, credential.ErrRefused
	}
	candidates := make([]int, len(keys))
	for i, resolved := range keys {
		valid := false
		for n, candidate := range resolved.Candidates {
			public, err := candidate.CryptoKey()
			if err != nil {
				return credential.ProofVerification{}, err
			}
			if public, ok := public.(ed25519.PublicKey); ok && ed25519.Verify(public, token.Payload, token.Signature) {
				valid = true
				candidates[i] = n
				break
			}
		}
		if !valid {
			return credential.ProofVerification{}, credential.ErrRefused
		}
	}
	r, err := credential.NewParsedCredential(raw, credential.ParsedCredential{Format: f.ID(), KeyLocators: []credential.KeyLocator{{}}})
	if err != nil {
		return credential.ProofVerification{}, err
	}
	return credential.ProofVerification{
		Candidates: candidates, RawDigest: r.Digest(), Algorithm: string(key.AlgorithmEdDSA), At: at.Now,
	}, nil
}

func (f *SignedFormat) CreatePresentation(ctx context.Context, in presentation.TokenInput, sign format.HolderSigner) (presentation.Presentation, error) {
	r, err := f.Parse(ctx, in.Raw)
	if err != nil {
		return presentation.Presentation{}, err
	}
	token, err := json.Marshal(r.Claims)
	if err != nil {
		return presentation.Presentation{}, err
	}
	if in.Holder != nil {
		signature, err := sign(ctx, token)
		if err != nil {
			return presentation.Presentation{}, err
		}
		if err := in.Holder.VerifySignature(token, signature); err != nil {
			return presentation.Presentation{}, err
		}
	}
	return presentation.Presentation{Token: token, Disclosed: []credential.ClaimPath{{"name"}}, KeyBound: in.Holder != nil}, nil
}

// IssuerResolver supplies test proof keys.
type IssuerResolver struct {
	Keys        credential.ResolvedKeys
	Trace       *[]string
	ResolveFunc func(credential.ResolveRequest) (credential.ResolvedKeys, error)
}

func (r *IssuerResolver) KeyResolution() credential.KeyResolution { return r.Keys.KeyResolution }
func (r *IssuerResolver) Resolve(_ context.Context, request credential.ResolveRequest) (credential.ResolvedKeys, error) {
	if r.Trace != nil {
		*r.Trace = append(*r.Trace, "Resolve:"+request.Locator.KeyID)
	}
	if r.ResolveFunc != nil {
		resolved, err := r.ResolveFunc(request)
		return resolved.Clone(), err
	}
	return r.Keys.Clone(), nil
}

// Sign encodes and signs a test credential.
func Sign(t *testing.T, payload Payload) []byte {
	t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	private := testkit.RequireType[ed25519.PrivateKey](t, fixture.Key(t, jose.EdDSA))
	raw, err := json.Marshal(SignedToken{Payload: encoded, Signature: ed25519.Sign(private, encoded)})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Options configures a Wallet for the signed test format.
func Options(t *testing.T) (wallet.Options, *SignedFormat, *IssuerResolver) {
	t.Helper()
	public := testkit.RequireType[ed25519.PublicKey](t, fixture.Key(t, jose.EdDSA).Public())
	jwk := fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","x":%q}`, base64.RawURLEncoding.EncodeToString(public))
	parsed, err := key.ParsePublicKey([]byte(jwk))
	if err != nil {
		t.Fatal(err)
	}
	f := &SignedFormat{}
	r := &IssuerResolver{Keys: credential.ResolvedKeys{
		KeyResolution: credential.KeyResolutionX5C, Root: "root",
		Identity:   credential.KeyIdentity{Kind: credential.KeyIdentityKindX509Subject, Value: "CN=Issuer", DNSNames: []string{"issuer.example"}},
		Candidates: []key.PublicKey{parsed},
	}}
	return wallet.Options{
		Repository: mem.New(), Keys: &soft.Store{},
		Formats: []wallet.Format{f}, KeyResolvers: []trust.KeyResolver{r},
		CredentialPolicy: credential.Policy{
			Formats: []string{f.ID()}, SigningAlgorithms: []string{string(key.AlgorithmEdDSA)},
			Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}},
		},
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}},
		Now:                func() time.Time { return fixture.Now },
	}, f, r
}

// SeedCredential writes an accepted test credential to the repository.
func SeedCredential(t *testing.T, o wallet.Options, f *SignedFormat, r *IssuerResolver, payload Payload) credential.Credential {
	t.Helper()
	raw := Sign(t, payload)
	parsed, err := f.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]credential.ResolvedKeys, len(parsed.KeyLocators))
	for n := range keys {
		keys[n] = r.Keys
	}
	proof, err := f.VerifyProof(t.Context(), raw, keys, credential.VerificationTime{Now: fixture.Now})
	if err != nil {
		t.Fatal(err)
	}
	v := credential.Verification{KeyResolution: r.Keys.KeyResolution, Issuer: r.Keys.Identity, Root: r.Keys.Root, Algorithm: proof.Algorithm, RawDigest: proof.RawDigest, At: proof.At}
	c, err := credential.Accept(parsed, v, nil, o.CredentialPolicy, credential.Expectation{Dataset: credential.DatasetID(parsed.Digest())}, fixture.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Repository.Add(t.Context(), []credential.Record{c.Record()}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

// LocatorFormat sets the proof key Locators on a parsed test credential.
type LocatorFormat struct {
	*SignedFormat
	Locators []credential.KeyLocator
	FormatID string
}

func (f LocatorFormat) ID() string {
	if f.FormatID != "" {
		return f.FormatID
	}
	return f.SignedFormat.ID()
}

func (f LocatorFormat) Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
	r, err := f.SignedFormat.Parse(ctx, raw)
	if err != nil {
		return credential.ParsedCredential{}, err
	}
	r.KeyLocators = f.Locators
	r.Format = f.ID()
	return credential.NewParsedCredential(raw, r)
}
