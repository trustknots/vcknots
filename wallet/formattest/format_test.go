package formattest_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/formattest"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

type signedClaims struct {
	Payload    json.RawMessage
	Signatures [][]byte
}

type signedFormat struct {
	selective bool
	metadata  sdjwtvc.TypeMetadata
}

func (signedFormat) ID() string { return "formattest" }

func (f signedFormat) Parse(_ context.Context, raw []byte) (credential.ParsedCredential, error) {
	var signed signedClaims
	if err := json.Unmarshal(raw, &signed); err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	var claims credential.Claims
	if err := json.Unmarshal(signed.Payload, &claims); err != nil {
		return credential.ParsedCredential{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	locators := make([]credential.KeyLocator, len(signed.Signatures))
	for i := range locators {
		locators[i].KeyID = strconv.Itoa(i)
	}
	return credential.NewParsedCredential(raw, credential.ParsedCredential{
		Format: f.ID(), Claims: claims, KeyLocators: locators,
		Disclosure: credential.Disclosure{Selectable: f.selective, Items: []credential.DisclosableClaim{
			{Path: credential.ClaimPath{"name"}}, {Path: credential.ClaimPath{"age"}},
		}},
	})
}

func (f signedFormat) VerifyProof(ctx context.Context, raw []byte, keys []credential.IssuerKey) (credential.ProofVerification, error) {
	parsed, err := f.Parse(ctx, raw)
	if err != nil {
		return credential.ProofVerification{}, err
	}
	var signed signedClaims
	if err := json.Unmarshal(raw, &signed); err != nil {
		return credential.ProofVerification{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	if len(keys) != len(signed.Signatures) {
		return credential.ProofVerification{}, credential.ErrRefused
	}
	candidates := make([]int, len(keys))
	for i, signature := range signed.Signatures {
		valid := false
		for n, candidate := range keys[i].Candidates {
			public, err := candidate.CryptoKey()
			if err != nil {
				return credential.ProofVerification{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
			}
			if public, ok := public.(ed25519.PublicKey); ok && ed25519.Verify(public, signed.Payload, signature) {
				valid = true
				candidates[i] = n
				break
			}
		}
		if !valid {
			return credential.ProofVerification{}, credential.ErrRefused
		}
	}
	if _, err := f.metadata.Fetch(ctx, "https://metadata.example"); err != nil {
		return credential.ProofVerification{}, err
	}
	return credential.ProofVerification{Candidates: candidates, RawDigest: parsed.Digest()}, nil
}

func (f signedFormat) Present(ctx context.Context, in presentation.PresentInput, store key.Store) (presentation.Presentation, error) {
	parsed, err := f.Parse(ctx, in.Raw)
	if err != nil {
		return presentation.Presentation{}, err
	}
	paths := slices.Clone(in.Disclose)
	if !f.selective {
		paths = []credential.ClaimPath{{"name"}, {"age"}}
	}
	claims := make(credential.Claims)
	for _, path := range paths {
		if len(path) != 1 {
			return presentation.Presentation{}, fmt.Errorf("expected a single claim name, got %v", path)
		}
		name, ok := path[0].(string)
		if !ok {
			return presentation.Presentation{}, fmt.Errorf("expected a string claim name, got %T", path[0])
		}
		claims[name] = parsed.Claims[name]
	}
	token, err := json.Marshal(claims)
	if err != nil {
		return presentation.Presentation{}, err
	}
	if in.Holder != nil {
		if _, err := store.Sign(ctx, in.Holder.ID, in.Holder.Algorithm, token); err != nil {
			return presentation.Presentation{}, err
		}
	}
	return presentation.Presentation{Token: token, Disclosed: paths, KeyBound: in.Holder != nil}, nil
}

type countedMetadata struct{ calls *atomic.Int64 }

func (m countedMetadata) Fetch(context.Context, string) ([]byte, error) {
	m.calls.Add(1)
	return []byte(`{}`), nil
}

type countedStore struct {
	key.Store
	calls *atomic.Int64
}

func (s countedStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	s.calls.Add(1)
	return s.Store.Sign(ctx, id, alg, message)
}

func TestFormat(t *testing.T) {
	payload := json.RawMessage(`{"name":"Ada","age":37}`)
	signed := signedClaims{Payload: payload}
	var keys []credential.IssuerKey
	for i := range 2 {
		seed := sha256.Sum256([]byte(strconv.Itoa(i)))
		private := ed25519.NewKeyFromSeed(seed[:])
		ed, ok := private.Public().(ed25519.PublicKey)
		if !ok {
			t.Fatal("Ed25519 private key did not supply an Ed25519 public key")
		}
		jwk := fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","x":%q}`, base64.RawURLEncoding.EncodeToString(ed))
		public, err := key.ParsePublicKey([]byte(jwk))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, credential.IssuerKey{Candidates: []key.PublicKey{public}})
		signed.Signatures = append(signed.Signatures, ed25519.Sign(private, payload))
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	wrong := []credential.IssuerKey{keys[1], keys[0]}
	for i := range keys {
		keys[i].Candidates = append(slices.Clone(wrong[i].Candidates), keys[i].Candidates...)
	}
	store := &soft.Store{}
	refs, err := store.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	for _, selective := range []bool{true, false} {
		t.Run(fmt.Sprintf("selective=%t", selective), func(t *testing.T) {
			var calls atomic.Int64
			format := signedFormat{selective: selective, metadata: countedMetadata{calls: &calls}}
			formattest.TestFormat(t, format, formattest.Fixture{
				Raw: raw, Keys: keys, WrongKeys: wrong,
				PresentInput: presentation.PresentInput{Raw: raw, Disclose: []credential.ClaimPath{{"name"}}, Holder: &refs[0], Audience: "verifier", Nonce: "nonce"},
				Store:        countedStore{Store: store, calls: &calls}, PortCalls: func() int { return int(calls.Load()) },
				Disclosed: func(token []byte) ([]credential.ClaimPath, error) {
					var claims map[string]json.RawMessage
					if err := json.Unmarshal(token, &claims); err != nil {
						return nil, err
					}
					var paths []credential.ClaimPath
					for name := range claims {
						paths = append(paths, credential.ClaimPath{name})
					}
					return paths, nil
				},
			})
		})
	}
}

type refusedWalletAttester struct{}

func (refusedWalletAttester) Attest(context.Context, key.PublicKey, string) (string, string, error) {
	return "", "", key.ErrCancelled
}

type refusedKeyAttester struct{}

func (refusedKeyAttester) Attest(context.Context, oid4vci.KeyAttestationRequest) (string, error) {
	return "", key.ErrCancelled
}

type refusedAuthenticator struct{}

func (refusedAuthenticator) Prefix() presentation.Prefix { return presentation.PrefixX509Hash }
func (refusedAuthenticator) Authenticate(context.Context, oid4vp.SignedRequest, credential.VerificationTime) (presentation.Authentication, error) {
	return presentation.Authentication{}, presentation.ErrRefused
}

var (
	_ oid4vci.WalletAttester       = refusedWalletAttester{}
	_ oid4vci.KeyAttester          = refusedKeyAttester{}
	_ oid4vp.VerifierAuthenticator = refusedAuthenticator{}
	_ sdjwtvc.TypeMetadata         = countedMetadata{}
)
