package oid4vci

import (
	"context"
	"crypto/ed25519"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/didresolve"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/key"
)

func (x *issuanceFixture) verifyDIVP(raw jsontext.Value) (*credential.KeyBinding, error) {
	var vp struct {
		Type   string `json:"type"`
		Holder string `json:"holder"`
		Proof  struct {
			VerificationMethod string  `json:"verificationMethod"`
			Challenge          *string `json:"challenge"`
		} `json:"proof"`
	}
	if err := json.Unmarshal(raw, &vp); err != nil {
		return nil, err
	}
	if vp.Type != "VerifiablePresentation" || vp.Proof.VerificationMethod != vp.Holder+"#0" {
		return nil, errors.New("invalid presentation or holder")
	}
	if (vp.Proof.Challenge == nil) != (x.nonceCalls == 0) {
		return nil, errors.New("challenge must be present exactly when a nonce was provided")
	}
	methods, err := (didresolve.Resolver{Methods: []string{"jwk"}}).Resolve(context.Background(), vp.Proof.VerificationMethod, didresolve.RelationshipAuthentication)
	if err != nil {
		return nil, err
	}
	public, err := methods[0].Public.CryptoKey()
	if err != nil {
		return nil, err
	}
	options := dataintegrity.VerifyOptions{
		ProofPurpose:       dataintegrity.ProofPurposeAuthentication,
		VerificationMethod: vp.Proof.VerificationMethod,
		Challenge:          fmt.Sprintf("nonce-%d", x.nonceCalls),
		Domain:             x.server.URL,
		Now:                fixture.Now,
	}
	if x.nonceCalls == 0 {
		options.Challenge = ""
	}
	if x.diVPExpect != nil {
		x.diVPExpect(&options)
	}
	if err := dataintegrity.VerifyEdDSARDFC2022(raw, dataintegrity.Contexts(), []ed25519.PublicKey{fixture.As[ed25519.PublicKey](public)}, options); err != nil {
		return nil, err
	}
	return &credential.KeyBinding{Method: credential.KeyBindingMethodDID, ID: vp.Holder, Public: methods[0].Public}, nil
}

func TestDIVPSelection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		proofs  map[string]any
		method  string
		noNonce bool
		wantErr error
		wantJWT bool
	}{
		{"unsupported suite", map[string]any{"di_vp": map[string]any{"proof_signing_alg_values_supported": []string{"EdDSA"}}}, "did:jwk", false, key.ErrUnsupported, false},
		{"unsupported binding", map[string]any{"di_vp": map[string]any{"proof_signing_alg_values_supported": []string{dataintegrity.CryptosuiteEdDSARDFC2022}}}, "jwk", false, errors.ErrUnsupported, false},
		{"no nonce endpoint", map[string]any{"di_vp": map[string]any{"proof_signing_alg_values_supported": []string{dataintegrity.CryptosuiteEdDSARDFC2022}}}, "did:jwk", true, nil, false},
		{"JWT fallback", map[string]any{"jwt": map[string]any{"proof_signing_alg_values_supported": []string{"unsupported"}}, "di_vp": map[string]any{"proof_signing_alg_values_supported": []string{dataintegrity.CryptosuiteEdDSARDFC2022}}}, "did:jwk", false, nil, false},
		{"JWT priority", map[string]any{"jwt": map[string]any{"proof_signing_alg_values_supported": []string{"ES256"}}, "di_vp": map[string]any{"proof_signing_alg_values_supported": []string{dataintegrity.CryptosuiteEdDSARDFC2022}}}, "did:jwk", false, nil, true},
		{"JWT algorithm mismatch", map[string]any{"jwt": map[string]any{"proof_signing_alg_values_supported": []string{"unsupported"}}}, "jwk", false, key.ErrUnsupported, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			config := fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])
			config["cryptographic_binding_methods_supported"] = []string{tc.method}
			config["proof_types_supported"] = tc.proofs
			if tc.noNonce {
				delete(x.metadata, "nonce_endpoint")
			}
			flow := x.authorized()
			err := flow.RequestCredentials(t.Context())
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || x.stored() != 0 || len(x.keys.specs) != 0 {
					t.Fatalf("unsupported proof: err=%v stored=%d specs=%v", err, x.stored(), x.keys.specs)
				}
			} else if err != nil || x.stored() != 1 || (len(x.proofHeaders) != 0) != tc.wantJWT {
				t.Fatalf("err=%v stored=%d", err, x.stored())
			}
		})
	}
}

type diVPStore struct {
	key.Store
	err     error
	private ed25519.PrivateKey
}

type lockedCapabilitiesStore struct {
	key.Store
	generated bool
	signErr   error
}

func (s *lockedCapabilitiesStore) Algorithms(ctx context.Context) ([]key.Algorithm, error) {
	if s.generated {
		return nil, errors.New("capabilities unavailable after key generation")
	}
	return s.Store.Algorithms(ctx)
}

func (s *lockedCapabilitiesStore) Generate(ctx context.Context, spec key.Spec) ([]key.Ref, error) {
	refs, err := s.Store.Generate(ctx, spec)
	s.generated = err == nil
	return refs, err
}

func (s *lockedCapabilitiesStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	if s.signErr != nil {
		return nil, s.signErr
	}
	return s.Store.Sign(ctx, id, alg, message)
}

func TestKeyProofSelectionSurvivesCapabilityLoss(t *testing.T) {
	for _, name := range []string{"jwt", "di_vp"} {
		t.Run(name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			signErr := errors.New("signer temporarily unavailable")
			store := &lockedCapabilitiesStore{Store: x.keys.Store, signErr: signErr}
			x.keys.Store = store
			algorithm := "ES256"
			if name == "di_vp" {
				algorithm = dataintegrity.CryptosuiteEdDSARDFC2022
			}
			config := fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])
			config["cryptographic_binding_methods_supported"] = []string{"did:jwk"}
			config["proof_types_supported"] = map[string]any{name: map[string]any{"proof_signing_alg_values_supported": []string{algorithm}}}
			flow := x.authorized()
			if err := flow.RequestCredentials(t.Context()); !errors.Is(err, signErr) {
				t.Fatal(err)
			}
			store.signErr = nil
			if err := flow.RequestCredentials(t.Context()); err != nil || x.stored() != 1 || len(x.keys.specs) != 1 {
				t.Fatalf("err=%v stored=%d generated=%d", err, x.stored(), len(x.keys.specs))
			}
		})
	}
}

func TestKeyProofBatch(t *testing.T) {
	for _, name := range []string{"jwt", "di_vp"} {
		t.Run(name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.client.options.BatchSize = 2
			algorithm := "ES256"
			if name == "di_vp" {
				algorithm = dataintegrity.CryptosuiteEdDSARDFC2022
			}
			config := fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])
			config["cryptographic_binding_methods_supported"] = []string{"did:jwk"}
			config["proof_types_supported"] = map[string]any{name: map[string]any{"proof_signing_alg_values_supported": []string{algorithm}}}
			flow := x.authorized()
			if err := flow.RequestCredentials(t.Context()); err != nil || x.stored() != 2 || len(flow.issuance.BoundKeys()) != 2 {
				t.Fatalf("err=%v stored=%d bound keys=%d", err, x.stored(), len(flow.issuance.BoundKeys()))
			}
		})
	}
}

func (s diVPStore) Sign(_ context.Context, _ string, _ key.Algorithm, message []byte) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return ed25519.Sign(s.private, message), nil
}

func TestDIVPSigningFailure(t *testing.T) {
	failure := errors.New("key access denied")
	for _, tc := range []struct {
		name    string
		signErr error
		want    error
	}{
		{"wrong key", nil, ErrRefused},
		{"store error", failure, failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			options := x.walletOptions
			options.Keys = diVPStore{Store: x.keys, err: tc.signErr, private: fixture.As[ed25519.PrivateKey](fixture.Key(t, jose.EdDSA))}
			holder, err := wallet.New(options)
			if err != nil {
				t.Fatal(err)
			}
			x.client.issuances = holder.Issuances()
			config := fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])
			config["cryptographic_binding_methods_supported"] = []string{"did:jwk"}
			config["proof_types_supported"] = map[string]any{"di_vp": map[string]any{"proof_signing_alg_values_supported": []string{dataintegrity.CryptosuiteEdDSARDFC2022}}}
			flow := x.authorized()
			if err := flow.RequestCredentials(t.Context()); !errors.Is(err, tc.want) || x.stored() != 0 {
				t.Fatalf("err=%v stored=%d", err, x.stored())
			}
		})
	}
}

func TestDIVPProof(t *testing.T) {
	for _, tc := range []struct {
		name   string
		expect func(*dataintegrity.VerifyOptions)
	}{
		{name: "bound key"},
		{"wrong nonce", func(o *dataintegrity.VerifyOptions) { o.Challenge = "wrong" }},
		{"wrong domain", func(o *dataintegrity.VerifyOptions) { o.Domain = "https://another.example" }},
		{"wrong purpose", func(o *dataintegrity.VerifyOptions) { o.ProofPurpose = dataintegrity.ProofPurposeAssertionMethod }},
		{"future proof", func(o *dataintegrity.VerifyOptions) { o.Now = fixture.Now.Add(-time.Hour) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.diVPExpect = tc.expect
			config := fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])
			config["cryptographic_binding_methods_supported"] = []string{"did:jwk"}
			config["proof_types_supported"] = map[string]any{"di_vp": map[string]any{"proof_signing_alg_values_supported": []string{dataintegrity.CryptosuiteEdDSARDFC2022}}}
			flow, err := x.receive()
			if err != nil {
				t.Fatal(err)
			}
			if err := flow.RequestToken(t.Context(), ""); err != nil {
				t.Fatal(err)
			}
			err = flow.RequestCredentials(t.Context())
			if tc.expect != nil {
				if !errors.Is(err, ErrRefused) || x.stored() != 0 {
					t.Fatalf("invalid proof: err=%v stored=%d", err, x.stored())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if x.stored() != 1 || len(flow.issuance.BoundKeys()) != 1 {
				t.Fatalf("stored=%d bound keys=%d", x.stored(), len(flow.issuance.BoundKeys()))
			}
		})
	}
}
