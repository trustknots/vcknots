package oid4vci

import (
	"context"
	"crypto/ed25519"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/didresolve"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/issuance"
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
	key.AllocatingStore
	err     error
	private ed25519.PrivateKey
}

type lockedCapabilitiesStore struct {
	key.AllocatingStore
	generated bool
	signErr   error
}

func (s *lockedCapabilitiesStore) Algorithms(ctx context.Context) ([]key.Algorithm, error) {
	if s.generated {
		return nil, errors.New("capabilities unavailable after key generation")
	}
	return s.AllocatingStore.Algorithms(ctx)
}

func (s *lockedCapabilitiesStore) Generate(ctx context.Context, spec key.Spec) ([]key.Ref, error) {
	refs, err := s.AllocatingStore.Generate(ctx, spec)
	s.generated = err == nil
	return refs, err
}

func (s *lockedCapabilitiesStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	if s.signErr != nil {
		return nil, s.signErr
	}
	return s.AllocatingStore.Sign(ctx, id, alg, message)
}

func TestKeyProofSelectionSurvivesCapabilityLoss(t *testing.T) {
	for _, name := range []string{"jwt", "di_vp"} {
		t.Run(name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			signErr := errors.New("signer temporarily unavailable")
			store := &lockedCapabilitiesStore{AllocatingStore: x.keys.AllocatingStore, signErr: signErr}
			x.keys.AllocatingStore = store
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

func (s *diVPStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.private != nil {
		return ed25519.Sign(s.private, message), nil
	}
	return s.AllocatingStore.Sign(ctx, id, alg, message)
}

func TestDIVPSigningFailure(t *testing.T) {
	failure := errors.New("key access denied")
	for _, tc := range []struct {
		name    string
		signErr error
	}{
		{"wrong key", nil},
		{"store error", failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			options := x.walletOptions
			store := &diVPStore{AllocatingStore: x.keys, err: tc.signErr, private: fixture.As[ed25519.PrivateKey](fixture.Key(t, jose.EdDSA))}
			options.Keys = store
			holder, err := wallet.New(options)
			if err != nil {
				t.Fatal(err)
			}
			replaceIssuances(x.client, holder.Issuances())
			config := fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])
			config["cryptographic_binding_methods_supported"] = []string{"did:jwk"}
			config["proof_types_supported"] = map[string]any{"di_vp": map[string]any{"proof_signing_alg_values_supported": []string{dataintegrity.CryptosuiteEdDSARDFC2022}}}
			flow := x.authorized()
			err = flow.RequestCredentials(t.Context())
			if err == nil || errors.Is(err, ErrRefused) || x.credentialCalls != 0 || x.stored() != 0 {
				t.Fatalf("err=%v requests=%d stored=%d", err, x.credentialCalls, x.stored())
			}
			if tc.signErr != nil && !errors.Is(err, tc.signErr) {
				t.Fatalf("err=%v, want cause %v", err, tc.signErr)
			}
			if flow.issuance.State() != issuance.StateStarted {
				t.Fatalf("state=%v, want started issuance", flow.issuance.State())
			}
			store.err = nil
			store.private = nil
			if err := flow.RequestCredentials(t.Context()); err != nil || x.credentialCalls != 1 || x.stored() != 1 || len(x.keys.specs) != 1 {
				t.Fatalf("retry err=%v requests=%d stored=%d generated=%d", err, x.credentialCalls, x.stored(), len(x.keys.specs))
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

func TestDIDKeySelection(t *testing.T) {
	for _, row := range []struct {
		name       string
		methods    []string
		algorithms []key.Algorithm
		want       key.Algorithm
		method     string
	}{
		{"ES256", []string{"did:key"}, []key.Algorithm{key.AlgorithmES256}, key.AlgorithmES256, "did:key"},
		{"scan past EdDSA", []string{"did:key"}, []key.Algorithm{key.AlgorithmEdDSA, key.AlgorithmES256}, key.AlgorithmES256, "did:key"},
		{"EdDSA unsupported", []string{"did:key"}, []key.Algorithm{key.AlgorithmEdDSA}, "", ""},
		{"jwk preferred", []string{"did:key", "did:jwk", "jwk"}, []key.Algorithm{key.AlgorithmEdDSA}, key.AlgorithmEdDSA, "jwk"},
		{"did:jwk preferred", []string{"did:key", "did:jwk"}, []key.Algorithm{key.AlgorithmES256}, key.AlgorithmES256, "did:jwk"},
	} {
		t.Run(row.name, func(t *testing.T) {
			config := configuration{BindingMethods: row.methods, ProofTypes: map[string]proofMetadata{"jwt": {Algorithms: []string{"EdDSA", "ES256"}}}}
			proof, alg, err := selectKeyProof(config, row.algorithms, false)
			if row.want == "" {
				if !errors.Is(err, errors.ErrUnsupported) || errors.Is(err, key.ErrUnsupported) {
					t.Fatalf("error = %v", err)
				}
				return
			}
			if err != nil || proof.name != "jwt" || alg != row.want || jwtProofBinding(config, alg) != row.method {
				t.Fatalf("proof=%v alg=%s error=%v", proof, alg, err)
			}
		})
	}
}

func TestDIDKeyLifetime(t *testing.T) {
	for _, batch := range []int{1, 2} {
		t.Run(string(rune('0'+batch)), func(t *testing.T) {
			x := newIssuanceFixture(t)
			fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["cryptographic_binding_methods_supported"] = []string{"did:key"}
			x.invalidNonces = 1
			x.client.options.BatchSize = batch
			f := x.authorized()
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(x.keys.specs) != 1 || x.keys.specs[0].Use != key.UseCredentialBinding || x.stored() != batch || x.credentialCalls != 2 {
				t.Fatalf("generation=%v stored=%d requests=%d", x.keys.specs, x.stored(), x.credentialCalls)
			}
			for i := 0; i < batch; i++ {
				if x.proofHeaders[i].KeyID != x.proofHeaders[i+batch].KeyID {
					t.Fatal("retry replaced holder key")
				}
			}
		})
	}
}

func TestDIDKeyInvalidBoundRef(t *testing.T) {
	for _, row := range []struct {
		name      string
		algorithm key.Algorithm
		public    jose.SignatureAlgorithm
	}{
		{"empty public", key.AlgorithmES256, ""},
		{"wrong curve", key.AlgorithmES256, jose.ES384},
		{"wrong declared algorithm", key.AlgorithmES384, jose.ES256},
		{"wrong key type", key.AlgorithmES256, jose.EdDSA},
	} {
		t.Run(row.name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["cryptographic_binding_methods_supported"] = []string{"did:key"}
			f := x.authorized()
			var err error
			f.issuance, err = f.client.issuances.Begin(x.server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			ref := key.Ref{ID: "existing-bound-key", Algorithm: row.algorithm}
			if row.public != "" {
				raw, err := (jose.JSONWebKey{Key: fixture.Key(t, row.public).Public()}).MarshalJSON()
				if err != nil {
					t.Fatal(err)
				}
				ref.Public, err = key.ParsePublicKey(raw)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := f.issuance.BindKeys([]key.Ref{ref}); err != nil {
				if row.public == "" && x.credentialCalls == 0 && len(x.keys.specs) == 0 {
					return
				}
				t.Fatal(err)
			}
			err = f.RequestCredentials(t.Context())
			if err == nil || errors.Is(err, key.ErrUnsupported) || x.credentialCalls != 0 || len(x.keys.specs) != 0 || x.stored() != 0 {
				t.Fatalf("error=%v requests=%d generations=%d stored=%d", err, x.credentialCalls, len(x.keys.specs), x.stored())
			}
		})
	}
}

func TestDIDKeySignerCause(t *testing.T) {
	for _, cause := range []error{key.ErrCancelled, key.ErrInvalidated, key.ErrUnsupported} {
		t.Run(cause.Error(), func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.keys.AllocatingStore = &lockedCapabilitiesStore{AllocatingStore: x.keys.AllocatingStore, signErr: cause}
			fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["cryptographic_binding_methods_supported"] = []string{"did:key"}
			f := x.authorized()
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, cause) || x.credentialCalls != 0 || x.stored() != 0 {
				t.Fatalf("error=%v requests=%d stored=%d", err, x.credentialCalls, x.stored())
			}
		})
	}
}

func TestDIDKeyAvailableAlgorithms(t *testing.T) {
	for _, mode := range []string{"unsupported", "scan"} {
		t.Run(mode, func(t *testing.T) {
			x := newIssuanceFixture(t)
			store := &privateStore{AllocatingStore: x.keys.AllocatingStore, algorithms: []key.Algorithm{key.AlgorithmEdDSA}}
			if mode == "scan" {
				store.algorithms = append(store.algorithms, key.AlgorithmES256)
			}
			x.keys.AllocatingStore = store
			fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["cryptographic_binding_methods_supported"] = []string{"did:key"}
			flow := x.authorized()
			err := flow.RequestCredentials(t.Context())
			if mode == "scan" {
				if err != nil || x.stored() != 1 || len(x.keys.specs) != 1 || x.keys.specs[0].Algorithm != key.AlgorithmES256 {
					t.Fatalf("error=%v stored=%d specs=%v", err, x.stored(), x.keys.specs)
				}
				return
			}
			want := errors.ErrUnsupported
			if !errors.Is(err, want) || x.credentialCalls != 0 || len(x.keys.specs) != 0 || x.stored() != 0 {
				t.Fatalf("error=%v requests=%d generations=%d stored=%d", err, x.credentialCalls, len(x.keys.specs), x.stored())
			}
		})
	}
}

func TestDIDKeyJWTAttestation(t *testing.T) {
	for _, mode := range []string{"success", "missing attester", "different key", "wrong nonce", "missing expiry", "attester algorithm", "attester cancellation"} {
		t.Run(mode, func(t *testing.T) {
			x := newIssuanceFixture(t)
			calls := 0
			x.client.options.KeyAttester = keyAttester(t, func(r *KeyAttestationRequest, claims map[string]any) {
				calls++
				if len(r.Keys) != 1 || r.Nonce == "" || r.Audience != x.server.URL {
					t.Fatalf("key attestation request = %+v", r)
				}
				switch mode {
				case "different key":
					r.Keys[0] = publicFixtureKey(t)
				case "wrong nonce":
					claims["nonce"] = "other"
				case "missing expiry":
					delete(claims, "exp")
				}
			})
			algorithms := []string{"ES256", "EdDSA"}
			if mode == "attester algorithm" {
				algorithms = []string{"ES256"}
			}
			if mode == "missing attester" {
				x.client.options.KeyAttester = nil
			}
			if mode == "attester cancellation" {
				x.client.options.KeyAttester = keyAttestFunc(func(context.Context, KeyAttestationRequest) (string, error) { calls++; return "", key.ErrCancelled })
			}
			config := fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])
			config["cryptographic_binding_methods_supported"] = []string{"did:key"}
			config["proof_types_supported"] = map[string]any{"jwt": map[string]any{"proof_signing_alg_values_supported": algorithms, "key_attestations_required": map[string]any{}}}
			flow, err := x.receive()
			if mode == "missing attester" {
				if !errors.Is(err, wallet.ErrConfig) || x.credentialCalls != 0 || len(x.keys.specs) != 0 || x.stored() != 0 {
					t.Fatalf("selection=%v requests=%d generated=%d stored=%d", err, x.credentialCalls, len(x.keys.specs), x.stored())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := flow.RequestToken(t.Context(), ""); err != nil {
				t.Fatal(err)
			}
			err = flow.RequestCredentials(t.Context())
			if mode != "success" {
				want := ErrMalformed
				if mode == "attester cancellation" {
					want = key.ErrCancelled
				}
				if !errors.Is(err, want) || calls != 1 || x.credentialCalls != 0 || x.stored() != 0 {
					t.Fatalf("error=%v attester=%d requests=%d stored=%d", err, calls, x.credentialCalls, x.stored())
				}
				return
			}
			if err != nil || calls != 1 || x.credentialCalls != 1 || x.stored() != 1 || len(x.proofHeaders) != 1 || len(x.keys.specs) != 1 || x.keys.specs[0].Algorithm != key.AlgorithmES256 || x.keys.specs[0].Use != key.UseCredentialBinding {
				t.Fatalf("error=%v attester=%d requests=%d stored=%d keys=%v", err, calls, x.credentialCalls, x.stored(), x.keys.specs)
			}
			header := x.proofHeaders[0]
			if !strings.HasPrefix(header.KeyID, "did:key:") || header.JSONWebKey != nil || header.ExtraHeaders["x5c"] != nil {
				t.Fatalf("JWT binding header = %+v", header)
			}
			attestation, ok := header.ExtraHeaders["key_attestation"].(string)
			if !ok || attestation == "" {
				t.Fatal("JWT key_attestation missing")
			}
			t.Log("did:key JWT and key_attestation verified with the generated ES256 holder")
		})
	}
}
