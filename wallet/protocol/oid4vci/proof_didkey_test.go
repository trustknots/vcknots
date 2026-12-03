package oid4vci

import (
	"context"
	"errors"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/key"
)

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
			x.keys.Store = &lockedCapabilitiesStore{Store: x.keys.Store, signErr: cause}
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
			store := &privateStore{Store: x.keys.Store, algorithms: []key.Algorithm{key.AlgorithmEdDSA}}
			if mode == "scan" {
				store.algorithms = append(store.algorithms, key.AlgorithmES256)
			}
			x.keys.Store = store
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
