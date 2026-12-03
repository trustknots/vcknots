package oid4vci

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
)

type attestationClaims struct {
	Issuer             string           `json:"iss"`
	Subject            string           `json:"sub"`
	Audience           jsontext.Value   `json:"aud"`
	IssuedAt           *int64           `json:"iat"`
	ExpiresAt          *int64           `json:"exp"`
	NotBefore          *int64           `json:"nbf"`
	Nonce              string           `json:"nonce"`
	Keys               []jsontext.Value `json:"attested_keys"`
	Storage            []string         `json:"key_storage"`
	UserAuthentication []string         `json:"user_authentication"`
	Confirmation       struct {
		JWK jsontext.Value `json:"jwk"`
	} `json:"cnf"`
}

// Attesters are configured host ports; the receiving AS or issuer authenticates their signatures.
func parseAttestation(token, typ string, now time.Time) (*jws.Message, attestationClaims, error) {
	message, err := jws.Parse(token, jws.Algorithms())
	if err != nil {
		return nil, attestationClaims{}, fmt.Errorf("%w: attestation: %w", ErrMalformed, err)
	}
	var claims attestationClaims
	if err := json.Unmarshal(message.UnverifiedPayload(), &claims); err != nil {
		return nil, claims, fmt.Errorf("%w: attestation claims: %w", ErrMalformed, err)
	}
	if message.Header.ExtraHeaders["typ"] != typ || claims.IssuedAt == nil || !now.IsZero() && (*claims.IssuedAt > now.Unix() || claims.ExpiresAt != nil && *claims.ExpiresAt <= now.Unix() || claims.NotBefore != nil && *claims.NotBefore > now.Unix()) {
		return nil, claims, fmt.Errorf("%w: attestation type or validity", ErrMalformed)
	}
	return message, claims, nil
}

func validateAttestationAudience(raw jsontext.Value, audience string) error {
	if raw == nil {
		return nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err == nil && value == audience {
		return nil
	}
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return fmt.Errorf("%w: attestation audience: %w", ErrMalformed, err)
	}
	if !slices.Contains(values, audience) {
		return fmt.Errorf("%w: attestation audience mismatch", ErrMalformed)
	}
	return nil
}

func attestationProtection(metadata proofMetadata) key.Protection {
	if metadata.Attestation == nil {
		return key.Protection{}
	}
	return key.Protection{Storage: slices.Clone(metadata.Attestation.Storage), UserAuthentication: slices.Clone(metadata.Attestation.UserAuthentication)}
}

func (f *Flow) attestKeys(ctx context.Context, metadata proofMetadata, refs []key.Ref, nonce string, requireExpiry bool) (string, error) {
	public := make([]key.PublicKey, len(refs))
	for i, ref := range refs {
		public[i] = ref.Public
	}
	token, err := f.client.options.KeyAttester.Attest(ctx, KeyAttestationRequest{Keys: public, Nonce: nonce, Audience: f.metadata.CredentialIssuer, Required: attestationProtection(metadata)})
	if err != nil {
		return "", err
	}
	message, claims, err := parseAttestation(token, "key-attestation+jwt", f.client.options.Now())
	if err != nil {
		return "", err
	}
	if !slices.Contains(metadata.Algorithms, message.Header.Algorithm) || requireExpiry && claims.ExpiresAt == nil {
		return "", fmt.Errorf("%w: attestation algorithm or expiration", ErrMalformed)
	}
	if err := validateAttestationAudience(claims.Audience, f.metadata.CredentialIssuer); err != nil {
		return "", err
	}
	if claims.Nonce != nonce {
		return "", fmt.Errorf("%w: key attestation nonce mismatch", ErrMalformed)
	}
	if len(claims.Keys) != len(refs) || len(refs) == 0 {
		return "", fmt.Errorf("%w: attested key count mismatch", ErrMalformed)
	}
	expected := make(map[string]bool, len(refs))
	for _, ref := range refs {
		thumbprint, err := ref.Public.Thumbprint()
		if err != nil {
			return "", fmt.Errorf("%w: bound key: %w", ErrMalformed, err)
		}
		expected[thumbprint] = true
	}
	for _, raw := range claims.Keys {
		public, err := key.ParsePublicKey(raw)
		if err != nil {
			return "", fmt.Errorf("%w: attested key: %w", ErrMalformed, err)
		}
		thumbprint, err := public.Thumbprint()
		if err != nil {
			return "", fmt.Errorf("%w: attested key: %w", ErrMalformed, err)
		}
		if !expected[thumbprint] {
			return "", fmt.Errorf("%w: attested key mismatch", ErrMalformed)
		}
		delete(expected, thumbprint)
	}
	required := attestationProtection(metadata)
	if len(expected) != 0 || !matchesProtection(required.Storage, claims.Storage) || !matchesProtection(required.UserAuthentication, claims.UserAuthentication) {
		return "", fmt.Errorf("%w: key attestation protection mismatch", ErrMalformed)
	}
	return token, nil
}

func matchesProtection(required, asserted []string) bool {
	return len(required) == 0 || slices.ContainsFunc(asserted, func(value string) bool { return slices.Contains(required, value) })
}

func signAttestationProof(ctx context.Context, f *Flow, config configuration, refs []key.Ref, nonce string) ([]any, error) {
	token, err := f.attestKeys(ctx, config.ProofTypes["attestation"], refs, nonce, false)
	if err != nil {
		return nil, err
	}
	return []any{token}, nil
}
