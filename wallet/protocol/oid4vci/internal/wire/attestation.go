package wire

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/numericdate"
)

// ErrAttestationExpired reports an elapsed attestation expiration time.
var ErrAttestationExpired = errors.New("attestation expired")

// AttestationClaims describes the key or client claims in an attestation JWT.
type AttestationClaims struct {
	Expiry             *big.Rat         `json:"-"`
	Issuer             string           `json:"iss"`
	Subject            string           `json:"sub"`
	Audience           jsontext.Value   `json:"aud"`
	IssuedAt           jsontext.Value   `json:"iat"`
	ExpiresAt          jsontext.Value   `json:"exp"`
	NotBefore          jsontext.Value   `json:"nbf"`
	Nonce              string           `json:"nonce"`
	Keys               []jsontext.Value `json:"attested_keys"`
	Storage            []string         `json:"key_storage"`
	UserAuthentication []string         `json:"user_authentication"`
	Confirmation       struct {
		JWK jsontext.Value `json:"jwk"`
	} `json:"cnf"`
}

// ParseAttestation reads an attestation and checks its type and time claims.
// The receiving authorization server or issuer authenticates the signature.
func ParseAttestation(token, typ string, now time.Time) (*jws.Message, AttestationClaims, error) {
	message, err := jws.Parse(token, jws.Algorithms())
	if err != nil {
		return nil, AttestationClaims{}, fmt.Errorf("%w: attestation: %w", ErrMalformed, err)
	}
	var claims AttestationClaims
	if err := json.Unmarshal(message.UnverifiedPayload(), &claims); err != nil {
		return nil, claims, fmt.Errorf("%w: attestation claims: %w", ErrMalformed, err)
	}
	if message.Header.ExtraHeaders["typ"] != typ || claims.IssuedAt == nil ||
		(typ == "oauth-client-attestation+jwt" && claims.ExpiresAt == nil) {
		return nil, claims, fmt.Errorf("%w: attestation type or missing time claim", ErrMalformed)
	}
	for _, claim := range []struct {
		name string
		raw  jsontext.Value
	}{{"iat", claims.IssuedAt}, {"nbf", claims.NotBefore}, {"exp", claims.ExpiresAt}} {
		if claim.raw == nil {
			continue
		}
		date, err := numericdate.Parse(claim.raw)
		if err != nil {
			return nil, claims, fmt.Errorf("%w: attestation %s: %w", ErrMalformed, claim.name, err)
		}
		if claim.name == "exp" {
			claims.Expiry = date
		}
		// OpenID4VCI Appendix D.1 requires integer seconds for key attestation iat and exp.
		if typ == "key-attestation+jwt" && claim.name != "nbf" && (!date.IsInt() || !date.Num().IsInt64()) {
			return nil, claims, fmt.Errorf("%w: key attestation %s must be an integer", ErrMalformed, claim.name)
		}
		if now.IsZero() {
			continue
		}
		if err := numericdate.Verify(date, claim.name, now, 0); err != nil {
			if claim.name == "exp" && errors.Is(err, numericdate.ErrValidity) {
				return nil, claims, fmt.Errorf("%w: %w", ErrMalformed, ErrAttestationExpired)
			}
			return nil, claims, fmt.Errorf("%w: attestation %s: %w", ErrMalformed, claim.name, err)
		}
	}
	return message, claims, nil
}

// CheckAttestationAudience checks the audience claim when present.
func CheckAttestationAudience(raw jsontext.Value, audience string) error {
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
