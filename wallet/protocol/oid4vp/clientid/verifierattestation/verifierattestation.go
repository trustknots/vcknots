// Package verifierattestation authenticates Verifiers using Verifier Attestation JWTs.
package verifierattestation

import (
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet/trust"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

// Options supplies the Verifier roots of trust.
type Options struct {
	Roots trust.RootsOfTrust
}

// Authenticator authenticates verifier_attestation request signatures.
type Authenticator struct {
	roots trust.RootsOfTrust
}

var _ oid4vp.VerifierAuthenticator = (*Authenticator)(nil)

// New constructs an Authenticator, refusing missing roots with errconfig.ErrConfig.
func New(o Options) (*Authenticator, error) {
	if errconfig.IsNilPort(o.Roots) {
		return nil, fmt.Errorf("%w: verifierattestation: roots are required", errconfig.ErrConfig)
	}
	return &Authenticator{roots: o.Roots}, nil
}

// Prefix returns the verifier_attestation Client Identifier Prefix.
func (a *Authenticator) Prefix() presentation.Prefix {
	return presentation.PrefixVerifierAttestation
}

// Authenticate authenticates the attestation, its subject and the request's proof of possession.
func (a *Authenticator) Authenticate(ctx context.Context, request oid4vp.SignedRequest, verification credential.VerificationTime) (presentation.Authentication, error) {
	if a == nil {
		return presentation.Authentication{}, fmt.Errorf("%w: verifierattestation: authenticator was not constructed", errconfig.ErrConfig)
	}
	roots, err := trust.LoadRoots(ctx, a.roots, credential.TrustPurposeVerifiers)
	if err != nil {
		return presentation.Authentication{}, fmt.Errorf("verifierattestation: roots: %w", err)
	}
	refused := presentation.Authentication{}
	subject, ok := strings.CutPrefix(request.ClientID, string(presentation.PrefixVerifierAttestation)+":")
	if !ok || subject == "" {
		return refused, fmt.Errorf("%w: verifierattestation: invalid client_id", presentation.ErrRefused)
	}
	header, err := request.ProtectedHeader()
	if err != nil {
		return refused, fmt.Errorf("verifierattestation: request header: %w", err)
	}
	var h struct {
		JWT string `json:"jwt"`
	}
	// JOSE requires ignoring unknown, non-critical header parameters.
	if err := json.Unmarshal(header, &h); err != nil {
		return refused, fmt.Errorf("%w: verifierattestation: request header: %w", presentation.ErrRefused, err)
	}
	if h.JWT == "" {
		return refused, fmt.Errorf("%w: verifierattestation: missing jwt header", presentation.ErrRefused)
	}
	attestation, err := jws.Parse(h.JWT, jws.Algorithms())
	if err != nil {
		return refused, fmt.Errorf("%w: verifierattestation: attestation: %w", presentation.ErrRefused, err)
	}
	if typ, ok := attestation.Header.ExtraHeaders[jose.HeaderType].(string); !ok || typ != "verifier-attestation+jwt" {
		return refused, fmt.Errorf("%w: verifierattestation: invalid attestation typ", presentation.ErrRefused)
	}
	var claims struct {
		Issuer       string         `json:"iss"`
		Subject      string         `json:"sub"`
		Expiry       jsontext.Value `json:"exp"`
		NotBefore    jsontext.Value `json:"nbf"`
		IssuedAt     jsontext.Value `json:"iat"`
		Confirmation struct {
			JWK jsontext.Value `json:"jwk"`
		} `json:"cnf"`
		RedirectURIs jsontext.Value `json:"redirect_uris"`
	}
	// OpenID4VP §12 requires ignoring unrecognized attestation claims.
	if err := json.Unmarshal(attestation.UnverifiedPayload(), &claims); err != nil {
		return refused, fmt.Errorf("%w: verifierattestation: claims: %w", presentation.ErrRefused, err)
	}
	if claims.Issuer == "" {
		return refused, fmt.Errorf("%w: verifierattestation: missing iss", presentation.ErrRefused)
	}
	keys, err := attesterKeys(roots, claims.Issuer)
	if err != nil {
		return refused, err
	}
	if err := verifySignature(attestation, keys); err != nil {
		return refused, err
	}
	if claims.Subject != subject {
		return refused, fmt.Errorf("%w: verifierattestation: sub does not match client_id", presentation.ErrRefused)
	}
	for _, date := range []struct {
		name string
		raw  jsontext.Value
	}{{"exp", claims.Expiry}, {"nbf", claims.NotBefore}, {"iat", claims.IssuedAt}} {
		if date.raw == nil && date.name != "exp" {
			continue
		}
		if err := oid4vp.VerifyNumericDate(date.raw, date.name, verification); err != nil {
			return refused, fmt.Errorf("verifierattestation: %w", err)
		}
	}
	if claims.RedirectURIs != nil && request.Origin == "" {
		var uris []string
		if err := json.Unmarshal(claims.RedirectURIs, &uris); err != nil {
			return refused, fmt.Errorf("%w: verifierattestation: redirect_uris: %w", presentation.ErrRefused, err)
		}
		if len(uris) == 0 || slices.Contains(uris, "") || !slices.Contains(uris, request.ResponseURI) {
			return refused, fmt.Errorf("%w: verifierattestation: response_uri not allowed by redirect_uris", presentation.ErrRefused)
		}
	}
	confirmation, err := key.ParsePublicKey(claims.Confirmation.JWK)
	if err != nil {
		return refused, fmt.Errorf("%w: verifierattestation: cnf.jwk: %w", presentation.ErrRefused, err)
	}
	compact := string(request.SigningInput) + "." + base64.RawURLEncoding.EncodeToString(request.Signature)
	signed, err := jws.Parse(compact, jws.Algorithms())
	if err != nil {
		return refused, fmt.Errorf("%w: verifierattestation: request: %w", presentation.ErrRefused, err)
	}
	if err := verifySignature(signed, []key.PublicKey{confirmation}); err != nil {
		return refused, fmt.Errorf("verifierattestation: cnf proof of possession: %w", err)
	}
	return presentation.Authentication{Prefix: presentation.PrefixVerifierAttestation, ClientID: request.ClientID, Root: claims.Issuer}, nil
}

func attesterKeys(roots []credential.RootOfTrust, issuer string) ([]key.PublicKey, error) {
	var keys []key.PublicKey
	for _, root := range roots {
		if root.Attester == nil || root.Attester.Issuer != issuer {
			continue
		}
		var set struct {
			Keys []jsontext.Value `json:"keys"`
		}
		// RFC 7517 permits additional JWK Set members.
		if err := json.Unmarshal(root.Attester.JWKS, &set); err != nil {
			return nil, fmt.Errorf("%w: verifierattestation: attester JWKS: %w", errconfig.ErrConfig, err)
		}
		if len(set.Keys) == 0 {
			return nil, fmt.Errorf("%w: verifierattestation: attester JWKS has no keys", errconfig.ErrConfig)
		}
		for _, raw := range set.Keys {
			public, err := key.ParsePublicKey(raw)
			if err != nil {
				return nil, fmt.Errorf("%w: verifierattestation: attester JWK: %w", errconfig.ErrConfig, err)
			}
			keys = append(keys, public)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: verifierattestation: untrusted attester %q", presentation.ErrRefused, issuer)
	}
	return keys, nil
}

func verifySignature(signed *jws.Message, keys []key.PublicKey) error {
	var causes []error
	for _, k := range keys {
		public, err := k.CryptoKey()
		if err != nil {
			return fmt.Errorf("verifierattestation: public key: %w", err)
		}
		if _, err := signed.Verify(public); err == nil {
			return nil
		} else {
			causes = append(causes, err)
		}
	}
	return fmt.Errorf("%w: verifierattestation: no trusted key verifies signature: %w", presentation.ErrRefused, errors.Join(causes...))
}
