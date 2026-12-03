package credentialproof

import (
	"context"
	"fmt"
	"reflect"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
)

// Verify resolves each proof locator, verifies the selected keys, and checks issuer agreement.
func Verify(ctx context.Context, raw []byte, r credential.ParsedCredential, rule credential.IssuerRule, p credential.Policy, subject credential.KeySubject, tm credential.VerificationTime, resolve func(context.Context, credential.ResolveRequest) (credential.IssuerKey, error), verify func(context.Context, []byte, []credential.IssuerKey) (credential.ProofVerification, error)) (credential.Verification, error) {
	if rule.KeyResolution == credential.KeyResolutionDID {
		for _, locator := range r.KeyLocators {
			if err := p.CheckDIDMethodAllowed(locator); err != nil {
				return credential.Verification{}, err
			}
		}
	}
	keys := make([]credential.IssuerKey, len(r.KeyLocators))
	for n, locator := range r.KeyLocators {
		resolved, err := resolve(ctx, credential.ResolveRequest{
			Time: tm, Subject: subject, Locator: locator, ClaimedIssuer: r.ClaimedIssuer,
		})
		if err != nil {
			return credential.Verification{}, fmt.Errorf("resolve proof %d: %w", n, err)
		}
		keys[n] = resolved
	}
	input := slices.Clone(keys)
	for i := range input {
		input[i] = keys[i].Clone()
	}
	proof, err := verify(ctx, raw, input)
	if err != nil {
		return credential.Verification{}, err
	}
	return verification(keys, proof)
}

func verification(keys []credential.IssuerKey, proof credential.ProofVerification) (credential.Verification, error) {
	if len(proof.Candidates) != len(keys) || len(keys) == 0 {
		return credential.Verification{}, fmt.Errorf("%w: %w: proof must select one candidate per locator", credential.ErrRefused, credential.ErrKeyResolution)
	}
	var thumbprint string
	for i, n := range proof.Candidates {
		if n < 0 || n >= len(keys[i].Candidates) {
			return credential.Verification{}, fmt.Errorf("%w: %w: proof %d selected candidate %d", credential.ErrRefused, credential.ErrKeyResolution, i, n)
		}
		if keys[i].KeyResolution != keys[0].KeyResolution || !reflect.DeepEqual(keys[i].Issuer, keys[0].Issuer) || keys[i].Root != keys[0].Root || !reflect.DeepEqual(keys[i].Authorities, keys[0].Authorities) {
			return credential.Verification{}, fmt.Errorf("%w: %w: proof set establishes different issuers or roots", credential.ErrRefused, credential.ErrKeyResolution)
		}
		thumb, err := keys[i].Candidates[n].Thumbprint()
		if err != nil {
			return credential.Verification{}, fmt.Errorf("resolved proof %d candidate: %w", i, err)
		}
		if i == 0 {
			thumbprint = thumb
		}
	}
	return credential.Verification{
		KeyResolution: keys[0].KeyResolution, Issuer: keys[0].Issuer, Root: keys[0].Root,
		Authorities: keys[0].Authorities, KeyThumbprint: thumbprint,
		Algorithm: proof.Algorithm, RawDigest: proof.RawDigest, Meta: proof.Meta,
		Display: proof.Display, ClaimDisplay: proof.ClaimDisplay, At: proof.At,
	}, nil
}
