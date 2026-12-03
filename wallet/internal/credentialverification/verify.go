// Package credentialverification verifies incoming credentials against Wallet policy.
package credentialverification

import (
	"context"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/internal/credentialproof"
	"github.com/trustknots/vcknots/wallet/key"
)

// Service verifies a received credential using the caller's configured ports.
type Service struct {
	Format           func(string) (format.Format, error)
	ResolveIssuer    func(context.Context, credential.IssuerRule, credential.ResolveRequest) (credential.IssuerKey, error)
	ResolveHolderDID func(context.Context, credential.ResolveRequest) (credential.IssuerKey, error)
	Status           func(context.Context, []credential.StatusReference, credential.IssuerRule, credential.Policy, credential.Verification, credential.VerificationTime) ([]credential.StatusCheck, error)
}

// Verify checks proof, issuer trust, holder binding and current status without storing the credential.
func (s Service) Verify(ctx context.Context, raw []byte, id string, e credential.Expectation, p credential.Policy, tm credential.VerificationTime) (credential.Credential, error) {
	f, err := s.Format(id)
	if err != nil {
		return credential.Credential{}, err
	}
	r, err := f.Parse(ctx, raw)
	if err != nil {
		return credential.Credential{}, fmt.Errorf("parse credential: %w", err)
	}
	rule, err := p.RuleFor(e.Issuance.CredentialIssuer)
	if err != nil {
		return credential.Credential{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	v, err := credentialproof.Verify(ctx, raw, r, rule, p, credential.KeySubjectCredentialIssuer, tm, func(ctx context.Context, request credential.ResolveRequest) (credential.IssuerKey, error) {
		return s.ResolveIssuer(ctx, rule, request)
	}, f.VerifyProof)
	if err != nil {
		return credential.Credential{}, fmt.Errorf("verify credential: %w", err)
	}
	var holderKeys []key.PublicKey
	if r.KeyBinding != nil && r.KeyBinding.Method == credential.KeyBindingMethodDID {
		holderKeys, err = s.resolveHolderKeys(ctx, r.KeyBinding.ID, p, tm)
		if err != nil {
			return credential.Credential{}, err
		}
	}
	checks, err := s.Status(ctx, r.Status, rule, p, v, tm)
	if err != nil {
		return credential.Credential{}, err
	}
	return credential.Accept(r, v, checks, p, e, tm.Now, holderKeys...)
}
