package presentation

import (
	"context"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/credentialproof"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/key"
)

func (p Service) resolveHolder(ctx context.Context, c credential.Credential, now credential.VerificationTime) (*key.Ref, string, error) {
	binding := c.ParsedCredential().KeyBinding
	if binding == nil {
		return nil, "", credential.ErrKeyBinding
	}
	public := binding.Public
	method := ""
	if binding.Method == credential.KeyBindingMethodDID {
		saved := c.HolderPublic()
		if saved == nil {
			return nil, "", credential.ErrKeyBinding
		}
		public = *saved
		locator := credential.KeyLocator{KeyID: binding.ID, ProofPurpose: "authentication"}
		if err := p.CredentialPolicy.CheckDIDMethodAllowed(locator); err != nil {
			return nil, "", err
		}
		if p.ResolveHolderDID == nil {
			return nil, "", fmt.Errorf("%w: no public key resolver for %q", errconfig.ErrConfig, credential.KeyResolutionDID)
		}
		resolved, err := p.ResolveHolderDID(ctx, credential.ResolveRequest{Time: now, Subject: credential.KeySubjectHolder, Locator: locator})
		if err != nil {
			switch {
			case errors.Is(err, errconfig.ErrConfig), errors.Is(err, porterr.ErrUnavailable):
			case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
				err = fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
			case errors.Is(err, credential.ErrRefused):
				err = fmt.Errorf("%w: %w", credential.ErrKeyBinding, err)
			default:
				err = fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
			}
			return nil, "", fmt.Errorf("resolve presentation holder: %w", err)
		}
		if err := credentialproof.ValidateHolderCandidates(binding.ID, resolved); err != nil {
			return nil, "", err
		}
		thumb, err := public.Thumbprint()
		if err != nil {
			return nil, "", err
		}
		for i, candidate := range resolved.Candidates {
			got, err := candidate.Thumbprint()
			if err != nil {
				return nil, "", err
			}
			if got == thumb && (method == "" || resolved.CandidateIDs[i] < method) {
				method = resolved.CandidateIDs[i]
			}
		}
		if method == "" {
			return nil, "", fmt.Errorf("%w: %w: admitted key is no longer authenticated", credential.ErrRefused, credential.ErrKeyBinding)
		}
	}
	crypto, err := public.CryptoKey()
	if err != nil {
		return nil, "", err
	}
	algorithm, err := key.AlgorithmOf(crypto)
	if err != nil {
		return nil, "", err
	}
	return &key.Ref{ID: c.BoundKey(), Public: public, Algorithm: algorithm}, method, nil
}
