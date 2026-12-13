package credentialverification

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

func (s Service) resolveHolderKeys(ctx context.Context, id string, p credential.Policy, tm credential.VerificationTime) ([]key.PublicKey, error) {
	if s.ResolveHolderDID == nil {
		return nil, fmt.Errorf("%w: no public key resolver for %q", errconfig.ErrConfig, credential.KeyResolutionDID)
	}
	locator := credential.KeyLocator{KeyID: id, ProofPurpose: "authentication"}
	if err := p.CheckDIDMethodAllowed(locator); err != nil {
		return nil, err
	}
	resolved, err := s.ResolveHolderDID(ctx, credential.ResolveRequest{
		Time: tm, Subject: credential.KeySubjectHolder, Locator: locator,
	})
	if err != nil {
		if !errors.Is(err, errconfig.ErrConfig) && !errors.Is(err, porterr.ErrUnavailable) {
			err = fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
		}
		return nil, fmt.Errorf("resolve holder keys: %w", err)
	}
	if err := credentialproof.ValidateHolderCandidates(id, resolved); err != nil {
		return nil, err
	}
	return resolved.Candidates, nil
}
