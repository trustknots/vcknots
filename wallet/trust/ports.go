// Package trust defines the ports for obtaining trust roots and resolving keys.
package trust

import (
	"context"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
)

// KeyResolver resolves issuer or holder key candidates through one mechanism; configuration failures return ErrConfig.
// Definitive locator, material or relationship failures return ErrRefused; fetch failures return ErrUnavailable.
// All retain causes. Holder presentation adds ErrKeyBinding to refusals; admission retains its unavailable mapping.
type KeyResolver interface {
	KeyResolution() credential.KeyResolution
	Resolve(ctx context.Context, request credential.ResolveRequest) (credential.IssuerKey, error)
}

// RootsOfTrust returns the roots configured for a purpose; an empty answer means none are configured.
// Readers use LoadRoots: source ErrConfig is preserved, other failures become ErrUnavailable, and empty answers or invalid roots are ErrConfig with the cause and an invalid root's index.
type RootsOfTrust interface {
	Roots(ctx context.Context, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error)
}

// LoadRoots refuses empty or invalid roots with errconfig.ErrConfig and source failures with porterr.ErrUnavailable, preserving source errconfig.ErrConfig.
// Errors retain their cause and identify an invalid root's index.
func LoadRoots(ctx context.Context, source RootsOfTrust, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	if source == nil {
		return nil, fmt.Errorf("%w: roots source is required", errconfig.ErrConfig)
	}
	roots, err := source.Roots(ctx, purpose)
	if err != nil {
		if errors.Is(err, errconfig.ErrConfig) || errors.Is(err, porterr.ErrUnavailable) {
			return nil, fmt.Errorf("roots for %s: %w", purpose, err)
		}
		return nil, fmt.Errorf("%w: roots for %s: %w", porterr.ErrUnavailable, purpose, err)
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("%w: no roots for %s", errconfig.ErrConfig, purpose)
	}
	for i, root := range roots {
		if err := root.Validate(purpose); err != nil {
			return nil, fmt.Errorf("root %d: %s: %w", i, purpose, err)
		}
	}
	return roots, nil
}
