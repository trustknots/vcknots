// Package static supplies fixed roots of trust by purpose.
package static

import (
	"bytes"
	"context"
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet/internal/porterr"

	"github.com/trustknots/vcknots/wallet/credential"
)

// RootsOfTrust holds the configured roots for each purpose.
// Its zero value supplies no roots.
type RootsOfTrust struct {
	roots map[credential.TrustPurpose][]credential.RootOfTrust
}

// New validates and copies roots so later caller changes cannot alter the configured trust.
func New(roots map[credential.TrustPurpose][]credential.RootOfTrust) (*RootsOfTrust, error) {
	r := &RootsOfTrust{roots: make(map[credential.TrustPurpose][]credential.RootOfTrust, len(roots))}
	for purpose, rs := range roots {
		for i, root := range rs {
			if err := root.Validate(purpose); err != nil {
				return nil, fmt.Errorf("root %d for purpose %d: %w", i, purpose, err)
			}
		}
		r.roots[purpose] = cloneRoots(rs)
	}
	return r, nil
}

// Roots returns an independent copy of the configured roots for purpose.
func (r *RootsOfTrust) Roots(ctx context.Context, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
	}
	return cloneRoots(r.roots[purpose]), nil
}

func cloneRoots(roots []credential.RootOfTrust) []credential.RootOfTrust {
	roots = slices.Clone(roots)
	for i := range roots {
		roots[i].Certificate = bytes.Clone(roots[i].Certificate)
		roots[i].Lists = slices.Clone(roots[i].Lists)
		if roots[i].Federation != nil {
			anchor := *roots[i].Federation
			anchor.JWKS = bytes.Clone(anchor.JWKS)
			roots[i].Federation = &anchor
		}
		if roots[i].Attester != nil {
			attester := *roots[i].Attester
			attester.JWKS = bytes.Clone(attester.JWKS)
			roots[i].Attester = &attester
		}
	}
	return roots
}
