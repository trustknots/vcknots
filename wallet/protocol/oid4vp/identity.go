package oid4vp

import (
	"fmt"

	"github.com/trustknots/vcknots/wallet/presentation"
)

func authenticatedIdentity(claims []presentation.IdentityClaim) ([]presentation.IdentityClaim, error) {
	var out []presentation.IdentityClaim
	for _, c := range claims {
		if err := c.ValidateSource(); err != nil {
			return nil, fmt.Errorf("oid4vp: authenticator returned an unknown identity source %q: %w", c.Source, err)
		}
		out = append(out, c)
	}
	return out, nil
}
