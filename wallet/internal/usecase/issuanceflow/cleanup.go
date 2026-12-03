package issuanceflow

import (
	"context"

	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
)

func (s Service) deferGrantCleanup(ctx context.Context) {
	if err := keycleanup.DeleteRetired(ctx, s.Repository, s.Keys); err != nil {
		// Durable intent permits issuance to continue while key deletion is unavailable.
		s.Logger.WarnContext(ctx, "defer unused grant key deletion", "failures", 1, "error", "cleanup_failed")
	}
}
