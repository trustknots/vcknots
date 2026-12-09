//go:build !wasip1

package bolt

import (
	"context"

	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
)

// ListPendingIssuanceEnds lists, once each in byte order, the issuances
// whose LookupIssuanceEnd has key work, from one validated view.
func (r *Repository) ListPendingIssuanceEnds(ctx context.Context) ([]issuance.ID, error) {
	var ids []issuance.ID
	err := r.view(ctx, func(s repository.State) { ids = repository.ListPendingIssuanceEnds(s) })
	return ids, err
}
