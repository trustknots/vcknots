package mem

import (
	"context"

	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
)

// ListPendingIssuanceEnds lists, once each in byte order, the issuances
// whose LookupIssuanceEnd has key work, from one validated snapshot.
func (r *Repository) ListPendingIssuanceEnds(ctx context.Context) ([]issuance.ID, error) {
	s, err := r.read(ctx)
	if err != nil {
		return nil, err
	}
	return repository.ListPendingIssuanceEnds(s), nil
}
