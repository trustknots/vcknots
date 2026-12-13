package abi

import (
	"context"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// pendingEndsMethod lists the terminal decisions that still owe key work. Only
// the candidate revision carries it; an ordinary Repository is never asked.
const pendingEndsMethod = "repository.list_pending_issuance_ends"

type pendingEndsInput struct{}

// pendingEndsOutput is a non-null array of distinct, valid issuance IDs in
// UTF-8 byte order.
type pendingEndsOutput []issuance.ID

func (o *pendingEndsOutput) validate() error {
	if *o == nil {
		return fmt.Errorf("%w: pending issuance ends must be an array", credential.ErrMalformed)
	}
	if err := storage.ValidatePendingIssuanceEnds(*o); err != nil {
		return fmt.Errorf("%w: %w", credential.ErrMalformed, err)
	}
	return nil
}

// ListPendingIssuanceEnds asks the host for the terminal decisions with key
// work. A refusal, an unknown method included, is an error and never an
// empty list.
func (p *admissionRepository) ListPendingIssuanceEnds(ctx context.Context) ([]issuance.ID, error) {
	var out pendingEndsOutput
	err := p.decide(ctx, func() error { return p.wire.call(ctx, p.host, pendingEndsMethod, pendingEndsInput{}, &out) })
	if err != nil {
		return nil, err
	}
	return out, nil
}

// servePendingEnds answers the listing from the host's own Repository.
func servePendingEnds(ctx context.Context, repo hostRepository) (pendingEndsOutput, error) {
	ids, err := repo.ListPendingIssuanceEnds(ctx)
	if err != nil {
		return nil, err
	}
	return append(pendingEndsOutput{}, ids...), nil
}
