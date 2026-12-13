package issuance

import (
	"context"
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// grantKeyAllocation names the allocation that holds one issuance flow's
// grant key for use, and the owner that may abandon it. The flow ID comes from
// the protocol client; the names are the Wallet's own.
func grantKeyAllocation(flow string, use key.Use) (key.AllocationID, string, error) {
	if err := storage.ValidateID(flow); err != nil {
		return "", "", fmt.Errorf("grant key flow: %w", err)
	}
	if use != key.UseDPoP && use != key.UseClientInstance {
		return "", "", fmt.Errorf("%w: grant keys are DPoP or client instance keys", credential.ErrMalformed)
	}
	name, err := use.MarshalText()
	if err != nil {
		return "", "", err
	}
	owner := storage.FlowKeyOwner(flow)
	return key.AllocationID(owner + "/" + string(name)), owner, nil
}

// AllocateGrantKey returns the one key flow uses for spec.Use. The allocation
// is recorded before the key exists, so a retry with the same flow and Spec
// returns the same key. The key becomes the grant's when a stored grant
// references it.
func (s Service) AllocateGrantKey(ctx context.Context, flow string, spec key.Spec) (key.Ref, error) {
	if spec.Count != 1 {
		return key.Ref{}, fmt.Errorf("%w: a flow allocates one grant key per use", credential.ErrMalformed)
	}
	id, owner, err := grantKeyAllocation(flow, spec.Use)
	if err != nil {
		return key.Ref{}, err
	}
	refs, err := keycleanup.Allocate(ctx, s.Repository, s.Keys, id, owner, spec)
	if err != nil {
		return key.Ref{}, err
	}
	return refs[0], nil
}

// AbandonGrantKey releases the key flow allocated for use unless a stored
// grant adopted it. keyID names the key the flow holds, or is empty when the
// flow requested a key but holds none. Without a recorded allocation it
// changes nothing: a held key then returns ErrNotFound, because its custody is
// unknown, while a requested key had none to release, because the allocation
// is recorded before any key exists. A key the allocation does not hold is
// refused and kept.
func (s Service) AbandonGrantKey(ctx context.Context, flow string, use key.Use, keyID string) error {
	if s.Keys == nil {
		return fmt.Errorf("%w: grant keys require a key store", errconfig.ErrConfig)
	}
	id, owner, err := grantKeyAllocation(flow, use)
	if err != nil {
		return err
	}
	a, ok, err := s.Repository.LookupKeyAllocation(ctx, id)
	if err != nil {
		return fmt.Errorf("find grant key allocation: %w", err)
	}
	if !ok {
		if keyID == "" {
			return nil
		}
		return fmt.Errorf("%w: no allocation records grant key %q", storage.ErrNotFound, keyID)
	}
	if keyID != "" && !slices.Contains(a.Keys, keyID) {
		return fmt.Errorf("%w: key %q is not the key allocation %q holds", storage.ErrConflict, keyID, id)
	}
	return keycleanup.Abandon(ctx, s.Repository, s.Keys, id, owner)
}
