package issuance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// HolderAllocation names the allocation that holds an issuance's holder keys.
// The issuance ID exists before the first key, so a retry names it again.
func HolderAllocation(id issuance.ID) key.AllocationID {
	return key.AllocationID("issuance/" + string(id) + "/holder")
}

// BindKeys allocates and binds the initial holder keys. A retry after a lost
// reply binds the same batch; a batch the issuance refuses is released.
func (s Service) BindKeys(ctx context.Context, is *issuance.Issuance, spec key.Spec) ([]key.Ref, error) {
	next, err := workingCopy(is)
	if err != nil {
		return nil, err
	}
	if err := next.CheckCanBindKeys(); err != nil {
		return nil, err
	}
	if s.Keys == nil {
		return nil, fmt.Errorf("%w: BindKeys requires a key store", errconfig.ErrConfig)
	}
	id, owner := HolderAllocation(next.ID()), storage.IssuanceKeyOwner(next.ID())
	refs, err := keycleanup.Allocate(ctx, s.Repository, s.Keys, id, owner, spec)
	if err != nil {
		return nil, err
	}
	if err := next.BindKeys(refs); err != nil {
		return nil, errors.Join(err, keycleanup.Abandon(context.WithoutCancel(ctx), s.Repository, s.Keys, id, owner))
	}
	*is = *next
	return refs, nil
}

// SignHolderProof signs and verifies a proof with the named bound key.
func (s Service) SignHolderProof(ctx context.Context, is *issuance.Issuance, id string, message []byte) ([]byte, error) {
	if s.Keys == nil {
		return nil, fmt.Errorf("%w: holder proof requires a key store", errconfig.ErrConfig)
	}
	if is == nil || is.State() != issuance.StateStarted {
		return nil, fmt.Errorf("%w: holder proof requires a started issuance", issuance.ErrTransition)
	}
	for _, ref := range is.BoundKeys() {
		if ref.ID == id {
			return ref.Signer(s.Keys)(ctx, message)
		}
	}
	return nil, fmt.Errorf("%w: key is not bound to this issuance", issuance.ErrBoundKey)
}

// Defer applies the transition using the Wallet clock.
func (s Service) Defer(is *issuance.Issuance, interval time.Duration) error {
	next, err := workingCopy(is)
	if err != nil {
		return err
	}
	if err := next.Defer(s.Now(), interval); err != nil {
		return err
	}
	*is = *next
	return nil
}

// Resume applies the transition using the Wallet clock.
func (s Service) Resume(is *issuance.Issuance) error {
	next, err := workingCopy(is)
	if err != nil {
		return err
	}
	if err := next.Resume(s.Now()); err != nil {
		return err
	}
	*is = *next
	return nil
}

// NextAttemptAt returns the retry time of a validated issuance.
func (s Service) NextAttemptAt(is *issuance.Issuance) (time.Time, bool, error) {
	next, err := workingCopy(is)
	if err != nil {
		return time.Time{}, false, err
	}
	at, ok := next.NextAttemptAt()
	return at, ok, nil
}

func workingCopy(is *issuance.Issuance) (*issuance.Issuance, error) {
	if is == nil || is.ID() == "" {
		return nil, fmt.Errorf("issuances: a constructed issuance is required")
	}
	return issuance.Restore(is.Record())
}
