package issuanceflow

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

// BindKeys generates and binds the initial holder keys, cleaning up rejected keys.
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
	refs, err := s.Keys.Generate(ctx, spec)
	if err != nil {
		return nil, err
	}
	if err := next.BindKeys(refs); err != nil {
		return nil, errors.Join(err, s.deleteKeys(context.WithoutCancel(ctx), refs))
	}
	*is = *next
	return refs, nil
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

func (s Service) deleteKeys(ctx context.Context, refs []key.Ref) error {
	if len(refs) == 0 {
		return nil
	}
	if s.Keys == nil {
		return fmt.Errorf("%w: bound keys require a key store", errconfig.ErrConfig)
	}
	ids := make([]string, len(refs))
	for n, ref := range refs {
		ids[n] = ref.ID
	}
	if err := s.Keys.Delete(ctx, ids...); err != nil {
		return fmt.Errorf("delete issuance keys: %w", err)
	}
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
