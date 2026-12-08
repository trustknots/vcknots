package keycleanup

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// Ends finds terminal decisions with key work and acknowledges that work for
// one decision. Only explicit recovery uses it; a flow that already knows its
// issuance looks its decision up directly.
type Ends interface {
	ListPendingIssuanceEnds(context.Context) ([]issuance.ID, error)
	LookupIssuanceEnd(context.Context, issuance.ID) (storage.IssuanceEnd, bool, error)
	AcknowledgeIssuanceKeyDeletions(context.Context, storage.IssuanceKeyDeletions) error
}

// recoverIssuanceEnds finishes the key work recorded on terminal decisions,
// with no issuance handle. The listing only suggests decisions: each key is
// reserved, its decision read again, and only the roles it still holds there
// are removed and acknowledged. It continues past a failed key while ctx
// permits work and returns every error. It makes no issuance decision.
func recoverIssuanceEnds(ctx context.Context, repo RetirementRepository, ends Ends, keys Keys, attempts releaseAttempts) error {
	ids, err := ends.ListPendingIssuanceEnds(ctx)
	if err == nil {
		if err = storage.ValidatePendingIssuanceEnds(ids); err != nil {
			err = fmt.Errorf("%w: %w", credential.ErrSchema, err)
		}
	}
	if err != nil {
		// A failed or malformed listing is no authority for any ID it returned.
		return fmt.Errorf("list pending issuance ends: %w", err)
	}
	var errs []error
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		end, err := lookupEnd(ctx, ends, id)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		pending := slices.Concat(end.HolderKeys, end.GrantKeys)
		slices.Sort(pending)
		for _, k := range slices.Compact(pending) {
			if err := ctx.Err(); err != nil {
				return errors.Join(append(errs, err)...)
			}
			errs = append(errs, recoverEndKey(ctx, repo, ends, keys, id, k, attempts))
		}
	}
	return errors.Join(errs...)
}

// recoverEndKey removes one key under its cleanup reservation and
// acknowledges the roles the decision still records for it.
func recoverEndKey(ctx context.Context, repo RetirementRepository, ends Ends, keys Keys, id issuance.ID, k string, attempts releaseAttempts) error {
	done, err := repo.ReserveKeyCleanup(ctx, k)
	if err != nil {
		return fmt.Errorf("reserve terminal key: %w", err)
	}
	defer done()
	current, err := lookupEnd(ctx, ends, id)
	if err != nil {
		return err
	}
	ack := storage.IssuanceKeyDeletions{ID: id}
	if slices.Contains(current.HolderKeys, k) {
		ack.HolderKeys = []string{k}
	}
	if slices.Contains(current.GrantKeys, k) {
		ack.GrantKeys = []string{k}
	}
	if len(ack.HolderKeys)+len(ack.GrantKeys) == 0 {
		return nil
	}
	reserved := []string{k}
	if err := retireKeys(ctx, repo, keys, reserved, reserved, attempts); err != nil {
		return fmt.Errorf("terminal key: %w", err)
	}
	if err := ends.AcknowledgeIssuanceKeyDeletions(context.WithoutCancel(ctx), ack); err != nil {
		return fmt.Errorf("acknowledge terminal keys: %w", err)
	}
	return nil
}

// lookupEnd reads a stored terminal decision and refuses one that is not a
// valid retained decision for id, so no other value authorizes an effect.
func lookupEnd(ctx context.Context, ends Ends, id issuance.ID) (storage.IssuanceEnd, error) {
	end, ok, err := ends.LookupIssuanceEnd(ctx, id)
	if err != nil {
		return storage.IssuanceEnd{}, fmt.Errorf("read pending terminal keys: %w", err)
	}
	if !ok {
		// Decisions are retained, so a listed one that vanished is an inconsistency.
		return storage.IssuanceEnd{}, fmt.Errorf("%w: listed issuance end %q", storage.ErrNotFound, id)
	}
	if end.ID != id {
		return storage.IssuanceEnd{}, fmt.Errorf("%w: terminal result ID differs", credential.ErrSchema)
	}
	if end.NewDecision {
		return storage.IssuanceEnd{}, fmt.Errorf("%w: a lookup reported a new terminal decision", credential.ErrSchema)
	}
	if err := storage.ValidateIssuanceEnd(end); err != nil {
		return storage.IssuanceEnd{}, err
	}
	return end, nil
}
