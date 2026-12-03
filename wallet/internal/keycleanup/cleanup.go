// Package keycleanup processes durable cleanup of retired holder and grant keys.
package keycleanup

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/key"
)

// Repository coordinates acknowledgement of retired keys.
type Repository interface {
	ListGrantKeys(context.Context) ([]string, error)
	ReserveKeyCleanup(context.Context, string) (func(), error)
	List(context.Context) ([]credential.Record, error)
	DeleteGrantKey(context.Context, string) error
}

// KeyDeleter removes the unused keys.
type KeyDeleter interface {
	Delete(context.Context, ...string) error
}

// DeleteRetired deletes keys with durable cleanup intents, then acknowledges them.
func DeleteRetired(ctx context.Context, repo Repository, keys KeyDeleter) error {
	ids, err := repo.ListGrantKeys(ctx)
	if err != nil {
		return fmt.Errorf("list retired keys: %w", err)
	}
	for _, id := range ids {
		if err := deleteRetiredKey(ctx, repo, keys, id); err != nil {
			return err
		}
	}
	return nil
}

func deleteRetiredKey(ctx context.Context, repo Repository, keys KeyDeleter, id string) error {
	release, err := repo.ReserveKeyCleanup(ctx, id)
	if err != nil {
		return fmt.Errorf("reserve retired key: %w", err)
	}
	defer release()
	pending, err := repo.ListGrantKeys(ctx)
	if err != nil {
		return fmt.Errorf("list retired keys: %w", err)
	}
	if !slices.Contains(pending, id) {
		return nil
	}
	records, err := repo.List(ctx)
	if err != nil {
		return fmt.Errorf("check live references to retired key: %w", err)
	}
	// Old repositories could queue a grant key still used by a holder record.
	if slices.ContainsFunc(records, func(record credential.Record) bool {
		return record.BoundKey == id
	}) {
		return nil
	}
	if keys == nil {
		return fmt.Errorf("%w: retired key deletion requires a key store", errconfig.ErrConfig)
	}
	if err := keys.Delete(ctx, id); err != nil && !errors.Is(err, key.ErrInvalidated) {
		return fmt.Errorf("delete retired key: %w", err)
	}
	if err := repo.DeleteGrantKey(context.WithoutCancel(ctx), id); err != nil {
		return fmt.Errorf("acknowledge retired key deletion: %w", err)
	}
	return nil
}
