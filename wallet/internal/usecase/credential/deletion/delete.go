// Package deletecredential coordinates the removal of held credentials.
package deletion

import (
	"context"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
)

// Repository reads a credential and retires the generation it read.
type Repository interface {
	Get(context.Context, credential.ID) (credential.Record, error)
	RetireCredential(context.Context, credential.ID, uint64) error
}

// Delete removes the generation of id it reads. The Repository records the
// retirement of every key that loses its last reference in the same change;
// Delete calls no key store.
func Delete(ctx context.Context, repo Repository, id credential.ID) (credential.DeletionEvent, error) {
	record, err := repo.Get(ctx, id)
	if errors.Is(err, storage.ErrNotFound) {
		return credential.DeletionEvent{ID: id}, nil
	}
	if err != nil {
		return credential.DeletionEvent{}, fmt.Errorf("delete credential: %w", err)
	}
	if err := repo.RetireCredential(ctx, id, record.AddedVersion); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return credential.DeletionEvent{}, fmt.Errorf("delete credential: %w", err)
	}
	return credential.DeletionEvent{ID: id, Dataset: record.Dataset}, nil
}
