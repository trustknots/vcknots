// Package deletecredential coordinates the removal of held credentials.
package deletecredential

import (
	"context"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
	"github.com/trustknots/vcknots/wallet/storage"
)

// Repository retires a credential and coordinates cleanup of its unused keys.
type Repository interface {
	keycleanup.Repository
	Get(context.Context, credential.ID) (credential.Record, error)
	RetireCredential(context.Context, credential.ID, uint64) error
}

// Delete removes a record and its last reference to a holder key.
func Delete(ctx context.Context, repo Repository, keys keycleanup.KeyDeleter, id credential.ID) (credential.DeletionEvent, error) {
	if err := keycleanup.DeleteRetired(ctx, repo, keys); err != nil {
		return credential.DeletionEvent{}, err
	}
	record, err := repo.Get(ctx, id)
	if errors.Is(err, storage.ErrNotFound) {
		return credential.DeletionEvent{ID: id}, nil
	}
	if err != nil {
		return credential.DeletionEvent{}, fmt.Errorf("delete credential: %w", err)
	}
	if record.BoundKey != "" && keys == nil {
		return credential.DeletionEvent{}, fmt.Errorf("%w: bound credential requires key store", errconfig.ErrConfig)
	}
	if err := repo.RetireCredential(ctx, id, record.AddedVersion); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return credential.DeletionEvent{}, fmt.Errorf("delete credential: %w", err)
	}
	return credential.DeletionEvent{ID: id, Dataset: record.Dataset}, keycleanup.DeleteRetired(context.WithoutCancel(ctx), repo, keys)
}
