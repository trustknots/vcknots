//go:build vcknots_admission_candidate && !wasip1

package reference

import (
	"context"

	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

// openOrdinaryBolt creates or reopens the current image as the host states:
// a create succeeds for one caller only, and a reopen never creates a file,
// so a mistyped path never starts an empty Wallet and a new Wallet never
// adopts an old file.
func openOrdinaryBolt(ctx context.Context, path string, create bool) (storage.Repository, func() error, error) {
	open := bolt.OpenExisting
	if create {
		open = bolt.Create
	}
	repo, err := open(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	return repo, repo.Close, nil
}
