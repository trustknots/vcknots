//go:build vcknots_admission_candidate && !wasip1

package reference

import (
	"context"
	"time"

	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

func openProtectedBolt(ctx context.Context, path, namespace string, generation uint64, now func() time.Time) (storage.Repository, func() error, error) {
	repo, err := bolt.OpenProtectedIndexed(ctx, path, namespace, generation, now)
	if err != nil {
		return nil, nil, err
	}
	return repo, repo.Close, nil
}

// openCandidateBolt opens a successor image that decides admissions.
func openCandidateBolt(ctx context.Context, path string, create bool, now func() time.Time) (storage.Repository, func() error, error) {
	open := bolt.OpenCandidate
	if create {
		open = bolt.CreateCandidate
	}
	repo, err := open(ctx, path, now)
	if err != nil {
		return nil, nil, err
	}
	return repo, repo.Close, nil
}
