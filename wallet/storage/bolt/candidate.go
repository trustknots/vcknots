//go:build vcknots_admission_candidate && !wasip1

package bolt

import (
	"context"
	"errors"
	"time"

	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"

	"go.etcd.io/bbolt"
)

// Candidate is a store on a successor image that decides admissions. Only a
// candidate build has it; Open still never selects the successor route. Copies
// of the handle share the same open Repository.
type Candidate struct{ admissionRoute }

var errNoClock = errors.New("bolt: a candidate store needs a clock")

// CreateCandidate creates a successor image at a path that must not exist.
// clock is the host's clock, read once by each timed decision. Without a
// clock it touches no file. Every entry in this file waits for the file lock
// until ctx ends.
func CreateCandidate(ctx context.Context, path string, clock func() time.Time) (Candidate, error) {
	if clock == nil {
		return Candidate{}, errNoClock
	}
	r, err := createSuccessor(ctx, path)
	if err != nil {
		return Candidate{}, err
	}
	return Candidate{admissionRoute{Repository: r, clock: clock}}, nil
}

// OpenCandidate opens an existing successor image and refuses any other file
// unchanged. Without a clock it touches no file.
func OpenCandidate(ctx context.Context, path string, clock func() time.Time) (Candidate, error) {
	if clock == nil {
		return Candidate{}, errNoClock
	}
	r, err := openSuccessor(ctx, path)
	if err != nil {
		return Candidate{}, err
	}
	return Candidate{admissionRoute{Repository: r, clock: clock}}, nil
}

// Create creates a current image at a path that must not exist. Of callers
// racing on one path, exactly one succeeds. Only a candidate build has it,
// for a host that states whether it expects a new file.
func Create(ctx context.Context, path string) (*Repository, error) {
	return createFile(ctx, path, func(tx *bbolt.Tx) error {
		for _, name := range boltimage.SchemaBuckets(boltimage.SchemaVersion) {
			if _, err := tx.CreateBucket([]byte(name)); err != nil {
				return err
			}
		}
		return putMetadata(tx)
	})
}

// OpenExisting opens an existing current image. Unlike Open it never creates
// or initializes a file, and it refuses every other format unchanged.
func OpenExisting(ctx context.Context, path string) (*Repository, error) {
	return openImage(ctx, path, func(tx *bbolt.Tx) error {
		if err := boltimage.ValidateFormat(tx, boltimage.SchemaVersion); err != nil {
			return err
		}
		_, err := state(tx)
		return err
	})
}
