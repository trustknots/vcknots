//go:build vcknots_admission_candidate && !wasip1

package bolt

import (
	"context"
	"errors"
	"time"

	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"go.etcd.io/bbolt"
)

// SealIndexed builds and validates a sealed copy of a admission candidate image.
// The caller manages exclusion of old deployments and the external epoch.
func SealIndexed(source, target string) error {
	return convertIndexedImage(source, target, true)
}

// SealNextWriter closes the active image and advances its writer epoch.
// The old handle remains bound to the previous epoch.
func (c Candidate) SealNextWriter(ctx context.Context) error {
	if err := c.Repository.validate(); err != nil {
		return err
	}
	return c.update(ctx, func(tx *bbolt.Tx) error {
		if c.writer.namespace == "" {
			return storage.ErrStaleWriter
		}
		if _, _, err := successorState(tx); err != nil {
			return err
		}
		return sealNext(tx, c.writer)
	})
}

// ActivateIndexed activates a verified sealed image for the trusted identity.
// Retrying activation of the same identity leaves an active image unchanged.
func ActivateIndexed(ctx context.Context, path, namespace string, generation uint64) error {
	captured := writerIdentity{namespace, generation}
	r, err := openImage(ctx, path, func(tx *bbolt.Tx) error {
		return validateIndexedWriter(tx, captured)
	})
	if err != nil {
		return err
	}
	r.layout = boltimage.IndexedSchema
	return errors.Join(r.activateIndexed(ctx, captured), r.Close())
}

func (r *Repository) activateIndexed(ctx context.Context, captured writerIdentity) error {
	err := r.transact(ctx, r.db.Update, func(tx *bbolt.Tx) error {
		if err := validateIndexedWriter(tx, captured); err != nil {
			return err
		}
		if writerPhase(tx) == "active" {
			return errNoWrite
		}
		return tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.WriterPhaseKey), []byte("active"))
	})
	if errors.Is(err, errNoWrite) {
		return nil
	}
	return err
}

// OpenProtectedIndexed binds an active image to the host's external identity.
func OpenProtectedIndexed(ctx context.Context, path, namespace string, generation uint64, clock func() time.Time) (Candidate, error) {
	if clock == nil {
		return Candidate{}, errNoClock
	}
	captured := writerIdentity{namespace, generation}
	r, err := openImage(ctx, path, func(tx *bbolt.Tx) error {
		if err := validateIndexedWriter(tx, captured); err != nil {
			return err
		}
		return checkWriter(tx, captured)
	})
	if err != nil {
		return Candidate{}, err
	}
	r.layout, r.writer = boltimage.IndexedSchema, captured
	return Candidate{admissionRoute{Repository: r, clock: clock}}, nil
}

func validateIndexedWriter(tx *bbolt.Tx, captured writerIdentity) error {
	if err := boltimage.ValidateFormat(tx, boltimage.IndexedSchema); err != nil {
		return err
	}
	if writerPhase(tx) == "" || captured.namespace == "" || captured.generation == 0 || storedWriter(tx) != captured {
		return storage.ErrStaleWriter
	}
	_, _, err := successorState(tx)
	return err
}
