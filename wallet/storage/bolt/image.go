//go:build !wasip1

package bolt

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"

	"go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

// openTimeout is how long a candidate entry waits for the file lock when
// its caller set no deadline: the second Open waits. Its end is bbolt's
// timeout, not a stop of the caller.
const openTimeout = time.Second

// lockRetry is how often openImage tries a held lock again: far shorter
// than bbolt's own retry period, which would end a short wait early.
const lockRetry = 2 * time.Millisecond

// callerStopped refuses a call whose caller's ctx ended, keeping its cause
// visible to errors.Is.
func callerStopped(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: bolt: stopped by its caller: %w", porterr.ErrUnavailable, err)
	}
	return nil
}

// createTimeout bounds the one lock wait of a create: the time left before
// ctx's deadline, or openTimeout without one. bbolt owns the lock and may
// give up just short of it.
func createTimeout(ctx context.Context) time.Duration {
	deadline, ok := ctx.Deadline()
	if !ok {
		return openTimeout
	}
	return max(time.Until(deadline), time.Nanosecond)
}

// createFile creates a file at a path that must not exist and initializes
// it. The exclusive create succeeds for one caller only, and bbolt receives
// the descriptor created here, so no other file is initialized. A lock on
// the new file is held only by an open racing it; the create waits for it
// once, up to ctx's deadline, and never creates again, so a create that
// fails there leaves the empty file, which every later create and open
// refuses.
func createFile(ctx context.Context, path string, initialize func(*bbolt.Tx) error) (*Repository, error) {
	if err := callerStopped(ctx); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("%w: bolt: path exists", errconfig.ErrConfig)
		}
		return nil, fmt.Errorf("%w: bolt: create: %w", porterr.ErrUnavailable, err)
	}
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: bolt: create: %w", porterr.ErrUnavailable, errors.Join(err, file.Close()))
	}
	db, err := boltimage.OpenDescriptor(path, file, info, bbolt.Options{NoFreelistSync: true, Timeout: createTimeout(ctx)})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		if k, _ := tx.Cursor().First(); k != nil {
			return credential.ErrSchema
		}
		return initialize(tx)
	})
	if err != nil {
		return nil, fmt.Errorf("%w: bolt: initialize: %w", porterr.ErrUnavailable, errors.Join(err, db.Close()))
	}
	// A caller that stopped meanwhile gets no handle; the file it created
	// is complete and stays.
	if err := callerStopped(ctx); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	db.NoFreelistSync = false
	return &Repository{db: db}, nil
}

// openImage opens an existing image. It checks one descriptor of a nonempty
// regular file and gives that descriptor to bbolt, so it never creates,
// initializes or converts a file; validate refuses every other format, which
// stays unchanged. bbolt owns the file lock: while another holder has it,
// openImage tries again on a new descriptor until ctx ends, or for
// openTimeout without a deadline, and then returns bbolt's timeout.
func openImage(caller context.Context, path string, validate func(*bbolt.Tx) error) (*Repository, error) {
	if err := callerStopped(caller); err != nil {
		return nil, err
	}
	ctx := caller
	if _, ok := caller.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(caller, openTimeout)
		defer cancel()
	}
	var db *bbolt.DB
	for {
		file, info, err := boltimage.ExistingFile(path, true)
		if err != nil {
			return nil, err
		}
		// One try: a timeout below bbolt's retry period ends at once.
		db, err = boltimage.OpenDescriptor(path, file, info, bbolt.Options{NoFreelistSync: true, Timeout: time.Nanosecond})
		if err == nil {
			break
		}
		if !errors.Is(err, bolterrors.ErrTimeout) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			// The caller's stop, or else Open's timeout as bbolt gives it.
			if stop := callerStopped(caller); stop != nil {
				return nil, errors.Join(stop, err)
			}
			return nil, err
		case <-time.After(lockRetry):
		}
	}
	err := db.View(func(tx *bbolt.Tx) error {
		if tx.Bucket([]byte("CredentialStorage")) != nil {
			return ErrOldFormat
		}
		return validate(tx)
	})
	if err == nil {
		err = callerStopped(caller)
	}
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	db.NoFreelistSync = false
	return &Repository{db: db}, nil
}
