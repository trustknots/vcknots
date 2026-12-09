package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
)

// RecordUpdater supports reading and replacing one credential generation.
type RecordUpdater interface {
	Get(context.Context, credential.ID) (credential.Record, error)
	Put(context.Context, credential.Record, uint64) (uint64, error)
}

// UpdateRecord retries a versioned change until it commits or the context ends.
// change may run more than once. It must not change the raw credential.
func UpdateRecord(ctx context.Context, repo RecordUpdater, id credential.ID, change func(*credential.Record) error) (credential.Record, error) {
	var conflict error
	for {
		if err := ctx.Err(); err != nil {
			if conflict != nil {
				return credential.Record{}, fmt.Errorf("update %s: %w: %w", id, conflict, err)
			}
			return credential.Record{}, err
		}
		record, err := repo.Get(ctx, id)
		if err != nil {
			return credential.Record{}, recordUpdateError(ctx, id, err)
		}
		expect := record.Version
		raw := bytes.Clone(record.Raw)
		if err := change(&record); err != nil {
			return credential.Record{}, err
		}
		if !bytes.Equal(record.Raw, raw) {
			return credential.Record{}, fmt.Errorf("update %s: change altered raw credential", id)
		}
		version, err := repo.Put(ctx, record, expect)
		if errors.Is(err, ErrConflict) {
			conflict = err
			continue
		}
		if err != nil {
			return credential.Record{}, recordUpdateError(ctx, id, err)
		}
		record.Version = version
		return record, nil
	}
}

func recordUpdateError(ctx context.Context, id credential.ID, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("update %s: %w: %w", id, err, ctxErr)
	}
	return fmt.Errorf("update %s: %w", id, err)
}
