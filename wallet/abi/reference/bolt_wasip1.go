//go:build vcknots_admission_candidate && wasip1

package reference

import (
	"context"
	"fmt"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
)

// A wasip1 guest has no bolt store: its reference keeps state in memory.

func openOrdinaryBolt(context.Context, string, bool) (storage.Repository, func() error, error) {
	return nil, nil, fmt.Errorf("%w: a wasip1 reference has no bolt store", credential.ErrSchema)
}

func openCandidateBolt(context.Context, string, bool, func() time.Time) (storage.Repository, func() error, error) {
	return nil, nil, fmt.Errorf("%w: a wasip1 reference has no bolt store", credential.ErrSchema)
}

func openProtectedBolt(context.Context, string, string, uint64, func() time.Time) (storage.Repository, func() error, error) {
	return nil, nil, fmt.Errorf("%w: a wasip1 reference has no bolt store", credential.ErrSchema)
}
