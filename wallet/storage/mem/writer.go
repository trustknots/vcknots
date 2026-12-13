package mem

import (
	"context"
	"math"

	"github.com/trustknots/vcknots/wallet/storage"
)

type writerKey struct{}

type writerIdentity struct {
	namespace  string
	generation uint64
}

func capturedWriter(ctx context.Context) writerIdentity {
	if identity, ok := ctx.Value(writerKey{}).(writerIdentity); ok {
		return identity
	}
	return writerIdentity{}
}

func (r *Repository) checkWriter(ctx context.Context) error {
	if r.sealed {
		return storage.ErrStaleWriter
	}
	captured := capturedWriter(ctx)
	if (r.admission == nil || r.admission.Generation == 0) && captured == (writerIdentity{}) {
		return nil
	}
	if r.admission == nil || captured != (writerIdentity{r.admission.Namespace, r.admission.Generation}) {
		return storage.ErrStaleWriter
	}
	return nil
}

// SealNextWriter closes the Repository to mutation and advances its epoch.
// A subsequent activation requires the identity held by the service owner.
func (r *Repository) SealNextWriter(ctx context.Context) (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := r.checkWriter(ctx); err != nil {
		return 0, err
	}
	a, err := r.admissionState()
	if err != nil {
		return 0, err
	}
	if a.Generation == math.MaxUint64 {
		return 0, storage.ErrStaleWriter
	}
	r.admission.Generation++
	r.sealed = true
	return r.admission.Generation, nil
}

// ActivateWriter enables the trusted identity and returns its context binder.
// The binder captures this epoch once, including when reused across calls.
func (r *Repository) ActivateWriter(ctx context.Context, namespace string, generation uint64) (func(context.Context) context.Context, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if generation == 0 || r.admission == nil || r.admission.Namespace != namespace || r.admission.Generation != generation {
		return nil, storage.ErrStaleWriter
	}
	r.sealed = false
	identity := writerIdentity{namespace, generation}
	return func(ctx context.Context) context.Context { return context.WithValue(ctx, writerKey{}, identity) }, nil
}
