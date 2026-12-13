package mem

import (
	"context"
	"errors"
	"math"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"pgregory.net/rapid"
)

type pausedWriter struct {
	context.Context
	arrived chan struct{}
	resume  chan struct{}
}

func (p *pausedWriter) Err() error {
	select {
	case <-p.arrived:
	default:
		close(p.arrived)
		<-p.resume
	}
	return p.Context.Err()
}

func TestDelayedWriterCutover(t *testing.T) {
	ctx := t.Context()
	r := New(WithClock(at(epoch)))
	request := initial(t, r, 1, epoch.Add(hour))
	policy := storage.AdmissionPolicy{Lifetime: hour}
	record := rec("new", "plain", "")
	mutations := []func(context.Context) error{
		func(ctx context.Context) error {
			_, err := r.AllocateAdmission(ctx, request, policy)
			return err
		},
		func(ctx context.Context) error {
			_, err := r.Add(ctx, []credential.Record{record}, storage.GrantWrite{}, "")
			return err
		},
	}
	pending := make([]*pausedWriter, len(mutations))
	results := make([]chan error, len(mutations))
	for i, mutate := range mutations {
		pending[i] = &pausedWriter{ctx, make(chan struct{}), make(chan struct{})}
		results[i] = make(chan error, 1)
		go func() { results[i] <- mutate(pending[i]) }()
		select {
		case <-pending[i].arrived:
		case err := <-results[i]:
			t.Fatalf("mutation returned early: %v", err)
		}
	}
	generation, err := r.SealNextWriter(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.ActivateWriter(ctx, "wrong", generation); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("activated the wrong namespace: %v", err)
	}
	if err := mutations[1](ctx); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("mutated the sealed namespace: %v", err)
	}
	bind, err := r.ActivateWriter(ctx, request.Namespace, generation)
	if err != nil {
		t.Fatal(err)
	}
	before := freeze(r)
	for i, p := range pending {
		close(p.resume)
		if err := <-results[i]; !errors.Is(err, storage.ErrStaleWriter) {
			t.Errorf("delayed mutation %d: %v", i, err)
		}
	}
	if !reflect.DeepEqual(before, freeze(r)) {
		t.Fatal("refused operations changed storage")
	}
	for _, mutate := range mutations {
		if err := mutate(bind(ctx)); err != nil {
			t.Fatal(err)
		}
	}
	other := New()
	if _, err := other.ActivateWriter(ctx, request.Namespace, generation); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("a fresh memory store resumed the previous identity: %v", err)
	}
}

func TestWriterFenceProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		r := New(WithClock(at(epoch)))
		ctx := rt.Context()
		namespace, err := r.AdmissionNamespace(ctx)
		if err != nil {
			rt.Fatal(err)
		}
		generation := rapid.SampledFrom([]uint64{1, 2, math.MaxUint64 - 1, math.MaxUint64}).Draw(rt, "epoch")
		active := rapid.Bool().Draw(rt, "ready")
		namespaceMatches := rapid.Bool().Draw(rt, "namespace matches")
		generationMatches := rapid.Bool().Draw(rt, "generation matches")
		r.admission.Generation, r.sealed = generation, !active
		captured := writerIdentity{namespace, generation}
		if !namespaceMatches {
			captured.namespace = "00000000000000000000000000000000"
		}
		if !generationMatches {
			captured.generation--
		}
		caller := context.WithValue(ctx, writerKey{}, captured)
		before := freeze(r)
		_, err = r.Add(caller, []credential.Record{rec("attempt", "property", "")}, storage.GrantWrite{}, "")
		if active && namespaceMatches && generationMatches {
			if err != nil || r.version != before.tables.version+1 {
				rt.Fatalf("current writer did not commit: %v", err)
			}
		} else if !errors.Is(err, storage.ErrStaleWriter) || !reflect.DeepEqual(before, freeze(r)) {
			rt.Fatalf("refused writer changed state or returned the wrong error: %v", err)
		}
		if generation == math.MaxUint64 && active {
			before := freeze(r)
			current := context.WithValue(ctx, writerKey{}, writerIdentity{namespace, generation})
			if _, err := r.SealNextWriter(current); !errors.Is(err, storage.ErrStaleWriter) || r.sealed || !reflect.DeepEqual(before, freeze(r)) {
				rt.Fatalf("exhaustion changed the epoch or readiness: %v", err)
			}
		}
	})
}
