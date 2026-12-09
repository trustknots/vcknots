//go:build vcknots_admission_candidate

// Package reference is the host-selected reference Repository: one Go store
// that serves a Wallet's whole Repository port. Only a candidate build has it.
package reference

import (
	"context"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"math"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/internal/handles"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

// Table holds the reference Repositories a host opens. A host that
// selects one forwards a Wallet's Repository port to Call, so one Go store
// owns every repository.* transaction of that Wallet: the ordinary methods
// and, at the candidate revision, the admission decisions. The table shares
// no state with an OpTable, and Call never reaches a Wallet, so serving a
// Wallet's callback never re-enters it.
//
// The host owns each reference: it chooses the store and its file, the clock
// and the writer generation, opens it before the Wallet that uses it and
// releases it after.
type Table struct {
	now     func() time.Time
	objects handles.Table
}

// NewTable returns a table whose references decide at now, the local clock
// the host chose; nil is time.Now. A reference opened with a fixture clock
// reads that clock instead.
func NewTable(now func() time.Time) *Table {
	if now == nil {
		now = time.Now
	}
	return &Table{now: now}
}

const (
	referenceOpenMethod          = "reference.open"
	referenceOpenProtectedMethod = "reference.open_protected"
	referenceReleaseMethod       = "reference.release"
	referenceSetClockMethod      = "reference.set_clock"
)

type (
	// referenceConfig is the input of reference.open.
	referenceConfig struct {
		RepositoryVersion int            `json:"repository_version"`
		Store             referenceStore `json:"store"`
		// WriterGeneration is the generation the host writes as; the
		// reference offers only the unfenced writer, generation 0.
		WriterGeneration uint64 `json:"writer_generation"`
		// Clock is host, the table's clock, or fixture: an instant that
		// only reference.set_clock moves, for tests that cross a binding.
		Clock referenceClock `json:"clock"`
	}
	referenceClock struct {
		Kind string `json:"kind"`
		// Now starts a fixture clock.
		Now time.Time `json:"now,omitzero"`
	}
	protectedConfig struct {
		referenceConfig
		Namespace string `json:"namespace"`
	}
	referenceInstant struct {
		Now time.Time `json:"now"`
	}
	referenceStore struct {
		// Kind is memory or bolt.
		Kind string `json:"kind"`
		// Path is the bolt file; Create requires that it not exist, and
		// otherwise it must.
		Path   string `json:"path,omitzero"`
		Create bool   `json:"create,omitzero"`
	}
	referenceHandle struct {
		Reference uint64 `json:"reference"`
	}
)

// exclusive is the whole capacity of a reference's uses, which a release
// takes.
const exclusive = math.MaxInt64

// reference is one open store. The table's handle is its only lifetime
// state: a use is admitted while the handle resolves, and a release ends
// the reference by freeing the handle.
type reference struct {
	// uses lets Repository calls and set_clock share the store, one unit
	// each, and lets a release wait for all of them: a waiting release
	// holds back later uses until it ends, and a stopped wait withdraws.
	uses  *semaphore.Weighted
	serve abi.HostFunc
	close func() error
	// fixture is the fixture clock, or nil for the table's clock.
	fixture *fixtureClock
}

// fixtureClock is an instant that set_clock replaces whole, so a decision
// reads it without waiting.
type fixtureClock struct{ now atomic.Pointer[time.Time] }

func newFixtureClock(now time.Time) *fixtureClock {
	c := &fixtureClock{}
	c.now.Store(&now)
	return c
}

func (c *fixtureClock) read() time.Time { return *c.now.Load() }

// Call answers reference.open (reference 0), reference.release,
// reference.set_clock and every repository.* method of an open reference. A
// reference's repository.* response is the Repository wire response of its
// revision.
//
// Each call stops at the earlier of ctx and the request's deadline_ms, which
// the transport clock measures, never the reference's clock. A call stopped
// before it starts has no effect. A wait (a release waiting for the calls
// in flight, a call or set_clock waiting behind a release) ends when the
// call stops, and the stop has no effect either, because nothing was done
// yet; the one exception is an open that created its file before the stop, which closes
// the store and hands out no handle, leaving the file for a reopen.
func (t *Table) Call(ctx context.Context, ref uint64, method string, data []byte) ([]byte, error) {
	if t == nil || t.now == nil {
		return nil, fmt.Errorf("%w: reference: use NewTable to configure the table", errconfig.ErrConfig)
	}
	repositoryCall := !isControl(method)
	var request abi.RepositoryRequest
	var err error
	if repositoryCall {
		err = abi.Unmarshal(data, &request)
	} else {
		err = abi.Unmarshal(data, &request.Request)
		if err == nil {
			err = objectInput(method, request.Input)
		}
	}
	if err != nil {
		return respond(nil, fmt.Errorf("%w: %s request: %w", credential.ErrMalformed, method, err))
	}
	if request.DeadlineMS != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, time.UnixMilli(request.DeadlineMS))
		defer cancel()
	}
	if err := stopped(ctx); err != nil {
		return respond(nil, err)
	}
	switch method {
	case referenceOpenMethod, referenceOpenProtectedMethod:
		var handle uint64
		if ref != 0 {
			err = fmt.Errorf("%w: %s takes reference 0", abi.ErrReference, method)
		} else {
			handle, err = t.open(ctx, request.Input, method == referenceOpenProtectedMethod)
		}
		if method == referenceOpenProtectedMethod && errors.Is(err, storage.ErrStaleWriter) {
			return abi.Marshal(abi.Response{Error: &abi.Error{Codes: []string{"stale_writer"}, Message: err.Error()}})
		}
		return respond(referenceHandle{Reference: handle}, err)
	case referenceReleaseMethod:
		var empty struct{}
		if err := abi.Unmarshal(request.Input, &empty); err != nil {
			return respond(nil, fmt.Errorf("%w: reference.release takes an empty input: %w", credential.ErrMalformed, err))
		}
		return respond(struct{}{}, t.release(ctx, ref))
	case referenceSetClockMethod:
		return respond(struct{}{}, t.setClock(ctx, ref, request.Input))
	}
	// A Repository call on a released reference finds no store: the Wallet
	// sees an unavailable Repository, a code its wire knows.
	gone := fmt.Errorf("%w: reference %d is not open", porterr.ErrUnavailable, ref)
	r, err := t.resolve(ref)
	if err != nil {
		return respond(nil, gone)
	}
	if err := r.enter(ctx, 1); err != nil {
		return respond(nil, err)
	}
	defer r.uses.Release(1)
	// A release that ended while this call waited freed the handle. The
	// lookup may wait on the table, so the stop is checked after it.
	if _, err := t.resolve(ref); err != nil {
		return respond(nil, gone)
	}
	if err := stopped(ctx); err != nil {
		return respond(nil, err)
	}
	answer, err := r.serve(ctx, method, data)
	if err != nil {
		// The host answered no response: a stop or a transport fault inside
		// the decision. Its caller still gets one.
		return respond(nil, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err))
	}
	return answer, nil
}

func isControl(method string) bool {
	return method == referenceOpenMethod || method == referenceOpenProtectedMethod || method == referenceReleaseMethod || method == referenceSetClockMethod
}

// objectInput requires a control call's input to be a JSON object; null and
// a missing input are refused.
func objectInput(method string, input jsontext.Value) error {
	if len(input) == 0 || input.Kind() != '{' {
		return fmt.Errorf("%s input must be an object", method)
	}
	return nil
}

// stopped refuses a call whose context ended as an unavailable Repository
// whose cause, deadline_exceeded or call_cancelled, the refusal codes carry.
//
// A deadline counts as passed by the transport clock even before its timer
// fires: a wasip1 guest may run on before the timer goroutine does. The
// reference's own clock never decides it.
func stopped(ctx context.Context) error {
	err := ctx.Err()
	if deadline, ok := ctx.Deadline(); err == nil && ok && !time.Now().Before(deadline) {
		err = context.DeadlineExceeded
	}
	return stoppedBy(err)
}

// stoppedBy refuses a call stopped by cause, a context error, as stopped
// does; a nil cause is no stop.
func stoppedBy(cause error) error {
	if cause == nil {
		return nil
	}
	return fmt.Errorf("%w: stopped before its effect: %w", porterr.ErrUnavailable, cause)
}

// enter waits for weight of r's uses until ctx stops. A use admitted
// after its caller stopped gives the weight back and is refused.
func (r *reference) enter(ctx context.Context, weight int64) error {
	if r.uses.Acquire(ctx, weight) != nil {
		// Acquire fails only once ctx has ended.
		return stopped(ctx)
	}
	if err := stopped(ctx); err != nil {
		r.uses.Release(weight)
		return err
	}
	return nil
}

func (t *Table) resolve(ref uint64) (*reference, error) {
	value, err := t.objects.Resolve(ref)
	if err != nil {
		return nil, err
	}
	return value.(*reference), nil //nolint:errcheck // Only open stores a *reference.
}

// setClock moves a fixture clock, forward or back, between calls.
func (t *Table) setClock(ctx context.Context, ref uint64, input jsontext.Value) error {
	var in referenceInstant
	if err := abi.Unmarshal(input, &in); err != nil {
		return err
	}
	if in.Now.IsZero() || in.Now.Location() != time.UTC {
		return fmt.Errorf("%w: reference.set_clock needs a UTC instant", credential.ErrSchema)
	}
	r, err := t.resolve(ref)
	if err != nil {
		return err
	}
	if r.fixture == nil {
		return fmt.Errorf("%w: reference %d reads the host clock", credential.ErrSchema, ref)
	}
	if err := r.enter(ctx, 1); err != nil {
		return err
	}
	defer r.uses.Release(1)
	// A release that ended while this call waited freed the handle, so
	// the move never reaches a reference opened after it. The lookup may
	// wait on the table, so the stop is checked after it.
	if _, err := t.resolve(ref); err != nil {
		return err
	}
	if err := stopped(ctx); err != nil {
		return err
	}
	r.fixture.now.Store(&in.Now)
	return nil
}

// release waits for the uses in flight, then frees the handle and closes
// the store. A release that stops while it waits, for the uses or for the
// handle table, leaves the handle and the store as they were, and a use
// waiting behind it proceeds. Of releases that overlap, the first to free
// the handle closes the store; the others find it freed and are refused, as
// is every later use.
func (t *Table) release(ctx context.Context, ref uint64) error {
	r, err := t.resolve(ref)
	if err != nil {
		return err
	}
	if err := r.enter(ctx, exclusive); err != nil {
		return err
	}
	defer r.uses.Release(exclusive)
	// Freeing the handle decides the release: the table checks the stop
	// under its own lock, so a stop that arrived while this release waited
	// for it leaves the handle valid. Once freed, the store is closed once,
	// a stop after that changes nothing, and a close that fails leaves the
	// handle freed.
	if err := t.objects.ReleaseContext(ctx, ref); err != nil {
		if errors.Is(err, abi.ErrReference) {
			return err
		}
		return stoppedBy(err)
	}
	if r.close == nil {
		return nil
	}
	return r.close()
}

func (t *Table) open(ctx context.Context, data []byte, protected bool) (uint64, error) {
	var config referenceConfig
	var namespace string
	if protected {
		var cfg protectedConfig
		if err := abi.Unmarshal(data, &cfg); err != nil {
			return 0, fmt.Errorf("%w: reference.open_protected: %w", credential.ErrMalformed, err)
		}
		config, namespace = cfg.referenceConfig, cfg.Namespace
		raw, err := hex.DecodeString(namespace)
		if err != nil || len(raw) != 16 || hex.EncodeToString(raw) != namespace || config.WriterGeneration == 0 || config.RepositoryVersion != abi.CandidateRevision ||
			config.Store.Kind != "bolt" || config.Store.Path == "" || config.Store.Create {
			return 0, fmt.Errorf("%w: reference.open_protected requires an existing bolt path and a trusted identity", credential.ErrSchema)
		}
	} else if err := abi.Unmarshal(data, &config); err != nil {
		return 0, err
	} else if config.WriterGeneration != 0 {
		return 0, fmt.Errorf("%w: writer generation %d: the reference offers only the unfenced writer", credential.ErrSchema, config.WriterGeneration)
	}
	candidate := config.RepositoryVersion == abi.CandidateRevision
	if config.RepositoryVersion != abi.RepositoryWireVersion && !candidate {
		return 0, fmt.Errorf("%w: repository_version %d is not served", credential.ErrSchema, config.RepositoryVersion)
	}
	r := &reference{uses: semaphore.NewWeighted(exclusive)}
	now := t.now
	switch config.Clock.Kind {
	case "host":
		if !config.Clock.Now.IsZero() {
			return 0, fmt.Errorf("%w: the host clock takes no instant", credential.ErrSchema)
		}
	case "fixture":
		if config.Clock.Now.IsZero() || config.Clock.Now.Location() != time.UTC {
			return 0, fmt.Errorf("%w: a fixture clock needs its first UTC instant", credential.ErrSchema)
		}
		r.fixture = newFixtureClock(config.Clock.Now)
		now = r.fixture.read
	default:
		return 0, fmt.Errorf("%w: unknown clock %q", credential.ErrSchema, config.Clock.Kind)
	}
	var repo storage.Repository
	var closeStore func() error
	var err error
	if protected {
		repo, closeStore, err = openProtectedBolt(ctx, config.Store.Path, namespace, config.WriterGeneration, now)
	} else {
		repo, closeStore, err = openReferenceStore(ctx, config.Store, candidate, now)
	}
	if err != nil {
		// A store that gave up waiting for its file lock names the caller's
		// stop as its cause only once the stop has happened: bbolt may give
		// up just short of the deadline, and then its own unavailable stays.
		if stop := stopped(ctx); stop != nil {
			return 0, stop
		}
		return 0, err
	}
	r.close = closeStore
	r.serve, err = abi.ReferenceHost(repo, config.RepositoryVersion)
	if err == nil {
		// Opening the store may have waited on its file lock. A stop found
		// now hands out no handle and closes the store, but a file it
		// created stays: the host checks it by reopening it with create
		// false, never by guessing it away.
		err = stopped(ctx)
	}
	var handle uint64
	if err == nil {
		handle, err = t.objects.Open(r)
	}
	if err != nil && closeStore != nil {
		_ = closeStore() //nolint:errcheck // The open error is the one reported.
	}
	return handle, err
}

// openReferenceStore opens the store a host chose. The returned close is nil
// for a store that holds no file.
func openReferenceStore(ctx context.Context, store referenceStore, candidate bool, now func() time.Time) (storage.Repository, func() error, error) {
	switch store.Kind {
	case "memory":
		if store.Path != "" || store.Create {
			return nil, nil, fmt.Errorf("%w: a memory store takes no path", credential.ErrSchema)
		}
		return mem.New(mem.WithClock(now)), nil, nil
	case "bolt":
		if store.Path == "" {
			return nil, nil, fmt.Errorf("%w: a bolt store needs a path", credential.ErrSchema)
		}
		if candidate {
			return openCandidateBolt(ctx, store.Path, store.Create, now)
		}
		return openOrdinaryBolt(ctx, store.Path, store.Create)
	default:
		return nil, nil, fmt.Errorf("%w: unknown store kind %q", credential.ErrSchema, store.Kind)
	}
}

// respond encodes one answer as a wire response with exactly one of output
// and error. A stopped call is a refusal whose message keeps the cause, so
// every entry answers in the Repository response shape.
func respond(value any, err error) ([]byte, error) {
	response := abi.Response{Error: abi.NewError(err)}
	if err == nil {
		if response.Output, err = abi.Marshal(value); err != nil {
			return nil, err
		}
	}
	return abi.Marshal(response)
}
