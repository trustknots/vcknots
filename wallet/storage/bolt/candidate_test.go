//go:build vcknots_admission_candidate && !wasip1

package bolt

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/repotest"

	"go.etcd.io/bbolt"
)

func TestCandidateKeepsTheAdmissionContract(t *testing.T) {
	repotest.TestAdmission(t, func(t *testing.T, clock func() time.Time) storage.AdmissionRepository {
		c, err := CreateCandidate(t.Context(), filepath.Join(t.TempDir(), "candidate.db"), clock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeDB(t, c.db) })
		return c
	})
}

// A candidate store reopens the image it created, and refuses an ordinary
// image and a missing clock without changing them.
func TestCandidateReopensOnlyItsImage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "candidate.db")
	c, err := CreateCandidate(t.Context(), path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := c.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateCandidate(t.Context(), path, time.Now); err == nil {
		t.Fatal("create replaced an existing image")
	}
	if _, err := OpenCandidate(t.Context(), path, nil); err == nil {
		t.Fatal("a candidate without a clock opened")
	}
	missing := filepath.Join(dir, "missing.db")
	if _, err := CreateCandidate(t.Context(), missing, nil); err == nil {
		t.Fatal("a candidate without a clock was created")
	}
	if _, err := os.Stat(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused create touched its file: %v", err)
	}
	again, err := OpenCandidate(t.Context(), path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := again.AdmissionNamespace(t.Context()); err != nil || got != namespace {
		t.Fatalf("namespace = %q, %v; want %q", got, err, namespace)
	}
	closeDB(t, again.db)
	ordinary, err := Open(filepath.Join(dir, "ordinary.db"))
	if err != nil {
		t.Fatal(err)
	}
	closeDB(t, ordinary.db)
	if _, err := OpenCandidate(t.Context(), filepath.Join(dir, "ordinary.db"), time.Now); err == nil {
		t.Fatal("a candidate opened an ordinary image")
	}
}

// Of creators racing on one path exactly one succeeds, for the current and
// the successor image alike.
func TestCreateSucceedsOnce(t *testing.T) {
	for name, create := range map[string]func(string) (interface{ Close() error }, error){
		"current":   func(p string) (interface{ Close() error }, error) { return Create(t.Context(), p) },
		"successor": func(p string) (interface{ Close() error }, error) { return CreateCandidate(t.Context(), p, time.Now) },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "wallet.db")
			const racers = 8
			var wg sync.WaitGroup
			results := make(chan interface{ Close() error }, racers)
			for range racers {
				wg.Go(func() {
					if r, err := create(path); err == nil {
						results <- r
					}
				})
			}
			wg.Wait()
			close(results)
			created := 0
			for r := range results {
				created++
				if err := r.Close(); err != nil {
					t.Error(err)
				}
			}
			if created != 1 {
				t.Fatalf("%d creators succeeded", created)
			}
		})
	}
}

// Create never adopts a file that exists, even an empty one, and leaves it
// unchanged.
func TestCreateRefusesAnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, create := range map[string]func() error{
		"current":   func() error { _, err := Create(t.Context(), path); return err },
		"successor": func() error { _, err := CreateCandidate(t.Context(), path, time.Now); return err },
	} {
		if err := create(); err == nil {
			t.Fatalf("%s create adopted an existing file", name)
		}
		if info, err := os.Stat(path); err != nil || info.Size() != 0 {
			t.Fatalf("%s create changed the existing file: %v, %v", name, info, err)
		}
	}
}

// OpenExisting creates no file and opens only a current image.
func TestOpenExistingCreatesNothing(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.db")
	if _, err := OpenExisting(t.Context(), missing); err == nil {
		t.Fatal("opened a missing file")
	}
	if _, err := os.Stat(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused open touched its file: %v", err)
	}
	empty := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExisting(t.Context(), empty); err == nil {
		t.Fatal("opened an empty file")
	}
	if info, err := os.Stat(empty); err != nil || info.Size() != 0 {
		t.Fatalf("a refused open changed the empty file: %v, %v", info, err)
	}
	successor := filepath.Join(dir, "successor.db")
	c, err := CreateCandidate(t.Context(), successor, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	closeDB(t, c.db)
	if _, err := OpenExisting(t.Context(), successor); err == nil {
		t.Fatal("opened a successor image as current")
	}
	path := filepath.Join(dir, "wallet.db")
	created, err := Create(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	closeDB(t, created.db)
	again, err := OpenExisting(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDB(t, again.db) })
	repotest.TestRepository(t, again)
}

// An open waits for a held file lock until its deadline, retrying sooner
// than bbolt's own retry period: a lock freed before the deadline is taken,
// and a lock held past it fails only once the deadline has passed.
func TestCandidateEntriesWaitForTheFileLock(t *testing.T) {
	const deadline = 40 * time.Millisecond
	images := map[string]struct {
		create func(context.Context, string) (io.Closer, error)
		open   func(context.Context, string) (io.Closer, error)
	}{
		"current": {
			create: func(ctx context.Context, p string) (io.Closer, error) { return Create(ctx, p) },
			open:   func(ctx context.Context, p string) (io.Closer, error) { return OpenExisting(ctx, p) },
		},
		"successor": {
			create: func(ctx context.Context, p string) (io.Closer, error) { return CreateCandidate(ctx, p, time.Now) },
			open:   func(ctx context.Context, p string) (io.Closer, error) { return OpenCandidate(ctx, p, time.Now) },
		},
	}
	for name, image := range images {
		t.Run(name+": a lock freed before the deadline", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "wallet.db")
			holder, err := image.create(t.Context(), path)
			if err != nil {
				t.Fatal(err)
			}
			release := sync.OnceFunc(func() {
				if err := holder.Close(); err != nil {
					t.Error(err)
				}
			})
			t.Cleanup(release)
			waited := false
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			r, err := image.open(lockWaitContext{Context: ctx, onWait: func() {
				waited = true
				release()
			}}, path)
			if err != nil {
				t.Fatalf("open after releasing the held lock: %v", err)
			}
			closeAtCleanup(t, r)
			if !waited {
				t.Fatal("open did not wait for the held lock")
			}
		})
		t.Run(name+": a lock held without a deadline", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "wallet.db")
			holder, err := image.create(t.Context(), path)
			if err != nil {
				t.Fatal(err)
			}
			closeAtCleanup(t, holder)
			begun := time.Now()
			if _, err := image.open(t.Context(), path); !errors.Is(err, porterr.ErrUnavailable) {
				t.Fatalf("an open of a held lock = %v", err)
			}
			if waited := time.Since(begun); waited < openTimeout || waited > 2*openTimeout {
				t.Fatalf("an open without a deadline waited %v, not Open's %v", waited, openTimeout)
			}
		})
		t.Run(name+": a lock held past the deadline", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "wallet.db")
			holder, err := image.create(t.Context(), path)
			if err != nil {
				t.Fatal(err)
			}
			closeAtCleanup(t, holder)
			ctx, cancel := context.WithTimeout(t.Context(), deadline)
			defer cancel()
			begun := time.Now()
			if _, err := image.open(ctx, path); !errors.Is(err, porterr.ErrUnavailable) {
				t.Fatalf("an open of a held lock = %v", err)
			}
			if waited := time.Since(begun); waited < deadline {
				t.Fatalf("the open gave up after %v, before its deadline of %v", waited, deadline)
			}
		})
	}
}

// openImage evaluates Done after a failed lock attempt with a caller deadline.
type lockWaitContext struct {
	context.Context
	onWait func()
}

func (c lockWaitContext) Done() <-chan struct{} {
	c.onWait()
	return c.Context.Done()
}

// An entry whose caller already stopped creates no file and opens no handle,
// and its refusal names the caller's cause.
func TestCandidateEntriesRefuseAStoppedCaller(t *testing.T) {
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.UnixMilli(1))
	defer stop()
	callers := map[string]struct {
		ctx   context.Context
		cause error
	}{"canceled": {canceled, context.Canceled}, "expired": {expired, context.DeadlineExceeded}}
	for name, caller := range callers {
		dir := t.TempDir()
		missing := filepath.Join(dir, "missing.db")
		for entry, create := range map[string]func() error{
			"Create":          func() error { _, err := Create(caller.ctx, missing); return err },
			"CreateCandidate": func() error { _, err := CreateCandidate(caller.ctx, missing, time.Now); return err },
		} {
			if err := create(); !errors.Is(err, caller.cause) || !errors.Is(err, porterr.ErrUnavailable) {
				t.Fatalf("%s for a %s caller = %v", entry, name, err)
			}
			if _, err := os.Stat(missing); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("%s for a %s caller created its file: %v", entry, name, err)
			}
		}
		current, successor := filepath.Join(dir, "current.db"), filepath.Join(dir, "successor.db")
		for _, created := range []func() (io.Closer, error){
			func() (io.Closer, error) { return Create(t.Context(), current) },
			func() (io.Closer, error) { return CreateCandidate(t.Context(), successor, time.Now) },
		} {
			r, err := created()
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
		}
		// The stop is seen before the path: even a missing file names it.
		for entry, open := range map[string]func() (io.Closer, error){
			"OpenExisting":                    func() (io.Closer, error) { return OpenExisting(caller.ctx, current) },
			"OpenCandidate":                   func() (io.Closer, error) { return OpenCandidate(caller.ctx, successor, time.Now) },
			"OpenExisting of a missing file":  func() (io.Closer, error) { return OpenExisting(caller.ctx, missing) },
			"OpenCandidate of a missing file": func() (io.Closer, error) { return OpenCandidate(caller.ctx, missing, time.Now) },
		} {
			r, err := open()
			if err == nil {
				if err := r.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if !errors.Is(err, caller.cause) || !errors.Is(err, porterr.ErrUnavailable) {
				t.Fatalf("%s for a %s caller = %v", entry, name, err)
			}
		}
		// The refused opens left their files free and unchanged.
		for _, open := range []func() (io.Closer, error){
			func() (io.Closer, error) { return OpenExisting(t.Context(), current) },
			func() (io.Closer, error) { return OpenCandidate(t.Context(), successor, time.Now) },
		} {
			r, err := open()
			if err != nil {
				t.Fatalf("an open after the refused ones = %v", err)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// An open stopped by its caller while it retries a held lock names the
// caller's cause; one that runs out of Open's own wait does not.
func TestCandidateOpenNamesWhoStoppedIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.db")
	holder, err := Create(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	closeAtCleanup(t, holder)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(10*time.Millisecond, cancel)
	if _, err := OpenExisting(ctx, path); !errors.Is(err, context.Canceled) || !errors.Is(err, porterr.ErrUnavailable) {
		t.Fatalf("an open canceled while it waits = %v", err)
	}
	_, err = OpenExisting(t.Context(), path)
	if !errors.Is(err, porterr.ErrUnavailable) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("an open past Open's own wait = %v", err)
	}
}

// A caller that stops while an entry works gets no handle: the entry closes
// what it opened, and a file a create completed stays for a later open. The
// caller cancels from inside the work the entry does.
func TestCandidateEntriesCloseForACallerThatStopped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.db")
	ctx, cancel := context.WithCancel(t.Context())
	_, err := createFile(ctx, path, func(*bbolt.Tx) error { cancel(); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("a create whose caller stopped = %v", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	if _, err := openImage(ctx, path, func(*bbolt.Tx) error { cancel(); return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("an open whose caller stopped = %v", err)
	}
	// The created file is there, and no handle kept its lock.
	waiting, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer stop()
	r, err := openImage(waiting, path, func(*bbolt.Tx) error { return nil })
	if err != nil {
		t.Fatalf("an open after the stopped calls = %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}

// closeAtCleanup closes c when the test ends and reports a failed close.
func closeAtCleanup(t *testing.T, c io.Closer) {
	t.Helper()
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
}
