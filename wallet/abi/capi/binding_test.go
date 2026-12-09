//go:build capi_test

package main

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest"
	"github.com/trustknots/vcknots/wallet/abi/internal/handles"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

func bindTestPort(t *testing.T, host abi.HostFunc, foreign bool) (abi.HostFunc, *cTestHost) {
	t.Helper()
	h := newTestHost(host, foreign)
	if err := h.register(0); err != nil {
		h.destroy()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := releaseTestPort(h.ref); err != nil {
			t.Error(err)
		}
		calls, releases := h.counts()
		if calls != releases {
			t.Errorf("host invoked %d times, released %d buffers", calls, releases)
		}
		h.destroy()
	})
	bound, err := NewHost(h.name)
	if err != nil {
		t.Fatal(err)
	}
	return bound, h
}

func TestBinding(t *testing.T) {
	abitest.TestBinding(t, func(t *testing.T, host abi.HostFunc) abi.HostFunc {
		bound, _ := bindTestPort(t, host, false)
		return bound
	})
}

func TestCallbacksFromForeignThreads(t *testing.T) {
	abitest.TestBinding(t, func(t *testing.T, host abi.HostFunc) abi.HostFunc {
		bound, _ := bindTestPort(t, host, true)
		return bound
	})
}

func TestPortCallbackDoesNotDeadlock(t *testing.T) {
	var nested abi.HostFunc
	outer, _ := bindTestPort(t, func(ctx context.Context, method string, request []byte) ([]byte, error) {
		if method == "repository.capabilities" {
			return []byte(`{"output":{"contract":"vcknots.wallet.repository","repository_version":"1.0.0"}}`), nil
		}
		if method == "key_store.capabilities" {
			return []byte(`{"output":{"key_store_version":"1.0.0"}}`), nil
		}
		return nested(ctx, method, request)
	}, true)
	nested, _ = bindTestPort(t, func(_ context.Context, _ string, _ []byte) ([]byte, error) {
		return []byte(`{"output":{}}`), nil
	}, true)
	if err := abi.NewRepository(outer).DeleteGrant(t.Context(), "callback", 0); err != nil {
		t.Fatal(err)
	}
}

func TestStaleHandleNoPanic(t *testing.T) {
	h := newTestHost(nil, false)
	defer h.destroy()
	if err := h.register(0); err != nil {
		t.Fatal(err)
	}
	stale := h.ref
	bound, err := NewHost(h.name)
	if err != nil {
		t.Fatal(err)
	}
	if err := releaseTestPort(stale); err != nil {
		t.Fatal(err)
	}
	if err := h.register(0); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := releaseTestPort(h.ref); err != nil {
			t.Error(err)
		}
	}()
	for _, ref := range []uint64{0, stale, ^uint64(0)} {
		if err := releaseTestPort(ref); !errors.Is(err, abi.ErrReference) {
			t.Fatalf("released stale handle %d: %v", ref, err)
		}
	}
	if _, err := bound(t.Context(), "repository.list", nil); !errors.Is(err, abi.ErrReference) {
		t.Fatalf("stale host transport: %v", err)
	}
	if stale == h.ref {
		t.Fatal("registration reused stale generation")
	}
}

func TestPortVersion(t *testing.T) {
	for _, row := range []struct {
		name    string
		variant int
		accept  bool
	}{
		{"current", 0, true},
		{"version mismatch", 1, false},
		{"truncated", 2, false},
		{"missing invoke", 3, false},
		{"missing release", 4, false},
		{"larger table", 5, true},
		{"null table", 6, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			h := newTestHost(nil, false)
			defer h.destroy()
			err := h.register(row.variant)
			if row.accept {
				if err != nil {
					t.Fatal(err)
				}
				if err := releaseTestPort(h.ref); err != nil {
					t.Fatal(err)
				}
			} else {
				var refusal *abi.Error
				if !errors.As(err, &refusal) || !slices.Equal(refusal.Codes, []string{"config"}) {
					t.Fatalf("bad registration returned %v", err)
				}
			}
			if calls, _ := h.counts(); calls != 0 {
				t.Fatal("registration invoked the host")
			}
		})
	}
}

func TestCancelledContextDoesNotEnterC(t *testing.T) {
	bound, h := bindTestPort(t, func(context.Context, string, []byte) ([]byte, error) {
		return []byte(`{"output":{}}`), nil
	}, true)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := bound(ctx, "repository.list", nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled transport: %v", err)
	}
	if calls, _ := h.counts(); calls != 0 {
		t.Fatal("cancelled context entered C")
	}
}

func TestCooperativeCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bound, h := bindTestPort(t, func(context.Context, string, []byte) ([]byte, error) {
		cancel()
		return []byte(`{"output":{}}`), nil
	}, true)
	_, err := bound(ctx, "repository.list", nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("host returned success after cancellation: %v", err)
	}
	token, cancelled := h.cancellation()
	if token == 0 || !cancelled || !isTestCancelled(token) || !isTestCancelled(0) {
		t.Fatalf("foreign C thread did not observe cancellation, token=%d cancelled=%v", token, cancelled)
	}
}

func TestLiveCancellationToken(t *testing.T) {
	bound, h := bindTestPort(t, func(context.Context, string, []byte) ([]byte, error) {
		return []byte(`{"output":{}}`), nil
	}, true)
	if _, err := bound(t.Context(), "repository.list", nil); err != nil {
		t.Fatal(err)
	}
	token, cancelled := h.cancellation()
	if h.isInitiallyCancelled() || cancelled {
		t.Fatal("C host observed live context as cancelled")
	}
	if !isTestCancelled(token) {
		t.Fatal("returned call retained a live cancellation token")
	}
}

func TestUnknownPort(t *testing.T) {
	host, err := NewHost("unregistered")
	var refusal *abi.Error
	if host != nil || !errors.As(err, &refusal) || !slices.Equal(refusal.Codes, []string{"config"}) {
		t.Fatalf("unregistered host construction: host=%v, err=%v", host != nil, err)
	}
}

func TestReleasePortFromCallback(t *testing.T) {
	var h *cTestHost
	h = newTestHost(func(context.Context, string, []byte) ([]byte, error) {
		if err := releaseTestPort(h.ref); err != nil {
			return nil, err
		}
		return []byte(`{"output":{}}`), nil
	}, true)
	defer h.destroy()
	if err := h.register(0); err != nil {
		t.Fatal(err)
	}
	bound, err := NewHost(h.name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bound(t.Context(), "repository.delete_grant", []byte(`{"dataset":"callback","expect":0}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := bound(t.Context(), "repository.list", nil); !errors.Is(err, abi.ErrReference) {
		t.Fatalf("released callback host: %v", err)
	}
	if calls, releases := h.counts(); calls != 1 || releases != 1 {
		t.Fatalf("calls=%d, releases=%d", calls, releases)
	}
}

func TestReleasePortDuringCall(t *testing.T) {
	entered, resume := make(chan struct{}), make(chan struct{})
	h := newTestHost(func(context.Context, string, []byte) ([]byte, error) {
		close(entered)
		<-resume
		return []byte(`{"output":{}}`), nil
	}, true)
	defer h.destroy()
	if err := h.register(0); err != nil {
		t.Fatal(err)
	}
	bound, err := NewHost(h.name)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := bound(t.Context(), "repository.delete_grant", []byte(`{"dataset":"in-flight","expect":0}`))
		done <- err
	}()
	<-entered
	releaseErr := releaseTestPort(h.ref)
	close(resume)
	callErr := <-done
	if releaseErr != nil || callErr != nil {
		t.Fatalf("release=%v in-flight=%v", releaseErr, callErr)
	}
	if _, err := bound(t.Context(), "repository.list", nil); !errors.Is(err, abi.ErrReference) {
		t.Fatalf("released in-flight host: %v", err)
	}
	if calls, releases := h.counts(); calls != 1 || releases != 1 {
		t.Fatalf("calls=%d, releases=%d", calls, releases)
	}
}

func TestHostBufferReleasedOnce(t *testing.T) {
	for _, response := range [][]byte{[]byte(`{"output":{}}`), []byte(`{"error":{"codes":["conflict"],"message":"stale"}}`), []byte(`broken`), nil} {
		bound, h := bindTestPort(t, func(context.Context, string, []byte) ([]byte, error) {
			return response, nil
		}, true)
		out, err := bound(t.Context(), "repository.list", nil)
		if err != nil || !bytes.Equal(out, response) {
			t.Fatalf("transport changed bytes %q: %v", out, err)
		}
		if calls, releases := h.counts(); calls != 1 || releases != 1 {
			t.Fatalf("calls=%d, releases=%d", calls, releases)
		}
	}
}

func TestInvalidHostBuffer(t *testing.T) {
	bound, h := bindTestPort(t, nil, false)
	h.invalidBuffer()
	if _, err := bound(t.Context(), "repository.list", nil); err == nil || !strings.Contains(err.Error(), "invalid buffer length") {
		t.Fatalf("invalid host buffer: %v", err)
	}
}

func TestConcurrentCalls(t *testing.T) {
	bound, _ := bindTestPort(t, func(context.Context, string, []byte) ([]byte, error) {
		return []byte(`{"output":{}}`), nil
	}, true)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			if _, err := bound(t.Context(), "repository.delete_grant", []byte(`{"dataset":"concurrent","expect":0}`)); err != nil {
				t.Error(err)
			}
		})
	}
	workers.Wait()
}

func TestConcurrentRegistrations(t *testing.T) {
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			h := newTestHost(nil, false)
			defer h.destroy()
			if err := h.register(0); err != nil {
				t.Error(err)
				return
			}
			if err := releaseTestPort(h.ref); err != nil {
				t.Error(err)
			}
		})
	}
	workers.Wait()
}

func TestCancellationTokensDoNotConsumeObjectGenerations(t *testing.T) {
	bound, _ := bindTestPort(t, func(context.Context, string, []byte) ([]byte, error) {
		return []byte(`{"output":{}}`), nil
	}, false)
	var objects handles.Table
	before, err := objects.Open("before")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bound(t.Context(), "repository.list", nil); err != nil {
		t.Fatal(err)
	}
	after, err := objects.Open("after")
	if err != nil {
		t.Fatal(err)
	}
	if after>>32 != before>>32+1 {
		t.Fatalf("host call consumed object generation: before=%d after=%d", before>>32, after>>32)
	}
}

func BenchmarkCgoRoundTrip(b *testing.B) {
	h := newTestHost(func(context.Context, string, []byte) ([]byte, error) {
		return []byte(`{"output":{}}`), nil
	}, false)
	defer h.destroy()
	if err := h.register(0); err != nil {
		b.Fatal(err)
	}
	defer func() {
		if err := releaseTestPort(h.ref); err != nil {
			b.Error(err)
		}
	}()
	bound, err := NewHost(h.name)
	if err != nil {
		b.Fatal(err)
	}
	request := []byte(`{"input":{}}`)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := bound(b.Context(), "repository.list", request); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRefreshRepository(t *testing.T) {
	abitest.TestRefreshRepository(t, func(t *testing.T, host abi.HostFunc) abi.HostFunc {
		bound, _ := bindTestPort(t, host, false)
		return bound
	}, mem.New())
}

func TestRefreshContinuation(t *testing.T) {
	abitest.TestRefreshContinuation(t, func(t *testing.T, host abi.HostFunc) abi.HostFunc {
		bound, _ := bindTestPort(t, host, true)
		return bound
	})
}

// TestLegacyKeyRetirement checks the host callback transport and the
// Repository and Key Store proxies for a legacy key discard. The guest's
// public operations and Open's version negotiation are checked by TestOps.
func TestLegacyKeyRetirement(t *testing.T) {
	abitest.TestLegacyKeyRetirement(t, func(t *testing.T, host abi.HostFunc) abi.HostFunc {
		bound, _ := bindTestPort(t, host, false)
		return bound
	}, mem.New(), &soft.Store{})
}
