package statuslist

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/status"
)

func TestNewRequiresQueryResolver(t *testing.T) {
	resolver, err := New(Options{Client: &http.Client{Timeout: time.Second}, Prefix: "statuslist"})
	if resolver != nil || !errors.Is(err, errconfig.ErrConfig) {
		t.Fatalf("New without query resolver = %v, %v", resolver, err)
	}
}

func TestResolveRejectsMissingTrustBeforeFetching(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/statuslist+jwt")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := server.Client()
	client.Timeout = time.Second
	var resolutions int
	resolver, err := New(Options{
		Client: client, MediaTypes: []string{"application/statuslist+jwt"},
		ResolveQuery: func(context.Context, status.Query, string, List, credential.VerificationTime) (credential.StatusCheck, error) {
			resolutions++
			return credential.StatusCheck{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var missing *struct{ status.ListTrust }
	clock := func() credential.VerificationTime { return credential.VerificationTime{Now: fixture.Now} }
	outcomes, err := resolver.Resolve(t.Context(), server.URL, clock, []status.Query{
		{Trust: struct{ status.ListTrust }{}},
		{Trust: missing},
	})
	if outcomes != nil || !errors.Is(err, errconfig.ErrConfig) || requests.Load() != 0 || resolutions != 0 {
		t.Fatalf("Resolve with missing trust = %v, %v with %d fetches and %d resolutions",
			outcomes, err, requests.Load(), resolutions)
	}
}

func TestCacheEvictsExpiredURIs(t *testing.T) {
	r, err := New(Options{
		Client: &http.Client{Timeout: time.Second},
		ResolveQuery: func(context.Context, status.Query, string, List, credential.VerificationTime) (credential.StatusCheck, error) {
			return credential.StatusCheck{}, errors.New("cache eviction made an unexpected query")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r.lists["expired"] = &cacheEntry{list: cachedList{until: fixture.Now}}
	r.lists["live"] = &cacheEntry{list: cachedList{until: fixture.Now.Add(time.Second)}}
	if _, err := r.Resolve(t.Context(), "", func() credential.VerificationTime { return credential.VerificationTime{Now: fixture.Now} }, nil); err != nil {
		t.Fatal(err)
	}
	if _, expired := r.lists["expired"]; expired || len(r.lists) != 1 {
		t.Fatalf("cache = %+v", r.lists)
	}
}

func TestEmptyCacheMissBeforeZeroTime(t *testing.T) {
	resolver := Resolver{lists: make(map[string]*cacheEntry)}
	_, entry := resolver.beginLookup("https://issuer.example/status", time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), true)
	if entry == nil {
		t.Fatal("empty cache reported a hit")
	}
}

func TestConcurrentCachePublication(t *testing.T) {
	for _, tc := range []struct {
		name      string
		secondTTL time.Duration
		refuse    bool
		advance   time.Duration
		reorder   bool
		want      int
	}{
		{name: "newer list stays cached", secondTTL: time.Hour, want: 2},
		{name: "responses arrive out of request order", secondTTL: time.Hour, reorder: true, want: 2},
		{name: "newer list has no deadline", want: 3},
		{name: "newer list expires before older verification ends", secondTTL: time.Second, advance: time.Second, want: 3},
		{name: "newer list fails verification", refuse: true, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			started, releaseResponse := make(chan struct{}), make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				version := requests.Add(1)
				if tc.reorder && version == 1 {
					close(started)
					select {
					case <-releaseResponse:
					case <-req.Context().Done():
						return
					}
					version = 2
				} else if tc.reorder && version == 2 {
					version = 1
				}
				w.Header().Set("Content-Type", "application/statuslist+jwt")
				if _, err := fmt.Fprint(w, version); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			firstVerifying, allowFirst := make(chan struct{}, 1), make(chan struct{})
			resolver, err := New(Options{
				Client: server.Client(), MediaTypes: []string{"application/statuslist+jwt"},
				ResolveQuery: func(ctx context.Context, query status.Query, _ string, list List, at credential.VerificationTime) (credential.StatusCheck, error) {
					version, err := strconv.Atoi(string(list.Raw))
					if err != nil {
						return credential.StatusCheck{}, err
					}
					check := credential.StatusCheck{
						Reference: query.Reference, CheckedAt: at.Now, Value: version, Meaning: credential.MeaningValid,
					}
					switch version {
					case 1:
						select {
						case firstVerifying <- struct{}{}:
						default:
						}
						select {
						case <-allowFirst:
						case <-ctx.Done():
							return credential.StatusCheck{}, ctx.Err()
						}
						check.RecheckAfter = list.Fetched.Add(time.Hour)
					case 2:
						if tc.refuse {
							check.Meaning = credential.MeaningListRefused
						}
						if tc.secondTTL != 0 {
							check.RecheckAfter = list.Fetched.Add(tc.secondTTL)
						}
					}
					return check, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			at := func(offset time.Duration) func() credential.VerificationTime {
				return func() credential.VerificationTime { return credential.VerificationTime{Now: fixture.Now.Add(offset)} }
			}
			queries := []status.Query{{Trust: struct{ status.ListTrust }{}}}
			start := func() <-chan error {
				done := make(chan error, 1)
				go func() {
					_, err := resolver.Resolve(ctx, server.URL, at(0), queries)
					done <- err
				}()
				return done
			}
			await := func(done <-chan error) {
				t.Helper()
				select {
				case err := <-done:
					if err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			oldDone := start()
			var newDone <-chan error
			if tc.reorder {
				select {
				case <-started:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				newDone, oldDone = oldDone, start()
			}
			select {
			case <-firstVerifying:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if tc.reorder {
				close(releaseResponse)
			} else {
				newDone = start()
			}
			await(newDone)
			if tc.advance != 0 {
				if _, err := resolver.Resolve(ctx, "", at(tc.advance), nil); err != nil {
					t.Fatal(err)
				}
			}
			close(allowFirst)
			await(oldDone)
			outcomes, err := resolver.Resolve(ctx, server.URL, at(tc.advance), queries)
			if err != nil {
				t.Fatal(err)
			}
			if got := outcomes[0].Check.Value; got != tc.want {
				t.Fatalf("list version = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestCachePublicationOrderProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		results := rapid.SliceOfN(rapid.SampledFrom([]string{"refused", "uncached", "cached"}), 1, 12).Draw(t, "fetch results in response order")
		const uri = "https://issuer.example/status"
		resolver := Resolver{lists: make(map[string]*cacheEntry)}
		type completion struct {
			entry    *cacheEntry
			revision uint64
			list     *cachedList
		}
		started := make([]completion, 0, len(results))
		var want string
		for i, result := range results {
			_, entry := resolver.beginLookup(uri, fixture.Now, true)
			revision := resolver.recordFetch(entry)
			var list *cachedList
			switch result {
			case "cached":
				want = strconv.Itoa(i + 1)
				list = &cachedList{List: List{Raw: []byte(want)}, until: fixture.Now.Add(time.Second)}
			case "uncached":
				want = ""
				list = &cachedList{}
			}
			started = append(started, completion{entry, revision, list})
		}
		for _, done := range rapid.Permutation(started).Draw(t, "verification completion order") {
			resolver.finishFetch(uri, done.entry, done.revision, done.list)
		}
		var got string
		if entry := resolver.lists[uri]; entry != nil {
			got = string(entry.list.Raw)
			if entry.pending != 0 || got == "" {
				t.Fatalf("settled cache retained an empty or pending entry: %+v", entry)
			}
		}
		if got != want {
			t.Fatalf("cached version = %q, want %q", got, want)
		}
		resolver.beginLookup(uri, fixture.Now.Add(time.Second), false)
		if len(resolver.lists) != 0 {
			t.Fatal("cache retained an expired entry")
		}
	})
}
