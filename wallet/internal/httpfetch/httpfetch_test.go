package httpfetch_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
)

func TestIsUnavailableStatus(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   bool
	}{
		{0, false},
		{200, false},
		{299, false},
		{302, false},
		{400, false},
		{404, false},
		{407, false},
		{408, true},
		{409, false},
		{410, false},
		{428, false},
		{429, true},
		{430, false},
		{499, false},
		{500, true},
		{503, true},
		{599, true},
		{600, false},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			if got := httpfetch.IsUnavailableStatus(tc.status); got != tc.want {
				t.Errorf("IsUnavailableStatus(%d) = %v, want %v", tc.status, got, tc.want)
			}
		})
	}
}

func get(t *testing.T, ctx context.Context, url string) *http.Request {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestFetchSizeCap(t *testing.T) {
	const limit = 16
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.URL.Query().Get("n"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.URL.Query().Has("chunked") {
			fixture.As[http.Flusher](w).Flush() // sends headers without a Content-Length
		}
		_, _ = w.Write([]byte(strings.Repeat("x", n))) //nolint:errcheck // The client can close the connection when the size limit is reached.
	}))
	rows := []struct {
		name  string
		query string
		ok    bool
	}{
		{"declared length at the limit", "n=16", true},
		{"declared length over the limit", "n=17", false},
		{"undeclared length at the limit", "chunked&n=16", true},
		{"undeclared length over the limit", "chunked&n=17", false},
		{"default limit exceeded", "chunked&n=65537", false},
	}
	for _, tt := range rows {
		opt := httpfetch.Options{Limit: limit}
		if tt.name == "default limit exceeded" {
			opt = httpfetch.Options{}
		}
		resp, err := httpfetch.Do(client, get(t, t.Context(), server.URL+"/?"+tt.query), opt)
		if tt.ok {
			if err != nil || len(resp.Body) != limit {
				t.Errorf("%s: Do = %v, %v; want %d bytes", tt.name, resp, err, limit)
			}
			continue
		}
		if !errors.Is(err, httpfetch.ErrBodyTooLarge) {
			t.Errorf("%s: Do error = %v; want ErrBodyTooLarge", tt.name, err)
		}
	}
}

func TestFetchRedirectPolicy(t *testing.T) {
	var followed atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/from", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/to", http.StatusFound) })
	mux.HandleFunc("/to", func(http.ResponseWriter, *http.Request) { followed.Add(1) })
	server, client := fixture.NewTLSServer(t, mux)

	resp, err := httpfetch.Do(client, get(t, t.Context(), server.URL+"/from"), httpfetch.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/to" {
		t.Errorf("Do = %d %q; want the 302 itself", resp.StatusCode, resp.Header.Get("Location"))
	}
	if followed.Load() != 0 {
		t.Error("the redirect was followed")
	}
	if client.CheckRedirect != nil {
		t.Error("Do changed the caller's client")
	}
}

// headersSeen signals once a response's headers have reached the client.
type headersSeen struct {
	base http.RoundTripper
	seen chan struct{}
}

func (h headersSeen) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := h.base.RoundTrip(req)
	h.seen <- struct{}{}
	return resp, err
}

func TestFetchCanceled(t *testing.T) {
	reached := make(chan struct{}, 1)
	release := make(chan struct{})
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/body" {
			if _, err := w.Write([]byte("partial")); err != nil {
				t.Error(err)
			}
			fixture.As[http.Flusher](w).Flush()
		} else {
			reached <- struct{}{}
		}
		// Not r.Context(): a handler that returns on cancel can end the chunked body cleanly first.
		<-release
	}))
	t.Cleanup(func() { close(release) })
	seen := make(chan struct{}, 1)
	client.Transport = headersSeen{base: client.Transport, seen: seen}
	for path, wait := range map[string]chan struct{}{"/headers": reached, "/body": seen} {
		ctx, cancel := context.WithCancel(t.Context())
		go func() { <-wait; cancel() }()
		_, err := httpfetch.Do(client, get(t, ctx, server.URL+path), httpfetch.Options{})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%s: Do error = %v; want context.Canceled", path, err)
		}
		cancel()
		select {
		case <-seen:
		default:
		}
	}
}

func TestValidate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		client *http.Client
		valid  bool
	}{
		{"nil client", ctx, nil, false},
		{"neither bound", t.Context(), &http.Client{}, false},
		{"negative timeout", t.Context(), &http.Client{Timeout: -time.Second}, false},
		{"deadline only", ctx, &http.Client{}, true},
		{"timeout only", t.Context(), &http.Client{Timeout: time.Minute}, true},
		{"both bounds", ctx, &http.Client{Timeout: time.Minute}, true},
		{"deadline with negative timeout", ctx, &http.Client{Timeout: -time.Second}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := httpfetch.Validate(tc.ctx, tc.client)
			if tc.valid {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				assertConfig(t, err)
			}
		})
	}
}

func TestFetchRequiresDeadline(t *testing.T) {
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = httpfetch.Do(client, req, httpfetch.Options{})
	assertConfig(t, err)
	timed := *client
	timed.Timeout = time.Minute
	if _, err := httpfetch.Do(&timed, req, httpfetch.Options{}); err != nil {
		t.Errorf("client timeout only: %v", err)
	}
}

func TestFetchRefusesHTTPUnlessAllowed(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(server.Close)
	client := server.Client()

	if _, err := httpfetch.Do(client, get(t, t.Context(), server.URL), httpfetch.Options{}); !errors.Is(err, httpfetch.ErrScheme) {
		t.Errorf("http without AllowHTTP: error = %v; want ErrScheme", err)
	}
	if hits.Load() != 0 {
		t.Error("a refused http URL reached the server")
	}
	if resp, err := httpfetch.Do(client, get(t, t.Context(), server.URL), httpfetch.Options{AllowHTTP: true}); err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("http with AllowHTTP: Do = %v, %v", resp, err)
	}
	if _, err := httpfetch.Do(client, get(t, t.Context(), "ftp://example.com/x"), httpfetch.Options{AllowHTTP: true}); !errors.Is(err, httpfetch.ErrScheme) {
		t.Errorf("ftp with AllowHTTP: error = %v; want ErrScheme", err)
	}
}

func TestNilClientConfiguration(t *testing.T) {
	_, err := httpfetch.Do(nil, get(t, t.Context(), "http://example.com"), httpfetch.Options{})
	assertConfig(t, err)
}

func assertConfig(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("error = %v, want ErrConfig", err)
	}
	for _, expected := range []error{httpfetch.ErrBodyTooLarge, httpfetch.ErrScheme} {
		if errors.Is(err, expected) {
			t.Fatalf("configuration matches expected sentinel %v: %v", expected, err)
		}
	}
}
