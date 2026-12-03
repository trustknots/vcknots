// Package httpfetch performs one HTTP exchange over the caller's client, bounded in size and time.
// Redirects return their 3xx response without being followed; the caller's client restricts dialled hosts.
package httpfetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

// DefaultLimit bounds a response body when Options.Limit is zero.
const DefaultLimit int64 = 64 << 10

var (
	// ErrBodyTooLarge reports a response body that delivers more bytes than the limit.
	ErrBodyTooLarge = errors.New("httpfetch: response body exceeds the limit")
	// ErrScheme reports a scheme other than HTTPS or explicitly enabled HTTP.
	ErrScheme = errors.New("httpfetch: URL scheme not allowed")
)

// Options bound one fetch.
type Options struct {
	Limit     int64 // maximum body bytes; zero means DefaultLimit
	AllowHTTP bool  // also accept http URLs; for local tests and profiles that permit it
}

// Response is a fully read response.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// IsUnavailableStatus reports whether statusCode is HTTP 408, 429 or 5xx.
func IsUnavailableStatus(statusCode int) bool {
	return statusCode == http.StatusRequestTimeout || statusCode == http.StatusTooManyRequests || statusCode >= 500 && statusCode <= 599
}

// Do sends req without following redirects and reads the body up to the limit.
// Errors other than ErrBodyTooLarge, ErrScheme and errconfig.ErrConfig report the transport or remote.
func Do(client *http.Client, req *http.Request, opt Options) (*Response, error) {
	if err := admit(client, req, opt); err != nil {
		if req.Body != nil {
			req.Body.Close() //nolint:errcheck // Preserve the admission failure when closing the unsent body.
		}
		return nil, err
	}
	limit := opt.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	limit = min(limit, math.MaxInt64-1)
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noRedirect.Do(req)
	if err != nil {
		return nil, fmt.Errorf("httpfetch: %s %s: %w", req.Method, req.URL.Redacted(), err)
	}
	defer resp.Body.Close() //nolint:errcheck // The read and size checks determine the outcome; close only releases the body.
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("httpfetch: read body of %s: %w", req.URL.Redacted(), err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w: limit %d", ErrBodyTooLarge, limit)
	}
	return &Response{StatusCode: resp.StatusCode, Header: resp.Header, Body: body}, nil
}

// Validate returns errconfig.ErrConfig if client is nil or neither ctx nor client bounds the exchange.
func Validate(ctx context.Context, client *http.Client) error {
	if client == nil {
		return fmt.Errorf("%w: httpfetch: nil client", errconfig.ErrConfig)
	}
	if _, ok := ctx.Deadline(); !ok && client.Timeout <= 0 {
		return fmt.Errorf("%w: httpfetch: no deadline or client timeout", errconfig.ErrConfig)
	}
	return nil
}

func admit(client *http.Client, req *http.Request, opt Options) error {
	if err := Validate(req.Context(), client); err != nil {
		return err
	}
	switch req.URL.Scheme {
	case "https":
		return nil
	case "http":
		if opt.AllowHTTP {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrScheme, req.URL.Redacted())
}
