package sdjwtvc

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"

	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
)

// HTTPTypeMetadata fetches Type Metadata over HTTPS with bounded responses and no redirects.
type HTTPTypeMetadata struct {
	client *http.Client
}

var _ TypeMetadata = (*HTTPTypeMetadata)(nil)

// NewHTTPTypeMetadata returns a fetcher using c, which must restrict destinations to prevent SSRF.
func NewHTTPTypeMetadata(c *http.Client) (*HTTPTypeMetadata, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: sdjwtvc: HTTP client is required", errconfig.ErrConfig)
	}
	return &HTTPTypeMetadata{client: c}, nil
}

// Fetch fetches the document at uri through the caller's client, refusing redirects and non-HTTPS URLs.
func (m *HTTPTypeMetadata) Fetch(ctx context.Context, uri string) ([]byte, error) {
	if m == nil || m.client == nil {
		return nil, fmt.Errorf("%w: sdjwtvc: HTTP client is required", errconfig.ErrConfig)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: sdjwtvc: metadata request: %w", porterr.ErrUnavailable, err)
	}
	req.Header.Set("Accept", "application/json")
	response, err := httpfetch.Do(m.client, req, httpfetch.Options{})
	if err != nil {
		if errors.Is(err, errconfig.ErrConfig) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: sdjwtvc: metadata fetch: %w", porterr.ErrUnavailable, err)
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("%w: sdjwtvc: metadata HTTP status %d", porterr.ErrUnavailable, response.StatusCode)
	}
	return response.Body, nil
}
