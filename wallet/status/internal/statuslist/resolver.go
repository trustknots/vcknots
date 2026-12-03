package statuslist

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/status"
)

// List holds a fetched status list before mechanism-specific decoding.
type List struct {
	Raw       []byte
	MediaType string
	Fetched   time.Time
}

// Options supplies the HTTP client and mechanism-specific resolution.
type Options struct {
	Client       *http.Client
	Prefix       string
	MediaTypes   []string
	ResolveQuery func(context.Context, status.Query, string, List, credential.VerificationTime) (credential.StatusCheck, error)
}

// Resolver retrieves and caches lists while verifying each query independently.
type Resolver struct {
	options Options
	mu      sync.Mutex
	lists   map[string]cachedList
}

type cachedList struct {
	List
	until time.Time
}

// New returns a resolver using the supplied mechanism and client.
func New(options Options) (*Resolver, error) {
	if options.Client == nil {
		return nil, fmt.Errorf("%w: %s: client is required", errconfig.ErrConfig, options.Prefix)
	}
	return &Resolver{options: options, lists: make(map[string]cachedList)}, nil
}

// Resolve retrieves a list and resolves its queries under their individual trust.
func (r *Resolver) Resolve(ctx context.Context, uri string, at credential.VerificationTime, queries []status.Query) ([]status.Outcome, error) {
	if err := at.Validate(); err != nil {
		return nil, err
	}
	if err := httpfetch.Validate(ctx, r.options.Client); err != nil {
		return nil, err
	}
	for _, query := range queries {
		if query.Trust == nil {
			return nil, fmt.Errorf("%w: %s: trust is required", errconfig.ErrConfig, r.options.Prefix)
		}
	}
	r.mu.Lock()
	for key, list := range r.lists {
		if !at.Now.Before(list.until) {
			delete(r.lists, key)
		}
	}
	list, cached := r.lists[uri]
	r.mu.Unlock()
	outcomes := make([]status.Outcome, len(queries))
	if len(queries) == 0 {
		return outcomes, nil
	}
	u, err := url.Parse(uri)
	if err == nil && (u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Contains(uri, "#")) {
		err = fmt.Errorf("%s: invalid list URI", r.options.Prefix)
	}
	if err == nil && !cached {
		list, err = r.fetch(ctx, uri, at.Now)
	}
	if errors.Is(err, errconfig.ErrConfig) {
		return nil, err
	}
	for i, query := range queries {
		if errors.Is(err, status.ErrUnavailable) {
			outcomes[i].Err = err
			continue
		}
		result := credential.StatusCheck{Reference: query.Reference, CheckedAt: at.Now}
		failure := err
		if failure == nil {
			var queryErr error
			result, queryErr = r.options.ResolveQuery(ctx, query, uri, list.List, at)
			switch {
			case errors.Is(queryErr, errconfig.ErrConfig):
				return nil, queryErr
			case errors.Is(queryErr, status.ErrUnavailable):
				outcomes[i].Err = queryErr
				continue
			case errors.Is(queryErr, credential.ErrRefused):
				failure = queryErr
			case queryErr != nil:
				return nil, queryErr
			}
		}
		if failure != nil {
			result = credential.StatusCheck{Reference: query.Reference, CheckedAt: at.Now, Meaning: credential.MeaningListRefused, Message: failure.Error()}
		} else if result.Meaning != credential.MeaningListRefused {
			list.until = result.RecheckAfter
		}
		outcomes[i].Check = result
	}
	if list.until.After(at.Now) {
		r.mu.Lock()
		r.lists[uri] = list
		r.mu.Unlock()
	}
	return outcomes, nil
}

func (r *Resolver) fetch(ctx context.Context, uri string, fetched time.Time) (cachedList, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return cachedList{}, fmt.Errorf("%s: request: %w", r.options.Prefix, err)
	}
	req.Header.Set("Accept", strings.Join(r.options.MediaTypes, ", "))
	response, err := httpfetch.Do(r.options.Client, req, httpfetch.Options{})
	if err != nil {
		if errors.Is(err, errconfig.ErrConfig) || errors.Is(err, httpfetch.ErrBodyTooLarge) || errors.Is(err, httpfetch.ErrScheme) {
			return cachedList{}, err
		}
		return cachedList{}, fmt.Errorf("%w: %s: fetch: %w", status.ErrUnavailable, r.options.Prefix, err)
	}
	if httpfetch.IsUnavailableStatus(response.StatusCode) {
		return cachedList{}, fmt.Errorf("%w: %s: HTTP %d", status.ErrUnavailable, r.options.Prefix, response.StatusCode)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return cachedList{}, fmt.Errorf("%s: HTTP %d", r.options.Prefix, response.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil {
		return cachedList{}, fmt.Errorf("%s: content type: %w", r.options.Prefix, err)
	}
	if !slices.Contains(r.options.MediaTypes, mediaType) {
		return cachedList{}, fmt.Errorf("%s: unsupported media type %q", r.options.Prefix, mediaType)
	}
	return cachedList{List: List{Raw: response.Body, MediaType: mediaType, Fetched: fetched}}, nil
}
