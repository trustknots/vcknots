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

// Resolver fetches and caches lists while verifying each query independently.
type Resolver struct {
	options Options
	mu      sync.Mutex
	lists   map[string]*cacheEntry
}

type cachedList struct {
	List
	until time.Time
}

type cacheEntry struct {
	list      cachedList
	pending   int
	next      uint64
	published uint64
}

// New returns a resolver using the supplied mechanism and client.
func New(options Options) (*Resolver, error) {
	if options.Client == nil {
		return nil, fmt.Errorf("%w: %s: client is required", errconfig.ErrConfig, options.Prefix)
	}
	if options.ResolveQuery == nil {
		return nil, fmt.Errorf("%w: %s: query resolver is required", errconfig.ErrConfig, options.Prefix)
	}
	return &Resolver{options: options, lists: make(map[string]*cacheEntry)}, nil
}

// Resolve checks one list using the trust configured for each query.
func (r *Resolver) Resolve(ctx context.Context, uri string, clock func() credential.VerificationTime, queries []status.Query) ([]status.Outcome, error) {
	if clock == nil {
		return nil, fmt.Errorf("%w: %s: clock is required", errconfig.ErrConfig, r.options.Prefix)
	}
	at := clock()
	if err := at.Validate(); err != nil {
		return nil, err
	}
	if err := httpfetch.Validate(ctx, r.options.Client); err != nil {
		return nil, err
	}
	for _, query := range queries {
		if errconfig.IsNilPort(query.Trust) {
			return nil, fmt.Errorf("%w: %s: trust is required", errconfig.ErrConfig, r.options.Prefix)
		}
	}
	outcomes := make([]status.Outcome, len(queries))
	list, entry := r.beginLookup(uri, at.Now, len(queries) != 0)
	if len(queries) == 0 {
		return outcomes, nil
	}
	var verified *cachedList
	var revision uint64
	if entry != nil {
		defer func() { r.finishFetch(uri, entry, revision, verified) }()
	}
	u, err := url.Parse(uri)
	if err == nil && (u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Contains(uri, "#")) {
		err = fmt.Errorf("%s: invalid list URI", r.options.Prefix)
	}
	if err == nil && entry != nil {
		list, err = r.fetch(ctx, uri)
		if err == nil {
			revision = r.recordFetch(entry)
			at = clock()
			if err := at.Validate(); err != nil {
				return nil, err
			}
			list.Fetched = at.Now
		}
	}
	if errors.Is(err, errconfig.ErrConfig) {
		return nil, err
	}
	var accepted bool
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
		} else if entry != nil && result.Meaning != credential.MeaningListRefused {
			accepted = true
			list.until = result.RecheckDeadline(time.Time{})
		}
		outcomes[i].Check = result
	}
	if entry != nil && accepted {
		if !list.until.After(at.Now) {
			list = cachedList{}
		}
		verified = &list
	}
	return outcomes, nil
}

func (r *Resolver) beginLookup(uri string, now time.Time, fetchOnMiss bool) (cachedList, *cacheEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, entry := range r.lists {
		if !now.Before(entry.list.until) {
			entry.list = cachedList{}
			if entry.pending == 0 {
				delete(r.lists, key)
			}
		}
	}
	if !fetchOnMiss {
		return cachedList{}, nil
	}
	entry := r.lists[uri]
	if entry == nil {
		entry = &cacheEntry{}
		r.lists[uri] = entry
	}
	if !entry.list.until.IsZero() && now.Before(entry.list.until) {
		return entry.list, nil
	}
	entry.pending++
	return cachedList{}, entry
}

func (r *Resolver) recordFetch(entry *cacheEntry) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry.next++
	return entry.next
}

func (r *Resolver) finishFetch(uri string, entry *cacheEntry, revision uint64, verified *cachedList) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Keep the publication order even when the newest verified list cannot be cached.
	if verified != nil && revision > entry.published {
		entry.published = revision
		entry.list = *verified
	}
	entry.pending--
	if entry.pending == 0 && entry.list.until.IsZero() {
		delete(r.lists, uri)
	}
}

func (r *Resolver) fetch(ctx context.Context, uri string) (cachedList, error) {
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
	return cachedList{List: List{Raw: response.Body, MediaType: mediaType}}, nil
}
