package fedchain

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/clockskew"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
)

// Bounds a zero-valued Resolver field stands for.
const (
	DefaultMaxDepth                = 6  // Entities walked from the subject up to and including the Trust Anchor
	DefaultMaxAuthorityHints       = 4  // authority_hints followed per Entity Configuration, in listed order
	DefaultMaxFetches              = 32 // Entity Statements fetched per resolution; a six-level chain needs eleven
	DefaultMaxDuration             = 30 * time.Second
	DefaultMaxStatementBytes int64 = 128 << 10
)

// maxPathsPerEntity keeps the shortest candidate paths per Entity, so a dense hint graph stays linear.
const maxPathsPerEntity = 8

const (
	statementMediaType     = "application/entity-statement+jwt"
	configurationWellKnown = "/.well-known/openid-federation"
)

// Resolver discovers Trust Chains by following authority_hints (Section 10.1); zero fields mean the package defaults.
// Every fetch is steered by untrusted hints: the Max fields bound that work, and AllowHost, off by default, which hosts are dialled.
type Resolver struct {
	HTTPClient        *http.Client // required; redirects are never followed
	TrustAnchors      []TrustAnchor
	MaxDepth          int
	MaxAuthorityHints int
	MaxFetches        int
	MaxDuration       time.Duration // on top of the caller's context deadline
	MaxStatementBytes int64
	// AllowHost, when set, refuses a fetch from any host it returns false for; nil allows every https host.
	// It sees host names only, so keeping discovery off internal addresses also needs the client's dialer.
	AllowHost func(host string) bool
}

func positiveOr[T int | int64 | time.Duration](value, fallback T) T {
	if value > 0 {
		return value
	}
	return fallback
}

// ResolveTrustChains discovers the Trust Chains from subject to a Trust Anchor that validate and derive entityType metadata, shortest first (Sections 6.1.4 and 10.3).
// With no valid chain it returns the first unavailable branch failure, or otherwise the first branch failure.
// Discovery failures precede validation failures; candidates are validated shortest first.
func (r *Resolver) ResolveTrustChains(ctx context.Context, subject, entityType string, at time.Time, skew time.Duration) ([]*TrustChain, error) {
	if r == nil || r.HTTPClient == nil {
		return nil, fmt.Errorf("%w: federation discovery requires an HTTP client", errconfig.ErrConfig)
	}
	if at.IsZero() {
		return nil, fmt.Errorf("%w: verification time is required", errconfig.ErrConfig)
	}
	if err := clockskew.Validate(skew); err != nil {
		return nil, err
	}
	if err := validateTrustAnchors(r.TrustAnchors); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, positiveOr(r.MaxDuration, DefaultMaxDuration))
	defer cancel()
	run := &resolution{
		resolver:       r,
		ctx:            ctx,
		maxHints:       positiveOr(r.MaxAuthorityHints, DefaultMaxAuthorityHints),
		fetchesLeft:    positiveOr(r.MaxFetches, DefaultMaxFetches),
		configurations: map[string]configurationResult{},
		subordinates:   map[string]statementResult{},
		paths:          map[pathKey]pathsResult{},
	}
	paths, err := run.trustPaths(subject, positiveOr(r.MaxDepth, DefaultMaxDepth), nil)
	if len(paths) == 0 {
		if run.stopped != nil {
			return nil, discoveryFailure(run.stopped, err)
		}
		if err != nil {
			return nil, err
		}
		return nil, failure(ErrUnresolved, "trust chain could not be resolved to a configured trust anchor")
	}
	var chains []*TrustChain
	first := err
	for _, path := range paths {
		chain, err := verifyTrustChain(path.chain, subject, r.TrustAnchors, at, skew)
		if err == nil {
			_, err = EntityMetadata(chain, entityType)
		}
		if err != nil {
			first = discoveryFailure(first, err)
			continue
		}
		chains = append(chains, chain)
	}
	if len(chains) == 0 {
		return nil, first
	}
	return chains, nil
}

// resolution memoizes one discovery run, failed fetches included, so each URL is fetched at most once.
type resolution struct {
	resolver       *Resolver
	ctx            context.Context
	maxHints       int
	fetchesLeft    int
	stopped        error // set once a budget or the context ends discovery for good
	configurations map[string]configurationResult
	subordinates   map[string]statementResult
	paths          map[pathKey]pathsResult
}

type configurationResult struct {
	configuration *entityConfiguration
	err           error
}

type statementResult struct {
	statement string
	err       error
}

type pathKey struct {
	entityID  string
	remaining int
}

type pathsResult struct {
	paths []trustPath
	err   error
}

// trustPath is a discovered path from an Entity to a Trust Anchor, not yet validated.
type trustPath struct {
	entityID      string
	configuration *entityConfiguration
	chain         []string
	entities      []string
}

func (run *resolution) isAnchor(entityID string) bool {
	return slices.ContainsFunc(run.resolver.TrustAnchors, func(a TrustAnchor) bool { return a.entityID == entityID })
}

func (run *resolution) checkActive() error {
	if run.stopped == nil && run.ctx.Err() != nil {
		run.stopped = fmt.Errorf("%w: trust chain discovery stopped: %w", ErrUnresolved, context.Cause(run.ctx))
	}
	return run.stopped
}

func (run *resolution) fetch(statementURL string) (string, error) {
	if err := run.checkActive(); err != nil {
		return "", err
	}
	if run.fetchesLeft <= 0 {
		run.stopped = failure(ErrUnresolved, "trust chain discovery exceeded the fetch budget of %d", positiveOr(run.resolver.MaxFetches, DefaultMaxFetches))
		return "", run.stopped
	}
	run.fetchesLeft--
	statement, err := run.resolver.fetchStatement(run.ctx, statementURL)
	if err != nil {
		if stopped := run.checkActive(); stopped != nil {
			run.stopped = fmt.Errorf("%w: %w", stopped, err)
			return "", run.stopped
		}
	}
	return statement, err
}

// trustPaths walks the hints of entityID with at most remaining Entities, entityID included; onPath cuts hint loops.
// A result memoized while a loop was cut may lack paths through the cut Entity, which only removes candidates.
func (run *resolution) trustPaths(entityID string, remaining int, onPath []string) ([]trustPath, error) {
	if slices.Contains(onPath, entityID) {
		return nil, nil
	}
	if err := run.checkActive(); err != nil {
		return nil, err
	}
	if remaining <= 0 {
		return nil, failure(ErrUnresolved, "trust chain resolution exceeded maximum depth")
	}
	key := pathKey{entityID, remaining}
	if cached, ok := run.paths[key]; ok {
		return cached.paths, cached.err
	}
	paths, err := run.discover(entityID, remaining, onPath)
	if run.stopped == nil {
		run.paths[key] = pathsResult{paths, err}
	}
	return paths, err
}

func (run *resolution) discover(entityID string, remaining int, onPath []string) ([]trustPath, error) {
	configuration, err := run.configuration(entityID)
	if err != nil {
		return nil, err
	}
	if run.isAnchor(entityID) {
		return []trustPath{{entityID: entityID, configuration: configuration, chain: []string{configuration.raw}, entities: []string{entityID}}}, nil
	}
	var paths []trustPath
	var failures error
	next := append(slices.Clone(onPath), entityID)
	hints := configuration.authorityHints[:min(len(configuration.authorityHints), run.maxHints)]
	for _, hint := range hints {
		if run.stopped != nil {
			break
		}
		superiors, err := run.trustPaths(hint, remaining-1, next)
		if err != nil {
			failures = discoveryFailure(failures, err)
		}
		for _, superior := range superiors {
			if slices.Contains(superior.entities, entityID) {
				continue
			}
			statement, err := run.subordinate(superior.configuration, entityID)
			if err != nil {
				failures = discoveryFailure(failures, err)
				continue
			}
			tail := superior.chain
			if !run.isAnchor(superior.entityID) {
				tail = tail[1:] // drop the superior's own Entity Configuration
			}
			paths = append(paths, trustPath{
				entityID:      entityID,
				configuration: configuration,
				chain:         append([]string{configuration.raw, statement}, tail...),
				entities:      append([]string{entityID}, superior.entities...),
			})
		}
	}
	if len(paths) == 0 {
		return nil, failures
	}
	slices.SortStableFunc(paths, func(a, b trustPath) int { return len(a.chain) - len(b.chain) })
	return paths[:min(len(paths), maxPathsPerEntity)], failures
}

func discoveryFailure(first, next error) error {
	if first == nil || !errors.Is(first, ErrFetch) && errors.Is(next, ErrFetch) {
		return next
	}
	return first
}

func (run *resolution) configuration(entityID string) (*entityConfiguration, error) {
	if cached, ok := run.configurations[entityID]; ok {
		return cached.configuration, cached.err
	}
	configuration, err := run.fetchConfiguration(entityID)
	if run.stopped == nil {
		run.configurations[entityID] = configurationResult{configuration, err}
	}
	return configuration, err
}

func (run *resolution) fetchConfiguration(entityID string) (*entityConfiguration, error) {
	statementURL, err := configurationURL(entityID)
	if err != nil {
		return nil, err
	}
	raw, err := run.fetch(statementURL)
	if err != nil {
		return nil, err
	}
	return parseConfiguration(raw, entityID)
}

func (run *resolution) subordinate(superior *entityConfiguration, subject string) (string, error) {
	entity, ok := superior.metadata[federationEntityType].(map[string]any)
	endpoint, endpointOK := entity["federation_fetch_endpoint"].(string)
	if !ok || !endpointOK || endpoint == "" {
		return "", failure(ErrUnresolved, "superior entity configuration must include federation_entity federation_fetch_endpoint")
	}
	statementURL, err := subordinateURL(endpoint, subject)
	if err != nil {
		return "", err
	}
	if cached, ok := run.subordinates[statementURL]; ok {
		return cached.statement, cached.err
	}
	statement, err := run.fetch(statementURL)
	if run.stopped == nil {
		run.subordinates[statementURL] = statementResult{statement, err}
	}
	return statement, err
}

// entityConfiguration is what discovery reads from an Entity Configuration before the chain verifies; none of it is trusted.
type entityConfiguration struct {
	raw            string
	metadata       map[string]any
	authorityHints []string
}

func parseConfiguration(raw, entityID string) (*entityConfiguration, error) {
	_, payload, err := parseUnverified(raw)
	if err != nil {
		return nil, failure(ErrUnresolved, "entity configuration is not a JWT: %w", err)
	}
	if payload["iss"] != entityID || payload["sub"] != entityID {
		return nil, failure(ErrUnresolved, "entity configuration subject does not match entity identifier")
	}
	configuration := &entityConfiguration{raw: raw}
	if value, ok := payload["metadata"]; ok {
		if configuration.metadata, ok = value.(map[string]any); !ok {
			return nil, failure(ErrUnresolved, "entity configuration metadata claim must be an object")
		}
	}
	if value, ok := payload["authority_hints"]; ok {
		if configuration.authorityHints, ok = asNonEmptyStrings(value); !ok {
			return nil, failure(ErrUnresolved, "entity configuration authority_hints claim must be a string array")
		}
	}
	return configuration, nil
}

// configurationURL appends the well-known path to an Entity Identifier, dropping a trailing slash (Section 9).
func configurationURL(entityID string) (string, error) {
	entity, err := parseFederationURL(entityID, "entity identifier")
	if err != nil {
		return "", failure(ErrStatementRefused, "%w", err)
	}
	return entity.Scheme + "://" + entity.Host + strings.TrimSuffix(entity.EscapedPath(), "/") + configurationWellKnown, nil
}

// subordinateURL adds the sub parameter, unnormalized, to a federation_fetch_endpoint (Section 8.1.1).
func subordinateURL(endpoint, subject string) (string, error) {
	parsed, err := parseFederationURL(endpoint, "fetch endpoint")
	if err != nil {
		return "", failure(ErrStatementRefused, "%w", err)
	}
	if _, err := parseFederationURL(subject, "subordinate entity identifier"); err != nil {
		return "", failure(ErrStatementRefused, "%w", err)
	}
	if parsed.RawQuery != "" {
		parsed.RawQuery += "&"
	}
	parsed.RawQuery += "sub=" + url.QueryEscape(subject)
	parsed.ForceQuery = false
	return parsed.String(), nil
}

// parseFederationURL requires https and refuses userinfo, a query on an Entity Identifier, and fragments.
func parseFederationURL(value, label string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil {
		return nil, fmt.Errorf("%s is not a URL: %w", label, err)
	}
	switch {
	case parsed.Scheme != "https" || parsed.Host == "":
		return nil, fmt.Errorf("%s must be an https URL", label)
	case parsed.User != nil:
		return nil, fmt.Errorf("%s must not contain userinfo", label)
	case strings.Contains(value, "#"):
		return nil, fmt.Errorf("%s must not contain a fragment", label)
	case label != "fetch endpoint" && (parsed.RawQuery != "" || parsed.ForceQuery):
		return nil, fmt.Errorf("%s must not contain a query", label)
	}
	return parsed, nil
}

// fetchStatement fetches one Entity Statement, classifying HTTP 408, 429 and 5xx as unavailable and other non-2xx responses as refused.
func (r *Resolver) fetchStatement(ctx context.Context, statementURL string) (string, error) {
	parsed, err := url.Parse(statementURL)
	if err != nil {
		return "", failure(ErrStatementRefused, "entity statement URL: %w", err)
	}
	if r.AllowHost != nil && !r.AllowHost(parsed.Hostname()) {
		return "", failure(ErrStatementRefused, "host %q is not allowed", parsed.Hostname())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, statementURL, nil)
	if err != nil {
		return "", fmt.Errorf("fedchain: entity statement request: %w", err)
	}
	req.Header.Set("Accept", statementMediaType)
	resp, err := httpfetch.Do(r.HTTPClient, req, httpfetch.Options{Limit: positiveOr(r.MaxStatementBytes, DefaultMaxStatementBytes)})
	if err != nil {
		if errors.Is(err, errconfig.ErrConfig) {
			return "", err
		}
		cause := ErrFetch
		if errors.Is(err, httpfetch.ErrBodyTooLarge) || errors.Is(err, httpfetch.ErrScheme) {
			cause = ErrStatementRefused
		}
		return "", failure(cause, "%w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		cause := ErrStatementRefused
		if httpfetch.IsUnavailableStatus(resp.StatusCode) {
			cause = ErrFetch
		}
		return "", failure(cause, "%s returned HTTP %d", parsed.Redacted(), resp.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return "", failure(ErrStatementRefused, "%s did not answer with %s: %w", parsed.Redacted(), statementMediaType, err)
	}
	if mediaType != statementMediaType {
		return "", failure(ErrStatementRefused, "%s did not answer with %s but %s", parsed.Redacted(), statementMediaType, mediaType)
	}
	statement := strings.TrimSpace(string(resp.Body))
	if statement == "" {
		return "", failure(ErrStatementRefused, "%s returned an empty statement", parsed.Redacted())
	}
	return statement, nil
}
