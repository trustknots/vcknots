// Package jwtvcissuer resolves signing keys from JWT VC Issuer Metadata.
package jwtvcissuer

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/trust"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/key"
)

// Options requires an HTTP client that restricts where it fetches issuer metadata and JWKS.
type Options struct {
	Client *http.Client
}

// Resolver resolves a claimed issuer through its HTTPS metadata document.
type Resolver struct{ client *http.Client }

var _ trust.KeyResolver = (*Resolver)(nil)

// New constructs a resolver using the caller's client and its network restrictions.
func New(o Options) (*Resolver, error) {
	if o.Client == nil {
		return nil, fmt.Errorf("%w: jwtvcissuer: client is required", errconfig.ErrConfig)
	}
	return &Resolver{client: o.Client}, nil
}

func (r *Resolver) KeyResolution() credential.KeyResolution {
	return credential.KeyResolutionJWTVCIssuer
}

// Resolve requires the metadata issuer to match the claimed issuer exactly.
// It selects verification keys from inline or referenced JWKS, filtering by kid
// when the locator supplies one.
func (r *Resolver) Resolve(ctx context.Context, request credential.ResolveRequest) (credential.ResolvedKeys, error) {
	if r == nil || r.client == nil {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: jwtvcissuer: client is required", errconfig.ErrConfig)
	}
	if err := httpfetch.Validate(ctx, r.client); err != nil {
		return credential.ResolvedKeys{}, err
	}
	issuer, err := parseURL(request.ClaimedIssuer)
	if err != nil {
		return credential.ResolvedKeys{}, err
	}
	if issuer.RawQuery != "" || issuer.ForceQuery {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: jwtvcissuer: issuer URL contains a query", credential.ErrRefused)
	}
	location := *issuer
	location.Path = "/.well-known/jwt-vc-issuer" + strings.TrimRight(issuer.Path, "/")
	if issuer.RawPath != "" {
		location.RawPath = "/.well-known/jwt-vc-issuer" + strings.TrimRight(issuer.EscapedPath(), "/")
	}
	body, err := r.fetch(ctx, &location, "application/json")
	if err != nil {
		return credential.ResolvedKeys{}, err
	}
	var metadata struct {
		Issuer  string         `json:"issuer"`
		JWKS    jsontext.Value `json:"jwks"`
		JWKSURI string         `json:"jwks_uri"`
	}
	// Issuer metadata permits extension parameters (SD-JWT VC §4).
	if err := json.Unmarshal(body, &metadata); err != nil {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: jwtvcissuer: metadata: %w", credential.ErrRefused, err)
	}
	if metadata.Issuer != request.ClaimedIssuer {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: jwtvcissuer: metadata issuer %q differs from %q", credential.ErrRefused, metadata.Issuer, request.ClaimedIssuer)
	}
	inline := len(metadata.JWKS) != 0 && string(metadata.JWKS) != "null"
	if inline == (metadata.JWKSURI != "") {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: jwtvcissuer: exactly one of jwks and jwks_uri is required", credential.ErrRefused)
	}
	body = metadata.JWKS
	if !inline {
		jwksURL, err := parseURL(metadata.JWKSURI)
		if err != nil {
			return credential.ResolvedKeys{}, err
		}
		body, err = r.fetch(ctx, jwksURL, "application/jwk-set+json")
		if err != nil {
			return credential.ResolvedKeys{}, err
		}
	}
	candidates, err := signingKeys(body, request.Locator.KeyID)
	if err != nil {
		return credential.ResolvedKeys{}, err
	}
	return credential.ResolvedKeys{KeyResolution: r.KeyResolution(), Identity: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: request.ClaimedIssuer}, Candidates: candidates}, nil
}

func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: jwtvcissuer: URL: %w", credential.ErrRefused, err)
	}
	if u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, fmt.Errorf("%w: jwtvcissuer: an absolute URL without credentials or fragment is required", credential.ErrRefused)
	}
	return u, nil
}

func (r *Resolver) fetch(ctx context.Context, location *url.URL, mediaType string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: jwtvcissuer: request: %w", credential.ErrRefused, err)
	}
	accept := mediaType
	if mediaType != "application/json" {
		accept += ", application/json"
	}
	req.Header.Set("Accept", accept)
	resp, err := httpfetch.Do(r.client, req, httpfetch.Options{})
	if err != nil {
		if errors.Is(err, errconfig.ErrConfig) {
			return nil, err
		}
		if errors.Is(err, httpfetch.ErrBodyTooLarge) || errors.Is(err, httpfetch.ErrScheme) {
			return nil, fmt.Errorf("%w: %w", credential.ErrRefused, err)
		}
		return nil, fmt.Errorf("%w: jwtvcissuer: fetch: %w", porterr.ErrUnavailable, err)
	}
	if httpfetch.IsUnavailableStatus(resp.StatusCode) {
		return nil, fmt.Errorf("%w: jwtvcissuer: HTTP %d", porterr.ErrUnavailable, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: jwtvcissuer: HTTP %d", credential.ErrRefused, resp.StatusCode)
	}
	actual, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return nil, fmt.Errorf("%w: jwtvcissuer: content type: %w", credential.ErrRefused, err)
	}
	if actual != mediaType && actual != "application/json" {
		return nil, fmt.Errorf("%w: jwtvcissuer: content type %q", credential.ErrRefused, actual)
	}
	return resp.Body, nil
}

func signingKeys(body []byte, kid string) ([]key.PublicKey, error) {
	var set struct {
		Keys []jsontext.Value `json:"keys"`
	}
	// RFC 7517 §§4–5 require ignoring unknown JWK and JWK Set members.
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("%w: jwtvcissuer: JWKS: %w", credential.ErrRefused, err)
	}
	var candidates []key.PublicKey
	var skipped []error
	for _, raw := range set.Keys {
		var probe struct {
			KeyID  string         `json:"kid"`
			Use    jsontext.Value `json:"use"`
			KeyOps jsontext.Value `json:"key_ops"`
		}
		// One unsupported or malformed JWK must not hide the issuer's other usable keys (RFC 7517 §5.1).
		if err := json.Unmarshal(raw, &probe); err != nil {
			skipped = append(skipped, err)
			continue
		}
		if kid != "" && probe.KeyID != kid {
			continue
		}
		if probe.Use != nil {
			var use string
			if err := json.Unmarshal(probe.Use, &use); err != nil {
				skipped = append(skipped, err)
				continue
			}
			if use != "sig" {
				continue
			}
		}
		if probe.KeyOps != nil {
			var ops []string
			if err := json.Unmarshal(probe.KeyOps, &ops); err != nil {
				skipped = append(skipped, err)
				continue
			}
			if !slices.Contains(ops, "verify") {
				continue
			}
		}
		public, err := key.ParsePublicKey(raw)
		if err != nil {
			skipped = append(skipped, err)
			continue
		}
		candidates = append(candidates, public)
	}
	if len(candidates) == 0 {
		return nil, errors.Join(fmt.Errorf("%w: jwtvcissuer: no signing key for kid %q (%d unreadable)", credential.ErrRefused, kid, len(skipped)), errors.Join(skipped...))
	}
	return candidates, nil
}
