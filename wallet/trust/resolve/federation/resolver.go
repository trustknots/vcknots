// Package federation resolves issuer keys and requires an external profile, not defined by in-scope specs.
// It reads inline metadata.openid_credential_issuer.jwks and requires the Trust Anchor Entity Configuration during discovery.
// Callers must supply a Client that restricts destinations, or an AllowHost policy; DNS and dialer restrictions remain the Client's duty.
package federation

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/trust"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/fedchain"
	"github.com/trustknots/vcknots/wallet/key"
)

const entityType = "openid_credential_issuer"

// Options supplies the roots and destination-restricted client for discovery.
type Options struct {
	Roots     trust.RootsOfTrust
	Client    *http.Client
	AllowHost func(host string) bool
}

// Resolver resolves issuer keys through OpenID Federation discovery.
type Resolver struct {
	options Options
}

var _ trust.KeyResolver = (*Resolver)(nil)

// New constructs a Resolver, refusing missing Roots or Client with errconfig.ErrConfig.
func New(o Options) (*Resolver, error) {
	if errconfig.IsNilPort(o.Roots) || o.Client == nil {
		return nil, fmt.Errorf("%w: federation requires Roots and Client", errconfig.ErrConfig)
	}
	return &Resolver{options: o}, nil
}

// KeyResolution returns the Federation key resolution mechanism.
func (r *Resolver) KeyResolution() credential.KeyResolution {
	return credential.KeyResolutionFederation
}

// Resolve resolves the ClaimedIssuer Entity ID and selects signing keys by the locator's kid.
func (r *Resolver) Resolve(ctx context.Context, request credential.ResolveRequest) (credential.ResolvedKeys, error) {
	if r == nil || r.options.Client == nil {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: federation resolver not constructed by New", errconfig.ErrConfig)
	}
	purpose := trust.PurposeIssuerKeys
	switch request.Subject {
	case credential.KeySubjectCredentialIssuer:
	case credential.KeySubjectStatusIssuer:
		purpose = trust.PurposeStatusLists
	default:
		return credential.ResolvedKeys{}, fmt.Errorf("%w: unknown key subject %d", credential.ErrRefused, request.Subject)
	}
	if request.ClaimedIssuer == "" {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: no federation Entity ID", credential.ErrRefused)
	}
	roots, err := trust.LoadRoots(ctx, r.options.Roots, purpose)
	if err != nil {
		return credential.ResolvedKeys{}, fmt.Errorf("federation: %w", err)
	}
	anchors := make([]fedchain.TrustAnchor, 0, len(roots))
	for _, root := range roots {
		if root.Federation == nil {
			continue
		}
		anchor, err := fedchain.NewTrustAnchor(root.Federation.EntityID, root.Federation.JWKS)
		if err != nil {
			return credential.ResolvedKeys{}, err
		}
		anchors = append(anchors, anchor)
	}
	discovery := fedchain.Resolver{HTTPClient: r.options.Client, TrustAnchors: anchors, AllowHost: r.options.AllowHost}
	chains, err := discovery.ResolveTrustChains(ctx, request.ClaimedIssuer, entityType, request.Time.Now, request.Time.ClockSkew)
	if err != nil {
		sentinel := credential.ErrRefused
		if errors.Is(err, errconfig.ErrConfig) {
			return credential.ResolvedKeys{}, err
		}
		if errors.Is(err, fedchain.ErrFetch) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			sentinel = porterr.ErrUnavailable
		}
		return credential.ResolvedKeys{}, fmt.Errorf("%w: federation discovery: %w", sentinel, err)
	}
	chain := chains[0]
	metadata, err := fedchain.EntityMetadata(chain, entityType)
	if err != nil {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: federation metadata: %w", credential.ErrRefused, err)
	}
	keys, err := signingKeys(metadata, request.Locator.KeyID)
	if err != nil {
		return credential.ResolvedKeys{}, err
	}
	var authorities []string
	for _, chain := range chains {
		if !slices.Contains(authorities, chain.TrustAnchorEntityID) {
			authorities = append(authorities, chain.TrustAnchorEntityID)
		}
	}
	return credential.ResolvedKeys{
		KeyResolution: credential.KeyResolutionFederation,
		Identity:      credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: chain.SubjectEntityID},
		Candidates:    keys,
		Root:          chain.TrustAnchorEntityID,
		Authorities:   map[string][]string{"openid_federation": authorities},
	}, nil
}

func signingKeys(metadata map[string]any, kid string) ([]key.PublicKey, error) {
	if _, ok := metadata["jwks_uri"]; ok {
		return nil, fmt.Errorf("%w: federation jwks_uri is unsupported", credential.ErrRefused)
	}
	if _, ok := metadata["signed_jwks_uri"]; ok {
		return nil, fmt.Errorf("%w: federation signed_jwks_uri is unsupported", credential.ErrRefused)
	}
	raw, err := json.Marshal(metadata["jwks"])
	if err != nil {
		return nil, fmt.Errorf("federation metadata JWKS: %w", err)
	}
	var set struct {
		Keys []jsontext.Value `json:"keys"`
	}
	// JWK Sets and JWKs permit unknown extension members (RFC 7517).
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("%w: federation JWKS: %w", credential.ErrRefused, err)
	}
	var keys []key.PublicKey
	var refused error
	for _, raw := range set.Keys {
		var parameters struct {
			KeyID string `json:"kid"`
			Use   string `json:"use"`
		}
		if err := json.Unmarshal(raw, &parameters); err != nil {
			return nil, fmt.Errorf("%w: federation JWK: %w", credential.ErrRefused, err)
		}
		if kid != "" && parameters.KeyID != kid || parameters.Use != "" && parameters.Use != "sig" {
			continue
		}
		public, err := key.ParsePublicKey(raw)
		if err != nil {
			// An unsupported key type does not exclude other signing keys (RFC 7517 §5).
			if kid == "" && errors.Is(err, key.ErrKeyType) {
				refused = errors.Join(refused, err)
				continue
			}
			return nil, fmt.Errorf("%w: federation signing JWK: %w", credential.ErrRefused, err)
		}
		keys = append(keys, public)
	}
	if len(keys) == 0 {
		return nil, errors.Join(fmt.Errorf("%w: federation metadata has no matching public signing key", credential.ErrRefused), refused)
	}
	return keys, nil
}
