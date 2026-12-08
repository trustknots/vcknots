// Package did resolves issuer assertion keys and holder authentication keys from DIDs.
// Callers must enforce Policy.DIDMethods before Resolve and configure the HTTP client
// to reject private and loopback addresses at dial time, including after DNS resolution.
package did

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/trust"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/didresolve"
	"github.com/trustknots/vcknots/wallet/key"
)

// Options configures the resolver's network guard independently of the credential policy.
type Options struct {
	Methods []string     // required, non-empty subset of jwk, key and web
	Client  *http.Client // required for web; redirects are never followed
	Limit   int64        // maximum document bytes; zero uses the didresolve default
}

// Resolver resolves assertion and authentication keys of its allowed DID methods.
type Resolver struct {
	resolver didresolve.Resolver
}

var _ trust.KeyResolver = (*Resolver)(nil)

// New constructs a Resolver, returning errconfig.ErrConfig for unusable options.
func New(o Options) (*Resolver, error) {
	if len(o.Methods) == 0 {
		return nil, fmt.Errorf("%w: did: no methods allowed", errconfig.ErrConfig)
	}
	if o.Limit < 0 {
		return nil, fmt.Errorf("%w: did: negative document limit", errconfig.ErrConfig)
	}
	r := didresolve.Resolver{
		Methods: slices.Clone(o.Methods), Client: o.Client, Limit: o.Limit,
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &Resolver{resolver: r}, nil
}

// KeyResolution is the DID issuer-key mechanism.
func (r *Resolver) KeyResolution() credential.KeyResolution { return credential.KeyResolutionDID }

// Resolve resolves the locator to assertion keys, or authentication keys for a holder.
func (r *Resolver) Resolve(ctx context.Context, request credential.ResolveRequest) (credential.ResolvedKeys, error) {
	if r == nil || len(r.resolver.Methods) == 0 {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: did: resolver not constructed", errconfig.ErrConfig)
	}
	relationship := didresolve.RelationshipAssertionMethod
	if request.Subject == credential.KeySubjectHolder {
		relationship = didresolve.RelationshipAuthentication
	}
	if purpose := request.Locator.ProofPurpose; purpose != "" && purpose != string(relationship) {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: did: proof purpose %q", credential.ErrRefused, purpose)
	}
	reference := request.Locator.DIDReference()
	methods, err := r.resolver.Resolve(ctx, reference, relationship)
	if err != nil {
		switch {
		case errors.Is(err, errconfig.ErrConfig):
			return credential.ResolvedKeys{}, err
		case errors.Is(err, didresolve.ErrFetch):
			return credential.ResolvedKeys{}, fmt.Errorf("%w: did: %w", porterr.ErrUnavailable, err)
		case errors.Is(err, didresolve.ErrMalformed), errors.Is(err, didresolve.ErrMethodNotAllowed),
			errors.Is(err, didresolve.ErrNotFound), errors.Is(err, didresolve.ErrRelationship),
			errors.Is(err, didresolve.ErrVerificationMaterial), errors.Is(err, didresolve.ErrDocumentRefused):
			return credential.ResolvedKeys{}, fmt.Errorf("%w: did: %w", credential.ErrRefused, err)
		default:
			return credential.ResolvedKeys{}, fmt.Errorf("did: resolve: %w", err)
		}
	}
	candidates := make([]key.PublicKey, len(methods))
	ids := make([]string, len(methods))
	for i, method := range methods {
		candidates[i] = method.Public
		ids[i] = method.ID
	}
	issuer, _, _ := strings.Cut(reference, "#")
	return credential.ResolvedKeys{
		KeyResolution: credential.KeyResolutionDID,
		Identity:      credential.KeyIdentity{Kind: credential.KeyIdentityKindDID, Value: issuer},
		Candidates:    candidates,
		CandidateIDs:  ids,
	}, nil
}
