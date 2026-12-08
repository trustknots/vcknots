// Package x509 resolves issuer keys through a trusted X.509 certificate path.
package x509

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/trust"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/x509chain"
	"github.com/trustknots/vcknots/wallet/key"
)

// Options supplies the roots and optional CRL transport.
type Options struct {
	Roots     trust.RootsOfTrust
	CRLClient *http.Client
}

// Resolver resolves x5c against the roots configured for the requested subject.
type Resolver struct{ options Options }

var _ trust.KeyResolver = (*Resolver)(nil)

// New constructs a resolver, refusing missing roots with errconfig.ErrConfig.
func New(o Options) (*Resolver, error) {
	if errconfig.IsNilPort(o.Roots) {
		return nil, fmt.Errorf("%w: x509: roots are required", errconfig.ErrConfig)
	}
	return &Resolver{options: o}, nil
}

func (r *Resolver) KeyResolution() credential.KeyResolution { return credential.KeyResolutionX5C }

// Resolve verifies the locator's certificate chain using roots for the credential
// issuer or status issuer, then returns the leaf key and certificate identity.
func (r *Resolver) Resolve(ctx context.Context, request credential.ResolveRequest) (credential.ResolvedKeys, error) {
	if r == nil || r.options.Roots == nil {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: x509: roots are required", errconfig.ErrConfig)
	}
	var purpose trust.Purpose
	switch request.Subject {
	case credential.KeySubjectCredentialIssuer:
		purpose = trust.PurposeIssuerKeys
	case credential.KeySubjectStatusIssuer:
		purpose = trust.PurposeStatusLists
	default:
		return credential.ResolvedKeys{}, fmt.Errorf("x509: unknown key subject %d", request.Subject)
	}
	roots, err := trust.LoadRoots(ctx, r.options.Roots, purpose)
	if err != nil {
		return credential.ResolvedKeys{}, fmt.Errorf("x509: roots: %w", err)
	}
	var anchors [][]byte
	for _, root := range roots {
		if len(root.Certificate) == 0 {
			continue
		}
		anchors = append(anchors, root.Certificate)
	}
	o := x509chain.Options{Roots: anchors, Now: request.Time.Now, ClockSkew: request.Time.ClockSkew}
	if r.options.CRLClient != nil {
		o.CRL = &x509chain.CRLOptions{Client: r.options.CRLClient}
	}
	path, err := x509chain.Verify(ctx, request.Locator.X5C, o)
	if err != nil {
		switch {
		case errors.Is(err, errconfig.ErrConfig):
			return credential.ResolvedKeys{}, err
		case errors.Is(err, x509chain.ErrCRLUnavailable):
			return credential.ResolvedKeys{}, fmt.Errorf("%w: %w", porterr.ErrUnavailable, err)
		case errors.Is(err, x509chain.ErrMalformed), errors.Is(err, x509chain.ErrUntrusted):
			return credential.ResolvedKeys{}, fmt.Errorf("%w: %w", credential.ErrRefused, err)
		default:
			return credential.ResolvedKeys{}, err
		}
	}
	leaf := path[0]
	jwk, err := (jose.JSONWebKey{Key: leaf.PublicKey}).MarshalJSON()
	if err != nil {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: x509: public JWK: %w", credential.ErrRefused, err)
	}
	public, err := key.ParsePublicKey(jwk)
	if err != nil {
		return credential.ResolvedKeys{}, fmt.Errorf("%w: x509: leaf key: %w", credential.ErrRefused, err)
	}
	issuer := credential.KeyIdentity{Kind: credential.KeyIdentityKindX509Subject, Value: leaf.Subject.String(), DNSNames: slices.Clone(leaf.DNSNames)}
	for _, uri := range leaf.URIs {
		issuer.URIs = append(issuer.URIs, uri.String())
	}
	var aki []string
	for _, cert := range path[:len(path)-1] {
		if len(cert.AuthorityKeyId) != 0 {
			id := base64.RawURLEncoding.EncodeToString(cert.AuthorityKeyId)
			if !slices.Contains(aki, id) {
				aki = append(aki, id)
			}
		}
	}
	return credential.ResolvedKeys{KeyResolution: r.KeyResolution(), Identity: issuer, Candidates: []key.PublicKey{public}, Root: x509chain.Hash(path[len(path)-1].Raw), Authorities: map[string][]string{"aki": aki}}, nil
}
