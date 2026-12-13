// Package did authenticates decentralized_identifier requests with DID authentication keys.
// Hosts using did:web must supply a client that refuses private and loopback
// destination addresses, including addresses obtained through DNS resolution.
package did

import (
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/didresolve"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

// Options configures DID methods and bounded did:web retrievals.
type Options struct {
	Methods []string     // required, non-empty subset of jwk, key and web
	Client  *http.Client // required for web
	Limit   int64        // maximum document bytes; zero means 64 KiB
}

// Authenticator authenticates requests under the decentralized_identifier prefix.
type Authenticator struct {
	resolver didresolve.Resolver
}

var _ oid4vp.VerifierAuthenticator = (*Authenticator)(nil)

// New builds an Authenticator, refusing missing or unsupported configuration with errconfig.ErrConfig.
func New(o Options) (*Authenticator, error) {
	if len(o.Methods) == 0 {
		return nil, fmt.Errorf("%w: did: no methods allowed", errconfig.ErrConfig)
	}
	r := didresolve.Resolver{
		Methods: slices.Clone(o.Methods), Client: o.Client, Limit: o.Limit,
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &Authenticator{resolver: r}, nil
}

// Prefix returns the decentralized_identifier Client Identifier Prefix.
func (*Authenticator) Prefix() presentation.Prefix {
	return presentation.PrefixDecentralizedIdentifier
}

// Authenticate authenticates r with its kid's DID authentication key, without asserting an identity or root of trust.
func (a *Authenticator) Authenticate(ctx context.Context, r oid4vp.SignedRequest, _ credential.VerificationTime) (presentation.Authentication, error) {
	if a == nil || len(a.resolver.Methods) == 0 {
		return presentation.Authentication{}, fmt.Errorf("%w: did: authenticator was not constructed", errconfig.ErrConfig)
	}
	did, ok := strings.CutPrefix(r.ClientID, string(a.Prefix())+":")
	if !ok || did == "" {
		return presentation.Authentication{}, fmt.Errorf("%w: did: client_id lacks the decentralized_identifier prefix", presentation.ErrRefused)
	}
	headerBytes, err := r.ProtectedHeader()
	if err != nil {
		return presentation.Authentication{}, fmt.Errorf("did: %w", err)
	}
	message, err := jws.Parse(string(r.SigningInput)+"."+base64.RawURLEncoding.EncodeToString(r.Signature), jws.Algorithms())
	if err != nil {
		return presentation.Authentication{}, fmt.Errorf("%w: did: request JWS: %w", presentation.ErrRefused, err)
	}
	kid := message.Header.KeyID
	kidDID, fragment, hasFragment := strings.Cut(kid, "#")
	if !hasFragment || fragment == "" || kidDID != did {
		return presentation.Authentication{}, fmt.Errorf("%w: did: kid %q is not a verification method of %q", presentation.ErrRefused, kid, did)
	}
	methods, err := a.resolver.Resolve(ctx, kid, didresolve.RelationshipAuthentication)
	if err != nil {
		switch {
		case errors.Is(err, errconfig.ErrConfig):
			return presentation.Authentication{}, err
		case errors.Is(err, didresolve.ErrFetch):
			return presentation.Authentication{}, fmt.Errorf("%w: did: resolve kid: %w", porterr.ErrUnavailable, err)
		case errors.Is(err, didresolve.ErrDocumentRefused), errors.Is(err, didresolve.ErrMalformed), errors.Is(err, didresolve.ErrMethodNotAllowed), errors.Is(err, didresolve.ErrNotFound), errors.Is(err, didresolve.ErrRelationship), errors.Is(err, didresolve.ErrVerificationMaterial):
			return presentation.Authentication{}, fmt.Errorf("%w: did: resolve kid: %w", presentation.ErrRefused, err)
		default:
			return presentation.Authentication{}, fmt.Errorf("did: resolve kid: %w", err)
		}
	}
	var header struct {
		JWK jsontext.Value `json:"jwk"`
	}
	// JOSE permits unknown non-critical header parameters (RFC 7515 section 4).
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return presentation.Authentication{}, fmt.Errorf("%w: did: protected header: %w", presentation.ErrRefused, err)
	}
	if header.JWK != nil {
		public, err := key.ParsePublicKey(header.JWK)
		if err != nil {
			return presentation.Authentication{}, fmt.Errorf("%w: did: header jwk: %w", presentation.ErrRefused, err)
		}
		got, err := public.Thumbprint()
		if err != nil {
			return presentation.Authentication{}, fmt.Errorf("did: header key thumbprint: %w", err)
		}
		want, err := methods[0].Public.Thumbprint()
		if err != nil {
			return presentation.Authentication{}, fmt.Errorf("did: resolved key thumbprint: %w", err)
		}
		if got != want {
			return presentation.Authentication{}, fmt.Errorf("%w: did: header jwk differs from the resolved authentication key", presentation.ErrRefused)
		}
	}
	public, err := methods[0].Public.CryptoKey()
	if err != nil {
		return presentation.Authentication{}, fmt.Errorf("did: resolved key: %w", err)
	}
	if _, err := message.Verify(public); err != nil {
		return presentation.Authentication{}, fmt.Errorf("%w: did: request signature: %w", presentation.ErrRefused, err)
	}
	return presentation.Authentication{Prefix: a.Prefix(), ClientID: r.ClientID}, nil
}
