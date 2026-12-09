package oid4vp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// ErrVerifierSignature reports that a signature required to authenticate a request did not verify.
var ErrVerifierSignature = errors.New("oid4vp: verifier signature verification failed")

func isClientIDPrefix(p presentation.Prefix) bool {
	switch p {
	case presentation.PrefixRedirectURI, presentation.PrefixX509SANDNS, presentation.PrefixX509Hash,
		presentation.PrefixDecentralizedIdentifier, presentation.PrefixVerifierAttestation, presentation.PrefixOpenIDFederation:
		return true
	}
	return false
}

func clientIDPrefix(id string) (presentation.Prefix, error) {
	prefix, value, ok := strings.Cut(id, ":")
	p := presentation.Prefix(prefix)
	if !ok || value == "" || !isClientIDPrefix(p) {
		return "", fmt.Errorf("%w: oid4vp: client_id %q", presentation.ErrPrefix, id)
	}
	return p, nil
}

type requestAuthentication struct {
	verifier   presentation.Verifier
	metadata   relyingPartyMetadata
	signatures []SignedRequest
}

type noAuthenticatedRequest struct{ error }

func (e noAuthenticatedRequest) Unwrap() error { return e.error }

func (c *Client) authenticate(ctx context.Context, signatures []SignedRequest, metadata json.RawMessage) (requestAuthentication, error) {
	o := c.options
	verification := credential.VerificationTime{Now: o.Now(), ClockSkew: o.ClockSkew}
	if err := verification.Validate(); err != nil {
		return requestAuthentication{}, fmt.Errorf("oid4vp: %w", err)
	}
	result := requestAuthentication{metadata: relyingPartyMetadata{raw: metadata}}
	signatureRejected := false
	for _, s := range signatures {
		p, err := clientIDPrefix(s.ClientID)
		if err != nil {
			return requestAuthentication{}, err
		}
		if p != presentation.PrefixRedirectURI && (len(s.SigningInput) == 0 || len(s.Signature) == 0) {
			return requestAuthentication{}, fmt.Errorf("%w: oid4vp: %s requires a signed request", presentation.ErrUnauthenticated, p)
		}
		a := c.authenticators[p]
		if a == nil {
			return requestAuthentication{}, fmt.Errorf("%w: oid4vp: unregistered prefix %q", presentation.ErrPrefix, p)
		}
		if len(s.SigningInput) > 0 {
			if err := verifyRequestClaims(s, o, verification); err != nil {
				return requestAuthentication{}, err
			}
		}
		var auth presentation.Authentication
		if p == presentation.PrefixOpenIDFederation {
			withMetadata, ok := a.(MetadataAuthenticator)
			if !ok {
				return requestAuthentication{}, fmt.Errorf("%w: oid4vp: openid_federation authenticator must supply metadata", errconfig.ErrConfig)
			}
			var resolved json.RawMessage
			auth, resolved, err = withMetadata.AuthenticateMetadata(ctx, s, verification)
			if err == nil {
				if result.metadata.fromChain && !bytes.Equal(result.metadata.raw, resolved) {
					return requestAuthentication{}, fmt.Errorf("%w: oid4vp: federation signatures resolved different metadata", presentation.ErrRefused)
				}
				result.metadata = relyingPartyMetadata{raw: resolved, fromChain: true}
			}
		} else {
			auth, err = a.Authenticate(ctx, s, verification)
		}
		if err != nil {
			if errors.Is(err, jws.ErrSignature) {
				err = fmt.Errorf("%w: %w", ErrVerifierSignature, err)
			}
			if s.multisigned && o.AcceptAnyDCAPISignature && signerRefused(err) {
				signatureRejected = signatureRejected || errors.Is(err, ErrVerifierSignature)
				continue
			}
			return requestAuthentication{}, fmt.Errorf("oid4vp: authenticate %s: %w", p, err)
		}
		if auth.Prefix != p || auth.ClientID != s.ClientID {
			return requestAuthentication{}, fmt.Errorf("oid4vp: authenticator returned a different prefix or client_id")
		}
		auth.Identity, err = authenticatedIdentity(auth.Identity)
		if err != nil {
			return requestAuthentication{}, err
		}
		result.verifier.Authentications = append(result.verifier.Authentications, auth)
		result.signatures = append(result.signatures, s)
	}
	if len(result.signatures) == 0 {
		if signatureRejected {
			return requestAuthentication{}, noAuthenticatedRequest{fmt.Errorf("%w: %w", presentation.ErrUnauthenticated, ErrVerifierSignature)}
		}
		return requestAuthentication{}, noAuthenticatedRequest{fmt.Errorf("%w: oid4vp: no authenticated request", presentation.ErrUnauthenticated)}
	}
	return result, nil
}

// signerRefused distinguishes a negative trust decision from a malformed request
// or a verifier that could not complete its check.
func signerRefused(err error) bool {
	return errors.Is(err, presentation.ErrRefused) &&
		!errors.Is(err, presentation.ErrMalformed) && !errors.Is(err, errconfig.ErrConfig) &&
		!errors.Is(err, porterr.ErrUnavailable) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}
