package oid4vp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/presentation"
)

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

func (c *Client) authenticate(ctx context.Context, signatures []SignedRequest, metadata json.RawMessage) (presentation.Verifier, relyingPartyMetadata, error) {
	o := c.options
	verification := credential.VerificationTime{Now: o.Now(), ClockSkew: o.ClockSkew}
	if err := verification.Validate(); err != nil {
		return presentation.Verifier{}, relyingPartyMetadata{}, fmt.Errorf("oid4vp: %w", err)
	}
	var v presentation.Verifier
	selected := relyingPartyMetadata{raw: metadata}
	for _, s := range signatures {
		p, err := clientIDPrefix(s.ClientID)
		if err != nil {
			return presentation.Verifier{}, relyingPartyMetadata{}, err
		}
		if p != presentation.PrefixRedirectURI && (len(s.SigningInput) == 0 || len(s.Signature) == 0) {
			return presentation.Verifier{}, relyingPartyMetadata{}, fmt.Errorf("%w: oid4vp: %s requires a signed request", presentation.ErrUnauthenticated, p)
		}
		a := c.authenticators[p]
		if a == nil {
			return presentation.Verifier{}, relyingPartyMetadata{}, fmt.Errorf("%w: oid4vp: unregistered prefix %q", presentation.ErrPrefix, p)
		}
		if len(s.SigningInput) > 0 {
			if err := verifyRequestClaims(s, o, verification); err != nil {
				return presentation.Verifier{}, relyingPartyMetadata{}, err
			}
		}
		var auth presentation.Authentication
		if p == presentation.PrefixOpenIDFederation {
			withMetadata, ok := a.(MetadataAuthenticator)
			if !ok {
				return presentation.Verifier{}, relyingPartyMetadata{}, fmt.Errorf("%w: oid4vp: openid_federation authenticator must supply metadata", errconfig.ErrConfig)
			}
			var resolved json.RawMessage
			auth, resolved, err = withMetadata.AuthenticateMetadata(ctx, s, verification)
			if err == nil {
				if selected.fromChain && !bytes.Equal(selected.raw, resolved) {
					return presentation.Verifier{}, relyingPartyMetadata{}, fmt.Errorf("%w: oid4vp: federation signatures resolved different metadata", presentation.ErrRefused)
				}
				selected = relyingPartyMetadata{raw: resolved, fromChain: true}
			}
		} else {
			auth, err = a.Authenticate(ctx, s, verification)
		}
		if err != nil {
			return presentation.Verifier{}, relyingPartyMetadata{}, fmt.Errorf("oid4vp: authenticate %s: %w", p, err)
		}
		if auth.Prefix != p || auth.ClientID != s.ClientID {
			return presentation.Verifier{}, relyingPartyMetadata{}, fmt.Errorf("oid4vp: authenticator returned a different prefix or client_id")
		}
		auth.Identity, err = authenticatedIdentity(auth.Identity)
		if err != nil {
			return presentation.Verifier{}, relyingPartyMetadata{}, err
		}
		v.Authentications = append(v.Authentications, auth)
	}
	if len(v.Authentications) == 0 {
		return v, relyingPartyMetadata{}, fmt.Errorf("%w: oid4vp: no authenticated request", presentation.ErrUnauthenticated)
	}
	return v, selected, nil
}
