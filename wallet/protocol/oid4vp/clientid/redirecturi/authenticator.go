// Package redirecturi binds an unsigned OpenID4VP request to its full response endpoint.
package redirecturi

import (
	"context"
	"fmt"
	"strings"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

// Authenticator authenticates unsigned requests with the redirect_uri Client Identifier Prefix.
type Authenticator struct{}

// Prefix returns the redirect_uri Client Identifier Prefix.
func (Authenticator) Prefix() presentation.Prefix { return presentation.PrefixRedirectURI }

// Authenticate requires the part of the unsigned Client Identifier after redirect_uri:
// to match the full response endpoint.
func (Authenticator) Authenticate(_ context.Context, s oid4vp.SignedRequest, _ credential.VerificationTime) (presentation.Authentication, error) {
	endpoint, ok := strings.CutPrefix(s.ClientID, "redirect_uri:")
	if !ok || endpoint == "" || endpoint != s.ResponseURI || len(s.SigningInput) != 0 || len(s.Signature) != 0 {
		return presentation.Authentication{}, fmt.Errorf("%w: redirecturi: unsigned request must bind the full response endpoint", presentation.ErrUnauthenticated)
	}
	return presentation.Authentication{Prefix: presentation.PrefixRedirectURI, ClientID: s.ClientID}, nil
}
