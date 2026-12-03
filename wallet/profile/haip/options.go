// Package haip composes the HAIP 1.0 wallet and protocol defaults.
package haip

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/x509hash"
	"github.com/trustknots/vcknots/wallet/status/tokenlist"
	issuerdid "github.com/trustknots/vcknots/wallet/trust/resolve/did"
	issuerx509 "github.com/trustknots/vcknots/wallet/trust/resolve/x509"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

// Config supplies host ports and the OAuth client identity; Repository and Keys are required on every platform.
type Config struct {
	Repository        wallet.Repository
	Keys              key.Store
	Roots             wallet.RootsOfTrust
	IssuerKeys        []wallet.PublicKeyResolver
	TypeMetadata      sdjwtvc.TypeMetadata
	WalletAttester    oid4vci.WalletAttester
	KeyAttester       oid4vci.KeyAttester
	HTTPClient        *http.Client
	ClientInstanceKey *key.Ref
	ClientID          string
	RedirectURI       string
	Now               func() time.Time
	Logger            *slog.Logger
	NewID             func() string
	NewToken          func() string
}

// Preset assembles wallet and protocol options for HAIP without I/O.
// The HTTP client used for metadata and status retrieval must restrict destinations.
// A nil Config.HTTPClient uses [NewHTTPClient].
func Preset(c Config) (wallet.Options, oid4vci.Options, oid4vp.Options, error) {
	fail := func(err error) (wallet.Options, oid4vci.Options, oid4vp.Options, error) {
		return wallet.Options{}, oid4vci.Options{}, oid4vp.Options{}, fmt.Errorf("haip: %w", err)
	}
	if errconfig.IsNilPort(c.Repository) {
		return fail(fmt.Errorf("%w: repository is required", wallet.ErrConfig))
	}
	if errconfig.IsNilPort(c.Keys) {
		return fail(fmt.Errorf("%w: keys are required", wallet.ErrConfig))
	}
	if c.HTTPClient == nil {
		c.HTTPClient = NewHTTPClient()
	}
	if c.Roots == nil {
		c.Roots = &static.RootsOfTrust{}
	}
	if c.TypeMetadata == nil {
		metadata, err := sdjwtvc.NewHTTPTypeMetadata(c.HTTPClient)
		if err != nil {
			return fail(err)
		}
		c.TypeMetadata = metadata
	}
	format, err := sdjwtvc.New(sdjwtvc.Options{TypeMetadata: c.TypeMetadata, Policy: sdjwtvc.MetadataPolicyIfAvailable, Now: c.Now, Logger: c.Logger})
	if err != nil {
		return fail(err)
	}
	issuer, err := issuerx509.New(issuerx509.Options{Roots: c.Roots})
	if err != nil {
		return fail(err)
	}
	authenticator, err := x509hash.New(x509hash.Options{Roots: c.Roots})
	if err != nil {
		return fail(err)
	}
	status, err := tokenlist.New(tokenlist.Options{Client: c.HTTPClient})
	if err != nil {
		return fail(err)
	}
	holder, err := issuerdid.New(issuerdid.Options{Methods: []string{"jwk", "key"}})
	if err != nil {
		return fail(err)
	}
	resolvers := []wallet.PublicKeyResolver{issuer, holder}
	for _, resolver := range c.IssuerKeys {
		if errconfig.IsNilPort(resolver) || !strings.HasPrefix(string(resolver.KeyResolution()), "host:") || resolver.KeyResolution() == "host:" {
			return fail(fmt.Errorf("%w: additional issuer keys require a named host mechanism", wallet.ErrConfig))
		}
		resolvers = append(resolvers, resolver)
	}
	w := wallet.Options{
		Repository: c.Repository, Keys: c.Keys, Formats: []wallet.Format{format}, IssuerKeys: resolvers,
		Status: []wallet.StatusResolver{status}, Now: c.Now, Logger: c.Logger, NewID: c.NewID,
		CredentialPolicy: credential.Policy{
			Formats:           []string{"dc+sd-jwt"},
			DIDMethods:        []string{"jwk", "key"},
			SigningAlgorithms: []string{"ES256", "ES384", "ES512", "EdDSA"},
			Issuers:           []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C, Binding: credential.BindingNone}},
		},
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}, AllowUnsignedDCAPI: true, AlwaysKeyBinding: true},
	}
	vci := oid4vci.Options{
		Keys: c.Keys, WalletAttester: c.WalletAttester, KeyAttester: c.KeyAttester, ClientInstanceKey: c.ClientInstanceKey,
		ClientID: c.ClientID, RedirectURI: c.RedirectURI, Now: c.Now, Logger: c.Logger, NewToken: c.NewToken,
		DPoP: oid4vci.DPoPPolicyRequired, RequirePAR: true, RequireClientAuthentication: true,
		RequireAuthorizationResponseIssuer: true, RequireScopeAuthorization: true,
	}
	vp := oid4vp.Options{Authenticators: []oid4vp.VerifierAuthenticator{authenticator}, ResponseModes: []string{"direct_post.jwt", "dc_api.jwt"}, Now: c.Now, NewID: c.NewID, NewToken: c.NewToken}
	return w, vci, vp, nil
}
