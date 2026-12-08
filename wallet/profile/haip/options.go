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
	"github.com/trustknots/vcknots/wallet/format/mdoc"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/x509hash"
	"github.com/trustknots/vcknots/wallet/status/tokenlist"
	"github.com/trustknots/vcknots/wallet/trust"
	issuerdid "github.com/trustknots/vcknots/wallet/trust/resolve/did"
	issuerx509 "github.com/trustknots/vcknots/wallet/trust/resolve/x509"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

// Config supplies host ports and the OAuth client identity; Repository and Keys are required on every platform.
type Config struct {
	Repository wallet.Repository
	Keys       key.AllocatingStore // Wallet-managed keys: holder, grant, DPoP and generated client instance keys.
	// ClientKeys signs with the host's ClientInstanceKey or registered client key; nil uses Keys.
	ClientKeys        key.SigningStore
	Roots             trust.RootsOfTrust
	KeyResolvers      []trust.KeyResolver
	TypeMetadata      sdjwtvc.TypeMetadata
	EnableMdoc        bool // Accept ISO mdoc in addition to SD-JWT VC.
	CheckIssuerCRLs   bool // Require current CRLs when resolving issuer certificate chains.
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
// The HTTP client that fetches metadata and status lists must restrict destinations.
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
	clientKeys := key.SigningStore(c.Keys)
	if c.ClientKeys != nil {
		if errconfig.IsNilPort(c.ClientKeys) {
			return fail(fmt.Errorf("%w: typed nil client keys", wallet.ErrConfig))
		}
		clientKeys = c.ClientKeys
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
	format, err := sdjwtvc.New(sdjwtvc.Options{TypeMetadata: c.TypeMetadata, Policy: sdjwtvc.MetadataPolicyIfAvailable, Logger: c.Logger})
	if err != nil {
		return fail(err)
	}
	issuerOptions := issuerx509.Options{Roots: c.Roots}
	if c.CheckIssuerCRLs {
		issuerOptions.CRLClient = c.HTTPClient
	}
	issuer, err := issuerx509.New(issuerOptions)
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
	resolvers := []trust.KeyResolver{issuer, holder}
	for _, resolver := range c.KeyResolvers {
		var mechanism credential.KeyResolution
		if !errconfig.IsNilPort(resolver) {
			mechanism = resolver.KeyResolution()
		}
		if !mechanism.IsKnown() || !strings.HasPrefix(string(mechanism), "host:") {
			return fail(fmt.Errorf("%w: additional issuer keys require a named host mechanism", wallet.ErrConfig))
		}
		resolvers = append(resolvers, resolver)
	}
	w := wallet.Options{
		Repository: c.Repository, Keys: c.Keys, Formats: []wallet.Format{format}, KeyResolvers: resolvers,
		Status: []wallet.StatusResolver{status}, Now: c.Now, Logger: c.Logger, NewID: c.NewID,
		CredentialPolicy: credential.Policy{
			Formats:           []string{"dc+sd-jwt"},
			DIDMethods:        []string{"jwk", "key"},
			SigningAlgorithms: []string{"ES256", "ES384", "ES512", "EdDSA"},
			Issuers:           []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C, Binding: credential.BindingNone}},
		},
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}, AllowUnsignedDCAPI: true, AlwaysKeyBinding: true},
	}
	if c.EnableMdoc {
		mdocFormat := mdoc.Format{}
		w.Formats = append(w.Formats, mdocFormat)
		w.CredentialPolicy.Formats = append(w.CredentialPolicy.Formats, mdocFormat.ID())
		w.CredentialPolicy.SigningAlgorithms = append(w.CredentialPolicy.SigningAlgorithms, "ESP256", "ESP384", "ESP512", "Ed25519")
	}
	vci := oid4vci.Options{
		HTTPClient: c.HTTPClient,
		Keys:       clientKeys, WalletAttester: c.WalletAttester, KeyAttester: c.KeyAttester, ClientInstanceKey: c.ClientInstanceKey,
		ClientID: c.ClientID, RedirectURI: c.RedirectURI, Now: c.Now, Logger: c.Logger, NewToken: c.NewToken,
		DPoP: oid4vci.DPoPPolicyRequired, RequirePAR: true, RequireClientAuthentication: true,
		RequireAuthorizationResponseIssuer: true, RequireScopeAuthorization: true,
	}
	vp := oid4vp.Options{
		HTTPClient:     c.HTTPClient,
		Authenticators: []oid4vp.VerifierAuthenticator{authenticator}, ResponseModes: []string{"direct_post.jwt", "dc_api.jwt"},
		AcceptAnyDCAPISignature: true, Now: c.Now, NewID: c.NewID, NewToken: c.NewToken,
	}
	return w, vci, vp, nil
}
