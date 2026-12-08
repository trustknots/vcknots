package oid4vp

import (
	"fmt"
	"net/http"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// Options configures request authentication and transport. HTTPClient is required; nil Now uses time.Now.
type Options struct {
	HTTPClient *http.Client
	// New registers each authenticator under its current prefix. OpenID Federation requires a [MetadataAuthenticator].
	Authenticators    []VerifierAuthenticator
	AllowHTTP         bool
	WalletAudience    []string
	SigningAlgorithms []string
	ClockSkew         time.Duration
	Now               func() time.Time
	// NewID generates unique, unpredictable IDs for refused sessions. Nil uses crypto/rand.Text.
	NewID func() string
	// NewToken supplies distinct, URL-safe nonces with at least 128 bits of entropy. Nil uses crypto/rand.Text.
	NewToken             func() string
	TransactionDataTypes []TransactionDataType
	ResponseModes        []string // empty allows every supported mode
	// AcceptAnyDCAPISignature accepts a multi-signed DC API request when at least one
	// supported signer authenticates. Unsupported signers and those refused by their authenticator
	// contribute no identity or metadata. By default every allowed signer must authenticate.
	AcceptAnyDCAPISignature bool
}

func validateRequestOptions(o Options) (map[presentation.Prefix]VerifierAuthenticator, error) {
	if o.HTTPClient == nil {
		return nil, fmt.Errorf("%w: oid4vp: nil HTTP client", errconfig.ErrConfig)
	}
	if err := credential.ValidateClockSkew(o.ClockSkew); err != nil {
		return nil, fmt.Errorf("oid4vp: %w", err)
	}
	for _, mode := range o.ResponseModes {
		if _, ok := responseModes[mode]; !ok {
			return nil, fmt.Errorf("%w: oid4vp: unknown response mode %q", errconfig.ErrConfig, mode)
		}
	}
	registered := make(map[presentation.Prefix]VerifierAuthenticator, len(o.Authenticators))
	for _, a := range o.Authenticators {
		if errconfig.IsNilPort(a) {
			return nil, fmt.Errorf("%w: oid4vp: nil authenticator", errconfig.ErrConfig)
		}
		p := a.Prefix()
		if !isClientIDPrefix(p) || registered[p] != nil {
			return nil, fmt.Errorf("%w: oid4vp: unknown or duplicate authenticator prefix %q", errconfig.ErrConfig, p)
		}
		if _, ok := a.(MetadataAuthenticator); p == presentation.PrefixOpenIDFederation && !ok {
			return nil, fmt.Errorf("%w: oid4vp: openid_federation authenticator must supply metadata", errconfig.ErrConfig)
		}
		registered[p] = a
	}
	for _, alg := range o.SigningAlgorithms {
		if !slices.ContainsFunc(jws.Algorithms(), func(a jose.SignatureAlgorithm) bool { return string(a) == alg }) {
			return nil, fmt.Errorf("%w: oid4vp: unsupported signing algorithm %q", errconfig.ErrConfig, alg)
		}
	}
	for _, aud := range o.WalletAudience {
		if aud == "" {
			return nil, fmt.Errorf("%w: oid4vp: empty wallet audience", errconfig.ErrConfig)
		}
	}
	if err := validateTransactionDataTypes(o.TransactionDataTypes); err != nil {
		return nil, err
	}
	return registered, nil
}
