package oid4vci

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/logging"
	"github.com/trustknots/vcknots/wallet/key"
)

// DPoPPolicy selects whether issuance uses sender-constrained tokens.
type DPoPPolicy uint8

const (
	// DPoPPolicyIfSupported uses DPoP when discovery or a trusted algorithm pin permits it.
	DPoPPolicyIfSupported DPoPPolicy = iota
	// DPoPPolicyRequired refuses issuance without DPoP.
	DPoPPolicyRequired
	// DPoPPolicyDisabled refuses DPoP-bound continuations and never creates DPoP proofs.
	DPoPPolicyDisabled
)

// Options supplies issuance ports, client identity, batch size and required capabilities.
// BatchSize zero requests one credential; nil Now uses time.Now and AllowHTTP permits local development endpoints.
type Options struct {
	Logger                      *slog.Logger
	WalletAttester              WalletAttester
	KeyAttester                 KeyAttester
	Keys                        key.Store            // OAuth client authentication keys. The Wallet owns DPoP keys.
	ClientInstanceKey           *key.Ref             // required for pre-issued attestation; New copies the reference
	PrivateKeyJWT               *PrivateKeyJWTConfig // selects registered authentication and excludes wallet attestation
	DPoPAlgorithm               key.Algorithm        // explicit pin; absent discovery permits ES256 only
	ClientID                    string
	BatchSize                   int
	MaxBatchSize                int // zero defaults to 100 proofs per request
	DPoP                        DPoPPolicy
	RequireClientAuthentication bool
	AllowHTTP                   bool
	Now                         func() time.Time
	// NewToken supplies distinct, URL-safe tokens with at least 128 bits of entropy. Nil uses crypto/rand.Text.
	NewToken func() string

	RedirectURI                        string
	RequirePAR                         bool
	RequireAuthorizationResponseIssuer bool
	RequireScopeAuthorization          bool
}

// Client is the Wallet's OAuth Client for credential issuance; use New before calling its operations.
type Client struct {
	attestationMu sync.Mutex
	attestations  map[string]*walletAttestationCache
	issuances     IssuanceOperations
	http          *http.Client
	options       Options
	registration  *registrationBinding
}

// New validates the required dependencies and defaults Now to time.Now.
func New(w *wallet.Wallet, c *http.Client, o Options) (*Client, error) {
	if w.Issuances() == (wallet.Issuances{}) {
		return nil, fmt.Errorf("%w: oid4vci: wallet is required", wallet.ErrConfig)
	}
	return NewWithIssuances(w.Issuances(), c, o)
}

// NewWithIssuances constructs a client with the issuance operations it calls.
func NewWithIssuances(issuances IssuanceOperations, c *http.Client, o Options) (*Client, error) {
	if errconfig.IsNilPort(issuances) || issuances == (wallet.Issuances{}) || c == nil {
		return nil, fmt.Errorf("%w: oid4vci: issuance operations and HTTP client are required", wallet.ErrConfig)
	}
	grantKeys := issuances.GrantKeyStore()
	for _, port := range []struct {
		name  string
		value any
	}{{"keys", o.Keys}, {"grant key store", grantKeys}, {"wallet attester", o.WalletAttester}, {"key attester", o.KeyAttester}} {
		if port.value != nil && errconfig.IsNilPort(port.value) {
			return nil, fmt.Errorf("%w: oid4vci: typed nil %s", wallet.ErrConfig, port.name)
		}
	}
	if o.MaxBatchSize == 0 {
		o.MaxBatchSize = 100
	}
	if o.BatchSize < 0 || o.MaxBatchSize < 1 || o.BatchSize > o.MaxBatchSize {
		return nil, fmt.Errorf("%w: oid4vci: batch size outside wallet limit", wallet.ErrConfig)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.NewToken == nil {
		o.NewToken = rand.Text
	}
	o.Logger = logging.OrDiscard(o.Logger)
	if o.DPoP > DPoPPolicyDisabled || o.DPoP == DPoPPolicyDisabled && o.DPoPAlgorithm != "" {
		return nil, fmt.Errorf("%w: oid4vci: invalid DPoP policy or disabled algorithm pin", wallet.ErrConfig)
	}
	if o.ClientInstanceKey != nil {
		ref := *o.ClientInstanceKey
		o.ClientInstanceKey = &ref
	}
	client := &Client{issuances: issuances, http: c, options: o}
	if err := client.configurePrivateKeyJWT(); err != nil {
		return nil, err
	}
	if o.DPoPAlgorithm != "" && (grantKeys == nil || o.DPoPAlgorithm.SignatureSize() == 0) {
		return nil, fmt.Errorf("%w: oid4vci: DPoP pin requires a supported algorithm and key store", wallet.ErrConfig)
	}
	return client, nil
}

func (c *Client) validate() error {
	if c == nil || c.issuances == nil || c.http == nil || c.options.Now == nil {
		return fmt.Errorf("%w: oid4vci: use New to configure the client", wallet.ErrConfig)
	}
	return nil
}
