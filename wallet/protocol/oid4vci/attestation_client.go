package oid4vci

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/wire"
)

const (
	clientAttestationMethod    = "attest_jwt_client_auth"
	attestationChallengeHeader = "OAuth-Client-Attestation-Challenge"
)

type walletAttestation struct {
	AuthorizationServer string
	JWT                 string
	ClientID            string
	Instance            key.Ref
	Challenge           string
	Generated           bool
	WalletManaged       bool `json:",omitzero"`
}

// FixedWalletAttester supplies a host-provisioned JWT for exactly one Authorization Server.
type FixedWalletAttester struct {
	JWT                 string
	ClientID            string
	AuthorizationServer string
}

// Attest returns the configured JWT after checking its binding to the requested key and server.
func (a FixedWalletAttester) Attest(_ context.Context, instance key.PublicKey, server string) (string, string, error) {
	if a.AuthorizationServer == "" || server != a.AuthorizationServer {
		return "", "", fmt.Errorf("%w: fixed attestation belongs to another server", ErrMalformed)
	}
	if _, err := validateWalletAttestation(walletAttestation{AuthorizationServer: server, JWT: a.JWT, ClientID: a.ClientID, Instance: key.Ref{Public: instance}}, server, time.Time{}); err != nil {
		return "", "", err
	}
	return a.JWT, a.ClientID, nil
}

var _ WalletAttester = FixedWalletAttester{}

func validateWalletAttestation(value walletAttestation, server string, now time.Time) (*big.Rat, error) {
	if value.AuthorizationServer != server {
		return nil, fmt.Errorf("%w: wallet attestation server mismatch", ErrMalformed)
	}
	_, claims, err := wire.ParseAttestation(value.JWT, "oauth-client-attestation+jwt", now)
	if err != nil {
		return nil, err
	}
	if claims.Issuer == "" || value.ClientID == "" || claims.Subject != value.ClientID {
		return nil, fmt.Errorf("%w: client attestation issuer or subject", ErrMalformed)
	}
	if err := wire.CheckAttestationAudience(claims.Audience, server); err != nil {
		return nil, err
	}
	public, err := key.ParsePublicKey(claims.Confirmation.JWK)
	if err != nil {
		return nil, fmt.Errorf("%w: client attestation confirmation: %w", ErrMalformed, err)
	}
	actual, err := public.Thumbprint()
	if err != nil {
		return nil, fmt.Errorf("%w: confirmation key: %w", ErrMalformed, err)
	}
	expected, err := value.Instance.Public.Thumbprint()
	if err != nil {
		return nil, fmt.Errorf("%w: instance key: %w", ErrMalformed, err)
	}
	if actual != expected {
		return nil, fmt.Errorf("%w: client attestation key mismatch", ErrMalformed)
	}
	return claims.Expiry, nil
}

func (f *Flow) validateClientAuthentication(ctx context.Context) error {
	if f.registration != nil {
		return f.validateRegistration()
	}
	o := f.client.options
	methods := f.authorization.AuthMethods
	required := f.attestation != nil || o.RequireClientAuthentication || methods != nil && !slices.Contains(methods, "none") && slices.Contains(methods, clientAttestationMethod)
	if f.refresh != nil {
		if f.refresh.Client == nil {
			if required || slices.Contains(methods, clientAttestationMethod) {
				return fmt.Errorf("%w: saved refresh grant has no client authentication evidence; authorize again", wallet.ErrConfig)
			}
		} else if f.refresh.Client.Method == clientAttestationMethod {
			required = true
		} else if required || f.refresh.Client.ClientID != o.ClientID {
			return fmt.Errorf("%w: refresh client differs from saved identity", wallet.ErrConfig)
		}
	}
	if !required {
		return nil
	}
	if !slices.Contains(methods, clientAttestationMethod) {
		return fmt.Errorf("%w: client attestation authentication is not advertised", errors.ErrUnsupported)
	}
	if f.attestation != nil {
		if f.client.attestationKeys(f.attestation) == nil {
			return fmt.Errorf("%w: wallet attestation requires a key store", wallet.ErrConfig)
		}
		_, err := validateWalletAttestation(*f.attestation, f.authorization.Issuer, time.Time{})
		return err
	}
	return f.bindWalletAttestation(ctx)
}

func (c *Client) attestationKeys(attestation *walletAttestation) key.SigningStore {
	if attestation != nil {
		if attestation.WalletManaged {
			return c.grantKeys
		}
		return c.options.Keys
	}
	if c.options.ClientInstanceKey != nil {
		return c.options.Keys
	}
	return c.grantKeys
}

func (f *Flow) bindWalletAttestation(ctx context.Context) (err error) {
	c := f.client
	o := c.options
	binding := f.attestation
	if binding == nil && f.refresh != nil {
		instance := f.refresh.ClientInstance
		if instance == nil {
			return fmt.Errorf("%w: original refresh client instance key is unknown; authorize again", wallet.ErrConfig)
		}
		binding = &walletAttestation{ClientID: f.refresh.Client.ClientID, Instance: instance.Key, Generated: instance.WalletManaged, WalletManaged: instance.WalletManaged}
	}
	cacheKey := attestationCacheKey{server: f.authorization.Issuer, walletManaged: o.ClientInstanceKey == nil}
	if binding != nil {
		cacheKey.walletManaged = binding.WalletManaged
	}
	c.attestationMu.Lock()
	cached := c.attestations[cacheKey]
	c.attestationMu.Unlock()
	if binding == nil && o.ClientInstanceKey != nil && cached != nil && !cached.Generated {
		binding = cached
	}
	if binding != nil && o.ClientInstanceKey != nil && !sameClientInstanceKey(binding.Instance, *o.ClientInstanceKey) {
		return fmt.Errorf("%w: configured client instance key differs from the attested key", wallet.ErrConfig)
	}
	if c.attestationKeys(binding) == nil {
		return fmt.Errorf("%w: wallet attestation requires a key store", wallet.ErrConfig)
	}
	if cached != nil && binding != nil && cached.WalletManaged == binding.WalletManaged && sameClientInstanceKey(cached.Instance, binding.Instance) {
		if err := f.validateRefreshAttestationClient(cached.ClientID); err != nil {
			return err
		}
		if cached.ClientID != binding.ClientID {
			return fmt.Errorf("%w: cached client attestation changed client ID", ErrMalformed)
		}
		err := f.admitExistingWalletAttestation(*cached)
		if err == nil {
			return nil
		}
		if !errors.Is(err, wire.ErrAttestationExpired) {
			return err
		}
	}
	if o.WalletAttester == nil {
		return fmt.Errorf("%w: issuing wallet attestation requires a wallet attester", wallet.ErrConfig)
	}
	var instance key.Ref
	var owned, managed bool
	keys := c.attestationKeys(binding)
	// Expiry invalidates the statement, not the key bound to OAuth artifacts.
	if binding != nil {
		instance, owned, managed = binding.Instance, binding.Generated, binding.WalletManaged
	} else if o.ClientInstanceKey != nil {
		instance = *o.ClientInstanceKey
	} else {
		alg, err := selectAlgorithm(ctx, keys, f.clientAttestationAlgorithms())
		if err != nil {
			return err
		}
		// A failed attestation keeps the allocation for a retry; the flow's end abandons it.
		instance, err = f.allocateGrantKey(ctx, key.Spec{Algorithm: alg, Count: 1, Use: key.UseClientInstance})
		if err != nil {
			return err
		}
		owned, managed = true, true
	}
	if instance.ID == "" || !slices.Contains(key.Algorithms(), instance.Algorithm) || len(f.authorization.AttestationPoPAlgorithms) != 0 && !slices.Contains(f.authorization.AttestationPoPAlgorithms, string(instance.Algorithm)) {
		return fmt.Errorf("%w: invalid client instance key", ErrMalformed)
	}
	token, clientID, err := o.WalletAttester.Attest(ctx, instance.Public, f.authorization.Issuer)
	if err != nil {
		return err
	}
	value := walletAttestation{AuthorizationServer: f.authorization.Issuer, JWT: token, ClientID: clientID, Instance: instance, Generated: owned, WalletManaged: managed}
	expiry, err := validateWalletAttestation(value, f.authorization.Issuer, c.observeAttestationTime())
	if err != nil {
		return err
	}
	if err := f.validateRefreshAttestationClient(clientID); err != nil {
		return err
	}
	if binding != nil && clientID != binding.ClientID {
		return fmt.Errorf("%w: renewed client attestation changed client ID", ErrMalformed)
	}
	accepted, err := c.admitWalletAttestation(value, expiry, true)
	if err != nil {
		return err
	}
	f.attestation = &accepted
	if accepted.WalletManaged {
		f.held(key.UseClientInstance)
	}
	return nil
}

type attestationCacheKey struct {
	server        string
	walletManaged bool
}

type publishedAttestation struct {
	server    string
	expiry    *big.Rat
	challenge string
}

func (c *Client) observeAttestationTime() time.Time {
	now := c.options.Now()
	c.recordAttestationTime(now)
	return now
}

func (c *Client) recordAttestationTime(now time.Time) {
	if now.IsZero() {
		return
	}
	instant := new(big.Rat).SetInt64(now.Unix())
	instant.Add(instant, big.NewRat(int64(now.Nanosecond()), int64(time.Second)))

	c.attestationMu.Lock()
	defer c.attestationMu.Unlock()
	if c.attestationTime == nil || instant.Cmp(c.attestationTime) > 0 {
		c.attestationTime = instant
		for token, entry := range c.publishedAttestations {
			if entry.expiry.Cmp(instant) <= 0 {
				delete(c.publishedAttestations, token)
			}
		}
	}
}

func (c *Client) checkWalletAttestationForDispatch(jwt, server string, now time.Time) error {
	c.recordAttestationTime(now)
	digest := sha256.Sum256([]byte(jwt))
	c.attestationMu.Lock()
	defer c.attestationMu.Unlock()
	entry, published := c.publishedAttestations[digest]
	// Signing already admitted this JWT. A missing binding means its expiry was observed.
	if !published {
		return fmt.Errorf("%w: %w", ErrMalformed, wire.ErrAttestationExpired)
	}
	if entry.server != server {
		return fmt.Errorf("%w: wallet attestation reused across servers", ErrMalformed)
	}
	return nil
}

func (c *Client) admitWalletAttestation(value walletAttestation, expiry *big.Rat, publish bool) (walletAttestation, error) {
	digest := sha256.Sum256([]byte(value.JWT))
	cacheKey := attestationCacheKey{server: value.AuthorizationServer, walletManaged: value.WalletManaged}
	c.attestationMu.Lock()
	defer c.attestationMu.Unlock()
	// Another Flow may have observed expiry while this statement was being parsed.
	if c.attestationTime != nil && expiry.Cmp(c.attestationTime) <= 0 {
		return walletAttestation{}, fmt.Errorf("%w: %w", ErrMalformed, wire.ErrAttestationExpired)
	}
	entry, published := c.publishedAttestations[digest]
	if published && entry.server != value.AuthorizationServer {
		return walletAttestation{}, fmt.Errorf("%w: wallet attestation reused across servers", ErrMalformed)
	}
	if current := c.attestations[cacheKey]; publish && current != nil && sameClientInstanceKey(current.Instance, value.Instance) && current.ClientID != value.ClientID {
		return walletAttestation{}, fmt.Errorf("%w: concurrent client attestation changed client ID", ErrMalformed)
	}
	if c.publishedAttestations == nil {
		c.publishedAttestations = make(map[[sha256.Size]byte]publishedAttestation)
	}
	if entry.challenge != "" {
		value.Challenge = entry.challenge
	}
	c.publishedAttestations[digest] = publishedAttestation{server: value.AuthorizationServer, expiry: expiry, challenge: value.Challenge}
	if publish {
		if c.attestations == nil {
			c.attestations = make(map[attestationCacheKey]*walletAttestation)
		}
		c.attestations[cacheKey] = &value
	}
	return value, nil
}

func (f *Flow) validateRefreshAttestationClient(id string) error {
	if f.refresh != nil && f.refresh.Client != nil && *f.refresh.Client != (refreshClient{Method: clientAttestationMethod, ClientID: id}) {
		return fmt.Errorf("%w: refresh attestation differs from saved client identity", wallet.ErrConfig)
	}
	return nil
}

func sameClientInstanceKey(a, b key.Ref) bool {
	if a.ID != b.ID || a.Algorithm != b.Algorithm {
		return false
	}
	left, leftErr := a.Public.Thumbprint()
	right, rightErr := b.Public.Thumbprint()
	return leftErr == nil && rightErr == nil && left == right
}

func (f *Flow) admitExistingWalletAttestation(attestation walletAttestation) error {
	_, claims, err := wire.ParseAttestation(attestation.JWT, "oauth-client-attestation+jwt", f.client.observeAttestationTime())
	if err != nil {
		return err
	}
	value, err := f.client.admitWalletAttestation(attestation, claims.Expiry, false)
	if err != nil {
		return err
	}
	f.attestation = &value
	return nil
}

func (f *Flow) signClientAttestation(ctx context.Context, req *http.Request) error {
	if f.attestation == nil || !f.isAuthorizationServerEndpoint(req.URL.String()) {
		return nil
	}
	keys := f.client.attestationKeys(f.attestation)
	if keys == nil {
		return fmt.Errorf("%w: wallet attestation requires a key store", wallet.ErrConfig)
	}
	if err := f.admitExistingWalletAttestation(*f.attestation); err != nil {
		if !errors.Is(err, wire.ErrAttestationExpired) {
			return err
		}
		if err := f.bindWalletAttestation(ctx); err != nil {
			return err
		}
		if err := f.requestAttestationChallenge(ctx); err != nil {
			return err
		}
	}
	id := f.client.options.NewToken()
	issuedAt := f.client.observeAttestationTime()
	claims := map[string]any{"iss": f.attestation.ClientID, "aud": f.authorization.Issuer, "jti": id, "iat": issuedAt.Unix()}
	if f.attestation.Challenge != "" {
		claims["challenge"] = f.attestation.Challenge
	}
	instance := f.attestation.Instance
	sign := instance.Signer(keys)
	pop, err := signJWT(instance.Algorithm, map[string]any{"typ": "oauth-client-attestation-pop+jwt"}, claims, func(message []byte) ([]byte, error) {
		return sign(ctx, message)
	})
	if err != nil {
		return err
	}
	req.Header.Set("OAuth-Client-Attestation", f.attestation.JWT)
	req.Header.Set("OAuth-Client-Attestation-PoP", pop)
	return nil
}

func (f *Flow) requestAttestationChallenge(ctx context.Context) error {
	if f.attestation == nil || f.authorization.ChallengeEndpoint == "" {
		return nil
	}
	if err := f.admitExistingWalletAttestation(*f.attestation); err != nil {
		if !errors.Is(err, wire.ErrAttestationExpired) {
			return err
		}
		if err := f.bindWalletAttestation(ctx); err != nil {
			return err
		}
	}
	if f.attestation.Challenge != "" {
		return nil
	}
	resp, err := f.post(ctx, f.authorization.ChallengeEndpoint, "application/json", nil, attestationChallengeRequest)
	if err != nil {
		if errors.Is(err, ErrRefused) {
			return f.refuse(ctx, err)
		}
		return err
	}
	var body struct {
		Challenge string `json:"attestation_challenge"`
	}
	if err := wire.DecodeJSONResponse(resp, &body); err != nil {
		return err
	}
	if strings.TrimSpace(body.Challenge) == "" {
		return fmt.Errorf("%w: missing attestation challenge", ErrMalformed)
	}
	f.rememberAttestationChallenge(body.Challenge)
	return nil
}

func (f *Flow) rememberAttestationChallenge(challenge string) {
	f.attestation.Challenge = challenge
	c := f.client
	digest := sha256.Sum256([]byte(f.attestation.JWT))
	server := f.authorization.Issuer
	c.attestationMu.Lock()
	defer c.attestationMu.Unlock()
	if entry, published := c.publishedAttestations[digest]; published && entry.server == server {
		entry.challenge = challenge
		c.publishedAttestations[digest] = entry
	}
	for _, managed := range []bool{false, true} {
		cacheKey := attestationCacheKey{server: server, walletManaged: managed}
		if cache := c.attestations[cacheKey]; cache != nil && cache.JWT == f.attestation.JWT {
			value := *cache
			value.Challenge = challenge
			c.attestations[cacheKey] = &value
		}
	}
}

func (f *Flow) clientAttestationAlgorithms() []string {
	if f.authorization.AttestationPoPAlgorithms != nil {
		return f.authorization.AttestationPoPAlgorithms
	}
	var algorithms []string
	for _, alg := range key.Algorithms() {
		algorithms = append(algorithms, string(alg))
	}
	return algorithms
}
