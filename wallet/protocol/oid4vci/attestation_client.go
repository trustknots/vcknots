package oid4vci

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/key"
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
	if err := validateWalletAttestation(walletAttestation{AuthorizationServer: server, JWT: a.JWT, ClientID: a.ClientID, Instance: key.Ref{Public: instance}}, server); err != nil {
		return "", "", err
	}
	return a.JWT, a.ClientID, nil
}

var _ WalletAttester = FixedWalletAttester{}

func validateWalletAttestation(value walletAttestation, server string) error {
	if value.AuthorizationServer != server {
		return fmt.Errorf("%w: wallet attestation server mismatch", ErrMalformed)
	}
	_, claims, err := parseAttestation(value.JWT, "oauth-client-attestation+jwt", time.Time{})
	if err != nil {
		return err
	}
	if claims.Issuer == "" || value.ClientID == "" || claims.Subject != value.ClientID || claims.ExpiresAt == nil {
		return fmt.Errorf("%w: client attestation issuer, subject or expiration", ErrMalformed)
	}
	if err := validateAttestationAudience(claims.Audience, server); err != nil {
		return err
	}
	public, err := key.ParsePublicKey(claims.Confirmation.JWK)
	if err != nil {
		return fmt.Errorf("%w: client attestation confirmation: %w", ErrMalformed, err)
	}
	actual, err := public.Thumbprint()
	if err != nil {
		return fmt.Errorf("%w: confirmation key: %w", ErrMalformed, err)
	}
	expected, err := value.Instance.Public.Thumbprint()
	if err != nil {
		return fmt.Errorf("%w: instance key: %w", ErrMalformed, err)
	}
	if actual != expected {
		return fmt.Errorf("%w: client attestation key mismatch", ErrMalformed)
	}
	return nil
}

type walletAttestationCache struct {
	mu    sync.Mutex // serializes this AS; Client.attestationMu protects value
	value *walletAttestation
}

func (c *Client) walletAttestationCache(server string) *walletAttestationCache {
	c.attestationMu.Lock()
	defer c.attestationMu.Unlock()
	if c.attestations == nil {
		c.attestations = map[string]*walletAttestationCache{}
	}
	if c.attestations[server] == nil {
		c.attestations[server] = &walletAttestationCache{}
	}
	return c.attestations[server]
}

func (f *Flow) validateClientAuthentication(ctx context.Context) (err error) {
	if f.registration != nil {
		return f.validateRegistration()
	}
	o := f.client.options
	methods := f.authorization.AuthMethods
	required := o.RequireClientAuthentication || methods != nil && !slices.Contains(methods, "none") && slices.Contains(methods, clientAttestationMethod)
	if !required {
		return nil
	}
	if !slices.Contains(methods, clientAttestationMethod) {
		return fmt.Errorf("%w: client attestation authentication is not advertised", errors.ErrUnsupported)
	}
	if o.WalletAttester == nil || o.Keys == nil {
		return fmt.Errorf("%w: wallet attester and key store are required", wallet.ErrConfig)
	}
	if f.attestation != nil {
		return validateWalletAttestation(*f.attestation, f.authorization.Issuer)
	}
	c := f.client
	cache := c.walletAttestationCache(f.authorization.Issuer)
	cache.mu.Lock()
	defer cache.mu.Unlock()
	c.attestationMu.Lock()
	cached := cache.value
	c.attestationMu.Unlock()
	if cached != nil {
		value := *cached
		f.attestation = &value
		return validateWalletAttestation(value, f.authorization.Issuer)
	}
	var instance key.Ref
	var generated []string
	defer func() {
		if err != nil && len(generated) != 0 {
			err = errors.Join(err, o.Keys.Delete(context.WithoutCancel(ctx), generated...))
		}
	}()
	if o.ClientInstanceKey != nil {
		instance = *o.ClientInstanceKey
	} else {
		alg, err := selectAlgorithm(ctx, c.options.Keys, f.clientAttestationAlgorithms())
		if err != nil {
			return err
		}
		refs, err := o.Keys.Generate(ctx, key.Spec{Algorithm: alg, Count: 1, Use: key.UseClientInstance})
		if err != nil {
			return err
		}
		for _, ref := range refs {
			if ref.ID != "" {
				generated = append(generated, ref.ID)
			}
		}
		if len(refs) != 1 || refs[0].Algorithm != alg {
			return fmt.Errorf("%w: expected one client instance key", ErrMalformed)
		}
		instance = refs[0]
	}
	if instance.ID == "" || !slices.Contains(key.Algorithms(), instance.Algorithm) || len(f.authorization.AttestationPoPAlgorithms) != 0 && !slices.Contains(f.authorization.AttestationPoPAlgorithms, string(instance.Algorithm)) {
		return fmt.Errorf("%w: invalid client instance key", ErrMalformed)
	}
	token, clientID, err := o.WalletAttester.Attest(ctx, instance.Public, f.authorization.Issuer)
	if err != nil {
		return err
	}
	value := walletAttestation{AuthorizationServer: f.authorization.Issuer, JWT: token, ClientID: clientID, Instance: instance, Generated: len(generated) != 0}
	if err := validateWalletAttestation(value, f.authorization.Issuer); err != nil {
		return err
	}
	c.attestationMu.Lock()
	defer c.attestationMu.Unlock()
	for server, entry := range c.attestations {
		if server != f.authorization.Issuer && entry.value != nil && entry.value.JWT == token {
			return fmt.Errorf("%w: wallet attestation reused across servers", ErrMalformed)
		}
	}
	cache.value = &value
	copy := value
	f.attestation = &copy
	return nil
}

func (f *Flow) deleteExpiredWalletAttestation(ctx context.Context) error {
	c := f.client
	cache := c.walletAttestationCache(f.authorization.Issuer)
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if f.attestation.Generated {
		if err := c.options.Keys.Delete(ctx, f.attestation.Instance.ID); err != nil {
			return err
		}
	}
	c.attestationMu.Lock()
	if cache.value != nil && cache.value.JWT == f.attestation.JWT {
		cache.value = nil
	}
	c.attestationMu.Unlock()
	f.attestation = nil
	return nil
}

func (f *Flow) signClientAttestation(ctx context.Context, req *http.Request) error {
	if f.attestation == nil || !f.isAuthorizationServerEndpoint(req.URL.String()) {
		return nil
	}
	_, validity, err := parseAttestation(f.attestation.JWT, "oauth-client-attestation+jwt", f.client.options.Now())
	if err != nil {
		if validity.ExpiresAt == nil || *validity.ExpiresAt > f.client.options.Now().Unix() {
			return err
		}
		clientID := f.attestation.ClientID
		if cleanupErr := f.deleteExpiredWalletAttestation(ctx); cleanupErr != nil {
			return errors.Join(err, cleanupErr)
		}
		if err := f.validateClientAuthentication(ctx); err != nil {
			return err
		}
		if _, _, err := parseAttestation(f.attestation.JWT, "oauth-client-attestation+jwt", f.client.options.Now()); err != nil {
			return err
		}
		if err := f.requestAttestationChallenge(ctx); err != nil {
			return err
		}
		if f.attestation.ClientID != clientID {
			return fmt.Errorf("%w: renewed client attestation changed client ID", ErrMalformed)
		}
	}
	claims := map[string]any{"iss": f.attestation.ClientID, "aud": f.authorization.Issuer, "jti": f.client.options.NewToken(), "iat": f.client.options.Now().Unix()}
	if f.attestation.Challenge != "" {
		claims["challenge"] = f.attestation.Challenge
	}
	pop, err := f.client.signJWT(ctx, f.attestation.Instance, map[string]any{"typ": "oauth-client-attestation-pop+jwt"}, claims)
	if err != nil {
		return err
	}
	req.Header.Set("OAuth-Client-Attestation", f.attestation.JWT)
	req.Header.Set("OAuth-Client-Attestation-PoP", pop)
	return nil
}

func (f *Flow) requestAttestationChallenge(ctx context.Context) error {
	if f.attestation == nil || f.attestation.Challenge != "" || f.authorization.ChallengeEndpoint == "" {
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
	if err := decodeResponse(resp, &body); err != nil {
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
	c.attestationMu.Lock()
	defer c.attestationMu.Unlock()
	cache := c.attestations[f.authorization.Issuer]
	if cache != nil && cache.value != nil && cache.value.JWT == f.attestation.JWT {
		value := *cache.value
		value.Challenge = challenge
		cache.value = &value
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
