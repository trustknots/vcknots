package oid4vci

import (
	"context"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
)

const (
	privateKeyJWTMethod = "private_key_jwt"
	clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// PrivateKeyJWTConfig supplies trusted registration policy and a host-owned signing key.
// Key.ID is a local handle; KeyID is the registered JOSE kid. The host retains the key.
type PrivateKeyJWTConfig struct {
	AuthorizationServer string
	Key                 key.Ref
	KeyID               string
	Audience            string
}

type registrationBinding struct {
	Method              string
	ClientID            string
	AuthorizationServer string
	Audience            string
	KeyID               string
	Algorithm           key.Algorithm
	PublicKeyThumbprint string
}

func isExactText(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\r\n")
}

func (r *registrationBinding) validate() error {
	if r == nil {
		return nil
	}
	thumbprint, err := base64.RawURLEncoding.Strict().DecodeString(r.PublicKeyThumbprint)
	if r.Method != privateKeyJWTMethod || !isExactText(r.ClientID) || !isExactText(r.AuthorizationServer) || !isExactText(r.Audience) || !isExactText(r.KeyID) || r.Algorithm.SignatureSize() == 0 || err != nil || len(thumbprint) != 32 || base64.RawURLEncoding.EncodeToString(thumbprint) != r.PublicKeyThumbprint {
		return fmt.Errorf("%w: invalid registration binding", ErrMalformed)
	}
	return nil
}

func (r *registrationBinding) UnmarshalJSON(raw []byte) error {
	type wire registrationBinding
	if err := json.Unmarshal(raw, (*wire)(r), json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	return r.validate()
}

func (c *Client) configurePrivateKeyJWT() error {
	o := &c.options
	if o.PrivateKeyJWT == nil {
		return nil
	}
	p := *o.PrivateKeyJWT
	if o.Keys == nil || o.WalletAttester != nil || o.ClientInstanceKey != nil || !isExactText(o.ClientID) || !isExactText(p.Key.ID) || !isExactText(p.KeyID) || !isExactText(p.Audience) || !isExactText(p.AuthorizationServer) {
		return fmt.Errorf("%w: oid4vci: private_key_jwt requires exact registration, keys, and no wallet attestation", wallet.ErrConfig)
	}
	if err := c.verifyURL(p.AuthorizationServer, true); err != nil {
		return fmt.Errorf("%w: private_key_jwt server: %w", wallet.ErrConfig, err)
	}
	// PublicKey.CryptoKey shares its value; reparsing isolates the trusted configuration.
	public, err := key.ParsePublicKey(p.Key.Public.JWK())
	if err != nil {
		return fmt.Errorf("%w: private_key_jwt public key: %w", wallet.ErrConfig, err)
	}
	cryptoKey, err := public.CryptoKey()
	if err != nil {
		return fmt.Errorf("%w: %w", wallet.ErrConfig, err)
	}
	alg, err := key.AlgorithmOf(cryptoKey)
	if err != nil || alg != p.Key.Algorithm {
		return fmt.Errorf("%w: private_key_jwt algorithm and public key disagree: %w", wallet.ErrConfig, errors.Join(key.ErrUnsupported, err))
	}
	p.Key.Public = public
	thumbprint, err := public.Thumbprint()
	if err != nil {
		return fmt.Errorf("%w: %w", wallet.ErrConfig, err)
	}
	o.PrivateKeyJWT = &p
	c.registration = &registrationBinding{Method: privateKeyJWTMethod, ClientID: o.ClientID, AuthorizationServer: p.AuthorizationServer, Audience: p.Audience, KeyID: p.KeyID, Algorithm: alg, PublicKeyThumbprint: thumbprint}
	return nil
}

func (c *Client) validateRegistrationBinding(saved *registrationBinding) error {
	if err := saved.validate(); err != nil {
		return err
	}
	if saved == nil && c.registration == nil || saved != nil && c.registration != nil && *saved == *c.registration {
		return nil
	}
	return fmt.Errorf("%w: private_key_jwt registration differs from saved policy", wallet.ErrConfig)
}

func (f *Flow) validateRegistration() error {
	if f.client == nil {
		return nil
	}
	if err := f.client.validateRegistrationBinding(f.registration); err != nil {
		return err
	}
	if f.refresh != nil && (f.refresh.Registration == nil) != (f.registration == nil) {
		return fmt.Errorf("%w: refresh registration differs from flow", ErrMalformed)
	}
	r := f.registration
	if r == nil {
		return nil
	}
	if r.AuthorizationServer != f.authorization.Issuer || f.attestation != nil || f.clientID != "" && f.clientID != r.ClientID || f.stage == authorizing && f.authorizationState.ClientID != r.ClientID {
		return fmt.Errorf("%w: inconsistent private_key_jwt flow identity", ErrMalformed)
	}
	if !slices.Contains(f.authorization.AuthMethods, privateKeyJWTMethod) || !slices.Contains(f.authorization.AuthSigningAlgorithms, string(r.Algorithm)) {
		return fmt.Errorf("%w: private_key_jwt capability is not advertised", errors.ErrUnsupported)
	}
	if f.refresh != nil && (f.refresh.Registration == nil || *f.refresh.Registration != *r) {
		return fmt.Errorf("%w: refresh registration differs from flow", ErrMalformed)
	}
	return nil
}

func (f *Flow) privateAssertionForm(ctx context.Context, body []byte) ([]byte, error) {
	if err := f.validateRegistration(); err != nil {
		return nil, err
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, fmt.Errorf("%w: assertion form: %w", ErrMalformed, err)
	}
	r := f.registration
	if len(form["client_id"]) != 1 || form.Get("client_id") != r.ClientID || form.Has("client_assertion") || form.Has("client_assertion_type") {
		return nil, fmt.Errorf("%w: conflicting client assertion form", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	algs, err := f.client.options.Keys.Algorithms(ctx)
	if err != nil {
		return nil, fmt.Errorf("private_key_jwt algorithms: %w", err)
	}
	if !slices.Contains(algs, r.Algorithm) {
		return nil, fmt.Errorf("%w: private_key_jwt store algorithm", key.ErrUnsupported)
	}
	iat := f.client.options.Now().Unix()
	if iat <= 0 || iat > math.MaxInt64-60 {
		return nil, fmt.Errorf("%w: private_key_jwt time outside range", ErrMalformed)
	}
	p := f.client.options.PrivateKeyJWT
	assertion, err := f.client.signJWT(ctx, p.Key, map[string]any{"kid": r.KeyID, "typ": "JWT"}, map[string]any{"iss": r.ClientID, "sub": r.ClientID, "aud": r.Audience, "iat": iat, "exp": iat + 60, "jti": f.client.options.NewToken()})
	if err != nil {
		return nil, fmt.Errorf("private_key_jwt sign: %w", err)
	}
	message, err := jws.Parse(assertion, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(r.Algorithm)})
	if err != nil {
		return nil, err
	}
	public, err := p.Key.Public.CryptoKey()
	if err != nil {
		return nil, err
	}
	if _, err := message.Verify(public); err != nil {
		return nil, fmt.Errorf("private_key_jwt signing handle changed: %w", err)
	}
	form.Set("client_assertion_type", clientAssertionType)
	form.Set("client_assertion", assertion)
	return []byte(form.Encode()), nil
}
