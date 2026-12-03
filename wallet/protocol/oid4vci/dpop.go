package oid4vci

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
)

func (f *Flow) generateDPoP(ctx context.Context) error {
	if f.dpop != nil {
		return f.validateSavedDPoP()
	}
	if f.client.options.DPoP == DPoPPolicyDisabled {
		return nil
	}
	advertised, err := f.client.dpopAlgorithms(f.authorization.DPoPAlgorithms)
	if err != nil {
		return err
	}
	if len(advertised) == 0 {
		if f.client.options.DPoP == DPoPPolicyRequired {
			return fmt.Errorf("%w: no DPoP algorithms advertised", ErrMalformed)
		}
		return nil
	}
	keys := f.client.issuances.GrantKeyStore()
	if keys == nil {
		if f.client.options.DPoP == DPoPPolicyRequired {
			return fmt.Errorf("%w: DPoP requires a key store", wallet.ErrConfig)
		}
		return nil
	}
	alg, err := selectAlgorithm(ctx, keys, advertised)
	if err != nil {
		return err
	}
	refs, err := keys.Generate(ctx, key.Spec{Algorithm: alg, Count: 1, Use: key.UseDPoP})
	if err != nil {
		return err
	}
	if len(refs) != 1 || refs[0].ID == "" || refs[0].Algorithm != alg {
		return fmt.Errorf("oid4vci: key store returned an invalid DPoP key")
	}
	if _, err := refs[0].Public.Thumbprint(); err != nil {
		return fmt.Errorf("oid4vci: DPoP key: %w", err)
	}
	f.dpop = &refs[0]
	if f.registration != nil && f.dpop.ID == f.client.options.PrivateKeyJWT.Key.ID {
		f.dpop = nil
		return fmt.Errorf("%w: DPoP must use an independent key", ErrMalformed)
	}
	return f.validateSavedDPoP()
}

func (c *Client) dpopAlgorithms(advertised []string) ([]string, error) {
	if c.options.DPoP == DPoPPolicyDisabled {
		return nil, nil
	}
	pin := c.options.DPoPAlgorithm
	if pin == "" {
		return advertised, nil
	}
	if advertised == nil && pin == key.AlgorithmES256 {
		return []string{string(pin)}, nil
	}
	if !slices.Contains(advertised, string(pin)) {
		return nil, fmt.Errorf("%w: DPoP pin is not advertised", key.ErrUnsupported)
	}
	return []string{string(pin)}, nil
}

func (c *Client) validateDPoPKey(ref *key.Ref) error {
	if ref == nil {
		return nil
	}
	if c.options.DPoP == DPoPPolicyDisabled {
		return fmt.Errorf("%w: DPoP is disabled for a bound continuation", wallet.ErrConfig)
	}
	if ref.ID == "" || ref.Algorithm.SignatureSize() == 0 {
		return fmt.Errorf("%w: invalid stored DPoP reference", ErrMalformed)
	}
	public, err := ref.Public.CryptoKey()
	if err != nil {
		return fmt.Errorf("%w: stored DPoP key: %w", ErrMalformed, err)
	}
	alg, err := key.AlgorithmOf(public)
	if err != nil || alg != ref.Algorithm {
		return fmt.Errorf("%w: stored DPoP algorithm and public key disagree", ErrMalformed)
	}
	thumbprint, err := ref.Public.Thumbprint()
	if err != nil {
		return fmt.Errorf("%w: stored DPoP key: %w", ErrMalformed, err)
	}
	if c.registration != nil && (ref.ID == c.options.PrivateKeyJWT.Key.ID || thumbprint == c.registration.PublicKeyThumbprint) {
		return fmt.Errorf("%w: DPoP must use an independent key", ErrMalformed)
	}
	return nil
}

func (c *Client) validateDPoPSelection(ref *key.Ref, captured []string) error {
	if err := c.validateDPoPKey(ref); err != nil {
		return err
	}
	if ref == nil {
		return nil
	}
	if err := validateDPoPAdvertisement(ref, captured); err != nil {
		return err
	}
	selected, err := c.dpopAlgorithms(captured)
	if err != nil {
		return fmt.Errorf("%w: saved DPoP selection: %w", wallet.ErrConfig, err)
	}
	if !slices.Contains(selected, string(ref.Algorithm)) {
		return fmt.Errorf("%w: saved DPoP selection: %w", wallet.ErrConfig, key.ErrUnsupported)
	}
	return nil
}

func validateDPoPAdvertisement(ref *key.Ref, captured []string) error {
	if ref == nil {
		return nil
	}
	if captured == nil && ref.Algorithm != key.AlgorithmES256 || captured != nil && !slices.Contains(captured, string(ref.Algorithm)) {
		return fmt.Errorf("%w: stored DPoP key disagrees with captured discovery", ErrMalformed)
	}
	return nil
}

func (f *Flow) validateSavedDPoP() error {
	return f.client.validateDPoPSelection(f.dpop, f.authorization.DPoPAlgorithms)
}

func selectAlgorithm(ctx context.Context, keys key.Store, advertised []string) (key.Algorithm, error) {
	if keys == nil {
		return "", fmt.Errorf("%w: proof requires a key store", wallet.ErrConfig)
	}
	algs, err := keys.Algorithms(ctx)
	if err != nil {
		return "", err
	}
	for _, alg := range algs {
		if slices.Contains(advertised, string(alg)) && slices.Contains(key.Algorithms(), alg) {
			return alg, nil
		}
	}
	return "", fmt.Errorf("%w: no common signature algorithm", key.ErrUnsupported)
}

func (f *Flow) signDPoP(ctx context.Context, endpoint string, authenticated bool) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("%w: DPoP URL: %w", ErrMalformed, err)
	}
	u.RawQuery, u.Fragment, u.RawFragment = "", "", ""
	u.ForceQuery = false
	claims := map[string]any{"jti": f.client.options.NewToken(), "htm": http.MethodPost, "htu": u.String(), "iat": f.client.options.Now().Unix()}
	if nonce := f.nonces[f.nonceScope(endpoint)]; nonce != "" {
		claims["nonce"] = nonce
	}
	if authenticated {
		sum := sha256.Sum256([]byte(f.token.AccessToken))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	keys := f.client.issuances.GrantKeyStore()
	if keys == nil {
		return "", fmt.Errorf("%w: DPoP requires a key store", wallet.ErrConfig)
	}
	return signJWT(f.dpop.Algorithm, map[string]any{"typ": "dpop+jwt", "jwk": jsontext.Value(f.dpop.Public.JWK())}, claims, func(message []byte) ([]byte, error) {
		return keys.Sign(ctx, f.dpop.ID, f.dpop.Algorithm, message)
	})
}

func (c *Client) signJWT(ctx context.Context, ref key.Ref, header, claims map[string]any) (string, error) {
	return signJWT(ref.Algorithm, header, claims, func(message []byte) ([]byte, error) {
		return c.options.Keys.Sign(ctx, ref.ID, ref.Algorithm, message)
	})
}

func signJWT(algorithm key.Algorithm, header, claims map[string]any, sign func([]byte) ([]byte, error)) (string, error) {
	raw, err := marshalMessage(claims)
	if err != nil {
		return "", err
	}
	return jws.Sign(jose.SignatureAlgorithm(algorithm), header, raw, sign)
}
