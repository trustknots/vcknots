package oid4vci

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
)

type issuerMetadata struct {
	RequestEncryption    *encryptionMetadata      `json:"credential_request_encryption,omitempty"`
	ResponseEncryption   *encryptionMetadata      `json:"credential_response_encryption,omitempty"`
	CredentialIssuer     string                   `json:"credential_issuer"`
	Servers              []string                 `json:"authorization_servers"`
	CredentialEndpoint   string                   `json:"credential_endpoint"`
	NonceEndpoint        string                   `json:"nonce_endpoint"`
	DeferredEndpoint     string                   `json:"deferred_credential_endpoint"`
	NotificationEndpoint string                   `json:"notification_endpoint"`
	Configurations       map[string]configuration `json:"credential_configurations_supported"`
	Display              []display                `json:"display"`
	Batch                *struct {
		Size int `json:"batch_size"`
	} `json:"batch_credential_issuance"`
}

type configuration struct {
	BindingMethods []string                 `json:"cryptographic_binding_methods_supported"`
	ProofTypes     map[string]proofMetadata `json:"proof_types_supported"`
	Format         string                   `json:"format"`
	Scope          string                   `json:"scope"`
	Metadata       struct {
		Display []display `json:"display"`
		Claims  []struct {
			Path    credential.ClaimPath `json:"path"`
			Display []display            `json:"display"`
		} `json:"claims"`
	} `json:"credential_metadata"`
}

type encryptionMetadata struct {
	Required   *bool    `json:"encryption_required"`
	Algorithms []string `json:"alg_values_supported"`
	Encodings  []string `json:"enc_values_supported"`
	JWKS       struct {
		Keys []jsontext.Value `json:"keys"`
	} `json:"jwks"`
}

type proofMetadata struct {
	Algorithms  []string `json:"proof_signing_alg_values_supported"`
	Attestation *struct {
		Storage            []string `json:"key_storage"`
		UserAuthentication []string `json:"user_authentication"`
	} `json:"key_attestations_required,omitempty"`
}

func (p *proofMetadata) UnmarshalJSON(raw []byte) error {
	type wireProof proofMetadata
	var value wireProof
	if err := unmarshalObject(raw, &value); err != nil {
		return err
	}
	*p = proofMetadata(value)
	return nil
}

type display struct {
	Name            string `json:"name"`
	Locale          string `json:"locale"`
	Description     string `json:"description"`
	BackgroundColor string `json:"background_color"`
	TextColor       string `json:"text_color"`
	Logo            *struct {
		URI     string `json:"uri"`
		AltText string `json:"alt_text"`
	} `json:"logo"`
}

type authorizationMetadata struct {
	AuthSigningAlgorithms    []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	ChallengeEndpoint        string   `json:"challenge_endpoint"`
	AttestationPoPAlgorithms []string `json:"client_attestation_pop_signing_alg_values_supported"`
	RequirePAR               bool     `json:"require_pushed_authorization_requests"`
	ChallengeMethods         []string `json:"code_challenge_methods_supported"`
	DPoPAlgorithms           []string `json:"dpop_signing_alg_values_supported"`
	Anonymous                bool     `json:"pre-authorized_grant_anonymous_access_supported"`
	AuthMethods              []string `json:"token_endpoint_auth_methods_supported"`
	IssuerParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
	Issuer                   string   `json:"issuer"`
	AuthorizationEndpoint    string   `json:"authorization_endpoint"`
	TokenEndpoint            string   `json:"token_endpoint"`
	PAREndpoint              string   `json:"pushed_authorization_request_endpoint"`
	GrantTypes               []string `json:"grant_types_supported"`
}

func (c *Client) fetchJSON(ctx context.Context, endpoint string) ([]byte, error) {
	if err := c.verifyURL(endpoint, false); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("oid4vci: metadata request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := httpfetch.Do(c.http, req, httpfetch.Options{AllowHTTP: c.options.AllowHTTP})
	if err != nil {
		if errors.Is(err, wallet.ErrConfig) {
			return nil, err
		}
		if errors.Is(err, httpfetch.ErrBodyTooLarge) {
			return nil, fmt.Errorf("%w: document: %w", ErrMalformed, err)
		}
		return nil, fmt.Errorf("%w: oid4vci: fetch document: %w", wallet.ErrUnavailable, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: oid4vci: document HTTP status %d", wallet.ErrUnavailable, resp.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return nil, fmt.Errorf("%w: document Content-Type: %w", ErrMalformed, err)
	}
	if mediaType != "application/json" {
		return nil, fmt.Errorf("%w: document Content-Type %q", errors.ErrUnsupported, mediaType)
	}
	return resp.Body, nil
}

func (c *Client) fetchIssuerMetadata(ctx context.Context, issuer string) (issuerMetadata, error) {
	endpoint, err := metadataURL(metadataLocation{Issuer: issuer, Name: "openid-credential-issuer"})
	if err != nil {
		return issuerMetadata{}, err
	}
	raw, err := c.fetchJSON(ctx, endpoint)
	if err != nil {
		return issuerMetadata{}, err
	}
	var m issuerMetadata
	if err := unmarshalObject(raw, &m, "credentials_supported", "signed_metadata", "batch_credential_endpoint"); err != nil {
		return issuerMetadata{}, err
	}
	if m.CredentialIssuer != issuer || len(m.Configurations) == 0 {
		return issuerMetadata{}, fmt.Errorf("%w: issuer mismatch or no credential configurations", ErrMalformed)
	}
	if err := c.verifyURL(m.CredentialEndpoint, false); err != nil {
		return issuerMetadata{}, err
	}
	for _, endpoint := range []string{m.NonceEndpoint, m.DeferredEndpoint, m.NotificationEndpoint} {
		if endpoint != "" {
			if err := c.verifyURL(endpoint, false); err != nil {
				return issuerMetadata{}, err
			}
		}
	}
	if m.Servers != nil && len(m.Servers) == 0 || m.Batch != nil && m.Batch.Size < 2 {
		return issuerMetadata{}, fmt.Errorf("%w: empty authorization_servers or batch_size below two", ErrMalformed)
	}
	for _, server := range m.Servers {
		if err := c.verifyURL(server, true); err != nil {
			return issuerMetadata{}, err
		}
	}
	if err := verifyDisplay(m.Display, false); err != nil {
		return issuerMetadata{}, err
	}
	var entries map[string]jsontext.Value
	if err := json.Unmarshal(raw, &entries); err != nil {
		return issuerMetadata{}, fmt.Errorf("%w: metadata: %w", ErrMalformed, err)
	}
	var configs map[string]jsontext.Value
	if err := json.Unmarshal(entries["credential_configurations_supported"], &configs); err != nil {
		return issuerMetadata{}, fmt.Errorf("%w: configurations: %w", ErrMalformed, err)
	}
	for id, config := range m.Configurations {
		if id == "" || config.Format == "" {
			return issuerMetadata{}, fmt.Errorf("%w: configuration has no ID or format", ErrMalformed)
		}
		if err := unmarshalObject(configs[id], &config, "display", "claims", "order"); err != nil {
			return issuerMetadata{}, err
		}
		if err := verifyDisplay(config.Metadata.Display, true); err != nil {
			return issuerMetadata{}, err
		}
		for _, claim := range config.Metadata.Claims {
			if len(claim.Path) == 0 {
				return issuerMetadata{}, fmt.Errorf("%w: empty claim path", ErrMalformed)
			}
			for _, part := range claim.Path {
				switch v := part.(type) {
				case nil, string:
				case float64:
					if v < 0 || v >= 1<<53 || v > math.MaxInt || math.Trunc(v) != v {
						return issuerMetadata{}, fmt.Errorf("%w: invalid claim path index", ErrMalformed)
					}
				default:
					return issuerMetadata{}, fmt.Errorf("%w: invalid claim path segment", ErrMalformed)
				}
			}
			if err := verifyDisplay(claim.Display, false); err != nil {
				return issuerMetadata{}, err
			}
		}
	}
	return m, nil
}

func (c *Client) fetchAuthorizationMetadata(ctx context.Context, m issuerMetadata, hint, grant string) (authorizationMetadata, error) {
	servers := m.Servers
	if len(servers) == 0 {
		servers = []string{m.CredentialIssuer}
	}
	if hint != "" {
		if !slices.Contains(servers, hint) {
			return authorizationMetadata{}, fmt.Errorf("%w: authorization_server is not advertised", ErrMalformed)
		}
		servers = []string{hint}
	}
	for _, server := range servers {
		endpoint, err := metadataURL(metadataLocation{Issuer: server, Name: "oauth-authorization-server"})
		if err != nil {
			return authorizationMetadata{}, err
		}
		raw, err := c.fetchJSON(ctx, endpoint)
		if err != nil {
			return authorizationMetadata{}, err
		}
		var as authorizationMetadata
		if err := unmarshalObject(raw, &as); err != nil {
			return authorizationMetadata{}, err
		}
		if as.Issuer != server {
			return authorizationMetadata{}, fmt.Errorf("%w: Authorization Server issuer mismatch", ErrMalformed)
		}
		if err := c.verifyURL(as.TokenEndpoint, false); err != nil {
			return authorizationMetadata{}, err
		}
		for _, endpoint := range []string{as.AuthorizationEndpoint, as.PAREndpoint, as.ChallengeEndpoint} {
			if endpoint != "" {
				if err := c.verifyURL(endpoint, false); err != nil {
					return authorizationMetadata{}, err
				}
			}
		}
		if as.GrantTypes == nil {
			as.GrantTypes = []string{authorizationCode, "implicit"}
		}
		if slices.Contains(as.GrantTypes, grant) {
			if grant == authorizationCode && as.AuthorizationEndpoint == "" {
				return authorizationMetadata{}, fmt.Errorf("%w: no authorization_endpoint", ErrMalformed)
			}
			return as, nil
		}
	}
	return authorizationMetadata{}, fmt.Errorf("%w: no Authorization Server supports grant %q", errors.ErrUnsupported, grant)
}

type metadataLocation struct {
	Issuer string
	Name   string
}

func metadataURL(location metadataLocation) (string, error) {
	u, err := url.Parse(location.Issuer)
	if err != nil {
		return "", fmt.Errorf("%w: metadata URL: %w", ErrMalformed, err)
	}
	prefix := "/.well-known/" + location.Name
	escapedPath := strings.TrimSuffix(u.EscapedPath(), "/")
	u.Path = prefix + u.Path
	if strings.HasSuffix(location.Issuer, "/") {
		u.Path = strings.TrimSuffix(u.Path, "/")
	}
	u.RawPath = prefix + escapedPath
	return u.String(), nil
}

func verifyDisplay(items []display, requireName bool) error {
	locales := make(map[string]bool, len(items))
	for _, item := range items {
		if locales[item.Locale] || requireName && item.Name == "" || item.Logo != nil && item.Logo.URI == "" {
			return fmt.Errorf("%w: duplicate display locale, missing name or logo URI", ErrMalformed)
		}
		locales[item.Locale] = true
	}
	return nil
}

func (d display) domain() credential.Display {
	v := credential.Display{Locale: d.Locale, Name: d.Name, Description: d.Description, BackgroundColor: d.BackgroundColor, TextColor: d.TextColor}
	if d.Logo != nil {
		v.LogoURI, v.LogoAltText = d.Logo.URI, d.Logo.AltText
	}
	return v
}

func (m issuerMetadata) display() []credential.Display {
	items := make([]credential.Display, len(m.Display))
	for i, d := range m.Display {
		items[i] = d.domain()
	}
	return items
}

func (c configuration) snapshot(s credential.IssuanceSnapshot) credential.IssuanceSnapshot {
	for _, d := range c.Metadata.Display {
		s.Display = append(s.Display, d.domain())
	}
	for _, claim := range c.Metadata.Claims {
		for _, d := range claim.Display {
			path := slices.Clone(claim.Path)
			for i, part := range path {
				if n, ok := part.(float64); ok {
					path[i] = int(n)
				}
			}
			s.ClaimDisplay = append(s.ClaimDisplay, credential.ClaimDisplay{Path: path, Locale: d.Locale, Label: d.Name, Description: d.Description})
		}
	}
	return s
}
