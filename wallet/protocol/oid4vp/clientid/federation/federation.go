// Package federation authenticates openid_federation Verifiers by discovering their Trust Chains.
// The caller's HTTP client must restrict destinations; AllowHost can further restrict hosts.
package federation

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/trust"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/fedchain"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

const entityType = "openid_relying_party"

// Options supplies the Verifier trust source and HTTP client.
type Options struct {
	Roots     trust.RootsOfTrust
	Client    *http.Client
	AllowHost func(host string) bool
}

// Authenticator authenticates requests under the openid_federation prefix.
type Authenticator struct{ options Options }

var _ oid4vp.MetadataAuthenticator = (*Authenticator)(nil)

// New constructs an Authenticator, refusing missing Roots or Client with errconfig.ErrConfig.
func New(o Options) (*Authenticator, error) {
	if errconfig.IsNilPort(o.Roots) || o.Client == nil {
		return nil, fmt.Errorf("%w: federation requires roots and an HTTP client", errconfig.ErrConfig)
	}
	return &Authenticator{options: o}, nil
}

// Prefix returns the Client Identifier Prefix this Authenticator authenticates.
func (*Authenticator) Prefix() presentation.Prefix { return presentation.PrefixOpenIDFederation }

// Authenticate authenticates r using discovered metadata; a carried trust_chain is ignored.
func (a *Authenticator) Authenticate(ctx context.Context, r oid4vp.SignedRequest, verification credential.VerificationTime) (presentation.Authentication, error) {
	auth, _, err := a.AuthenticateMetadata(ctx, r, verification)
	return auth, err
}

// AuthenticateMetadata returns authentication and policy-applied metadata with resolved keys.
func (a *Authenticator) AuthenticateMetadata(ctx context.Context, r oid4vp.SignedRequest, verification credential.VerificationTime) (presentation.Authentication, json.RawMessage, error) {
	if a == nil || a.options.Client == nil {
		return presentation.Authentication{}, nil, fmt.Errorf("%w: federation authenticator not constructed", errconfig.ErrConfig)
	}
	dcapi := r.Origin != ""
	if !dcapi && r.ResponseMode != "direct_post" && r.ResponseMode != "direct_post.jwt" {
		return presentation.Authentication{}, nil, fmt.Errorf("%w: openid_federation response_mode %q is not supported", presentation.ErrRefused, r.ResponseMode)
	}
	entityID, ok := strings.CutPrefix(r.ClientID, string(a.Prefix())+":")
	if !ok {
		return presentation.Authentication{}, nil, fmt.Errorf("%w: federation client_id prefix", presentation.ErrRefused)
	}
	if _, err := r.ProtectedHeader(); err != nil {
		return presentation.Authentication{}, nil, fmt.Errorf("federation: %w", err)
	}
	message, err := jws.Parse(string(r.SigningInput)+"."+base64.RawURLEncoding.EncodeToString(r.Signature), jws.Algorithms())
	if err != nil {
		return presentation.Authentication{}, nil, fmt.Errorf("%w: request signature: %w", presentation.ErrRefused, err)
	}
	if message.Header.KeyID == "" {
		return presentation.Authentication{}, nil, fmt.Errorf("%w: request kid is required", presentation.ErrRefused)
	}
	roots, err := trust.LoadRoots(ctx, a.options.Roots, credential.TrustPurposeVerifiers)
	if err != nil {
		return presentation.Authentication{}, nil, fmt.Errorf("federation roots: %w", err)
	}
	var anchors []fedchain.TrustAnchor
	for _, root := range roots {
		if root.Federation == nil {
			continue
		}
		anchor, err := fedchain.NewTrustAnchor(root.Federation.EntityID, root.Federation.JWKS)
		if err != nil {
			return presentation.Authentication{}, nil, err
		}
		anchors = append(anchors, anchor)
	}
	ctx, cancel := context.WithTimeout(ctx, fedchain.DefaultMaxDuration)
	defer cancel()
	resolver := fedchain.Resolver{HTTPClient: a.options.Client, TrustAnchors: anchors, AllowHost: a.options.AllowHost}
	chains, err := resolver.ResolveTrustChains(ctx, entityID, entityType, verification.Now, verification.ClockSkew)
	if err != nil {
		kind := presentation.ErrRefused
		if errors.Is(err, errconfig.ErrConfig) {
			return presentation.Authentication{}, nil, err
		}
		if errors.Is(err, fedchain.ErrFetch) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			kind = porterr.ErrUnavailable
		}
		return presentation.Authentication{}, nil, fmt.Errorf("%w: discover Verifier trust: %w", kind, err)
	}
	chain := chains[0]
	metadata, err := fedchain.EntityMetadata(chain, entityType)
	if err != nil {
		return presentation.Authentication{}, nil, fmt.Errorf("%w: Verifier metadata: %w", presentation.ErrRefused, err)
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return presentation.Authentication{}, nil, fmt.Errorf("%w: encode derived Verifier metadata: %w", presentation.ErrRefused, err)
	}
	var verifier struct {
		RedirectURIs  []string        `json:"redirect_uris"`
		JWKS          json.RawMessage `json:"jwks"`
		SignedJWKSURI string          `json:"signed_jwks_uri"`
		JWKSURI       string          `json:"jwks_uri"`
	}
	// Federation metadata is extensible; only authentication fields are read here.
	if err := jsonv2.Unmarshal(encoded, &verifier); err != nil {
		return presentation.Authentication{}, nil, fmt.Errorf("%w: Verifier metadata: %w", presentation.ErrRefused, err)
	}
	if !dcapi && (r.ResponseURI == "" || !slices.Contains(verifier.RedirectURIs, r.ResponseURI)) {
		return presentation.Authentication{}, nil, fmt.Errorf("%w: response_uri is not registered in Verifier metadata", presentation.ErrRefused)
	}
	keys := verifier.JWKS
	if keys == nil {
		if verifier.SignedJWKSURI != "" {
			keys, err = a.fetchSignedJWKS(ctx, verifier.SignedJWKSURI, chain, verification)
		} else if verifier.JWKSURI != "" {
			keys, err = a.fetchKeys(ctx, verifier.JWKSURI, "application/jwk-set+json", "application/json")
		}
		if err != nil {
			return presentation.Authentication{}, nil, err
		}
	}
	if err := verifyKeyUses(keys); err != nil {
		return presentation.Authentication{}, nil, err
	}
	if _, err := verifySignature(message, keys); err != nil {
		return presentation.Authentication{}, nil, err
	}
	metadata["jwks"] = json.RawMessage(keys)
	encoded, err = json.Marshal(metadata)
	if err != nil {
		return presentation.Authentication{}, nil, fmt.Errorf("%w: encode resolved Verifier metadata: %w", presentation.ErrRefused, err)
	}
	identity := []presentation.IdentityClaim{{Attribute: "entity_id", Value: entityID, Source: presentation.SourceFederation}}
	if _, present := chain.Statements[0].Metadata["federation_entity"]; present {
		metadata, err := fedchain.EntityMetadata(chain, "federation_entity")
		if err != nil {
			return presentation.Authentication{}, nil, fmt.Errorf("%w: federation entity metadata: %w", presentation.ErrRefused, err)
		}
		if organization, ok := metadata["organization_name"].(string); ok && organization != "" {
			identity = append(identity, presentation.IdentityClaim{Attribute: "organization", Value: organization, Source: presentation.SourceFederation})
		}
	}
	return presentation.Authentication{Prefix: a.Prefix(), ClientID: r.ClientID, Root: chain.TrustAnchorEntityID, Identity: identity}, encoded, nil
}

func parseHTTPS(location string) (*url.URL, error) {
	parsed, err := url.Parse(location)
	if err != nil {
		return nil, fmt.Errorf("%w: federation URL: %w", presentation.ErrRefused, err)
	}
	if parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || strings.Contains(location, "#") {
		return nil, fmt.Errorf("%w: federation URL must be https without userinfo or fragment", presentation.ErrRefused)
	}
	return parsed, nil
}

func verifySignature(message *jws.Message, raw []byte) ([]byte, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := jsonv2.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("%w: JWK set: %w", presentation.ErrRefused, err)
	}
	var causes error
	for _, entry := range set.Keys {
		var parameters struct {
			KeyID     string `json:"kid"`
			Use       string `json:"use"`
			Algorithm string `json:"alg"`
		}
		if err := jsonv2.Unmarshal(entry, &parameters); err != nil {
			return nil, fmt.Errorf("%w: JWK parameters: %w", presentation.ErrRefused, err)
		}
		if parameters.KeyID != message.Header.KeyID || parameters.Use != "" && parameters.Use != "sig" || parameters.Algorithm != "" && parameters.Algorithm != message.Header.Algorithm {
			continue
		}
		public, err := key.ParsePublicKey(entry)
		if err != nil {
			causes = errors.Join(causes, err)
			continue
		}
		cryptoKey, err := public.CryptoKey()
		if err != nil {
			return nil, fmt.Errorf("%w: JWK crypto key: %w", presentation.ErrRefused, err)
		}
		payload, err := message.Verify(cryptoKey)
		if err == nil {
			return payload, nil
		}
		causes = errors.Join(causes, err)
	}
	if causes != nil {
		return nil, fmt.Errorf("%w: no metadata key verified the signature: %w", presentation.ErrRefused, causes)
	}
	return nil, fmt.Errorf("%w: no metadata signing key matches kid and alg", presentation.ErrRefused)
}

func (a *Authenticator) fetchKeys(ctx context.Context, location string, mediaTypes ...string) ([]byte, error) {
	parsed, err := parseHTTPS(location)
	if err != nil {
		return nil, err
	}
	if a.options.AllowHost != nil && !a.options.AllowHost(parsed.Hostname()) {
		return nil, fmt.Errorf("%w: key host %q is not allowed", presentation.ErrRefused, parsed.Hostname())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: key request: %w", presentation.ErrRefused, err)
	}
	req.Header.Set("Accept", strings.Join(mediaTypes, ", "))
	response, err := httpfetch.Do(a.options.Client, req, httpfetch.Options{Limit: fedchain.DefaultMaxStatementBytes})
	if err != nil {
		if errors.Is(err, errconfig.ErrConfig) {
			return nil, err
		}
		kind := porterr.ErrUnavailable
		if errors.Is(err, httpfetch.ErrBodyTooLarge) || errors.Is(err, httpfetch.ErrScheme) {
			kind = presentation.ErrRefused
		}
		return nil, fmt.Errorf("%w: fetch Verifier keys: %w", kind, err)
	}
	if response.StatusCode != http.StatusOK {
		kind := presentation.ErrRefused
		if httpfetch.IsUnavailableStatus(response.StatusCode) {
			kind = porterr.ErrUnavailable
		}
		return nil, fmt.Errorf("%w: key endpoint returned HTTP %d", kind, response.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil {
		return nil, fmt.Errorf("%w: key media type: %w", presentation.ErrRefused, err)
	}
	if !slices.Contains(mediaTypes, mediaType) {
		return nil, fmt.Errorf("%w: key media type %q", presentation.ErrRefused, mediaType)
	}
	return response.Body, nil
}

func (a *Authenticator) fetchSignedJWKS(ctx context.Context, location string, chain *fedchain.TrustChain, verification credential.VerificationTime) ([]byte, error) {
	body, err := a.fetchKeys(ctx, location, "application/jwk-set+jwt")
	if err != nil {
		return nil, err
	}
	message, err := jws.Parse(strings.TrimSpace(string(body)), jws.Algorithms())
	if err != nil {
		return nil, fmt.Errorf("%w: signed JWK set: %w", presentation.ErrRefused, err)
	}
	if message.Header.ExtraHeaders["typ"] != "jwk-set+jwt" || message.Header.KeyID == "" {
		return nil, fmt.Errorf("%w: signed JWK set requires typ jwk-set+jwt and kid", presentation.ErrRefused)
	}
	keys, err := json.Marshal(chain.Statements[0].JWKS)
	if err != nil {
		return nil, fmt.Errorf("%w: encode Federation Entity keys: %w", presentation.ErrRefused, err)
	}
	payload, err := verifySignature(message, keys)
	if err != nil {
		return nil, err
	}
	var claims struct {
		Issuer  string         `json:"iss"`
		Subject string         `json:"sub"`
		Expiry  jsontext.Value `json:"exp"`
	}
	if err := jsonv2.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("%w: signed JWK set claims: %w", presentation.ErrRefused, err)
	}
	if claims.Issuer == "" || claims.Subject != chain.SubjectEntityID {
		return nil, fmt.Errorf("%w: signed JWK set issuer or subject", presentation.ErrRefused)
	}
	if claims.Expiry != nil {
		if err := oid4vp.VerifyNumericDate(claims.Expiry, "exp", verification); err != nil {
			return nil, fmt.Errorf("signed JWK set expired or invalid: %w", err)
		}
	}
	return payload, nil
}

func verifyKeyUses(payload []byte) error {
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := jsonv2.Unmarshal(payload, &set); err != nil {
		return fmt.Errorf("%w: JWK use parameters: %w", presentation.ErrRefused, err)
	}
	missingUse, encryption := false, false
	for _, parameters := range set.Keys {
		use, ok := parameters["use"].(string)
		if parameters["use"] != nil && !ok {
			return fmt.Errorf("%w: JWK use parameters: use must be a string or null", presentation.ErrRefused)
		}
		missingUse = missingUse || use == ""
		encryption = encryption || use == "enc"
		if value, present := parameters["alg"]; present {
			algorithm, ok := value.(string)
			if !ok {
				return fmt.Errorf("%w: JWK use parameters: alg must be a string", presentation.ErrRefused)
			}
			switch algorithm {
			case string(jose.RSA1_5), string(jose.RSA_OAEP), string(jose.RSA_OAEP_256),
				string(jose.A128KW), string(jose.A192KW), string(jose.A256KW), string(jose.DIRECT),
				string(jose.ECDH_ES), string(jose.ECDH_ES_A128KW), string(jose.ECDH_ES_A192KW), string(jose.ECDH_ES_A256KW),
				string(jose.A128GCMKW), string(jose.A192GCMKW), string(jose.A256GCMKW),
				string(jose.PBES2_HS256_A128KW), string(jose.PBES2_HS384_A192KW), string(jose.PBES2_HS512_A256KW),
				string(jose.A128CBC_HS256), string(jose.A192CBC_HS384), string(jose.A256CBC_HS512),
				string(jose.A128GCM), string(jose.A192GCM), string(jose.A256GCM):
				encryption = true
			}
		}
		if value, present := parameters["key_ops"]; present {
			operations, ok := value.([]any)
			if !ok {
				return fmt.Errorf("%w: JWK use parameters: key_ops must be an array of strings", presentation.ErrRefused)
			}
			for _, value := range operations {
				operation, ok := value.(string)
				if !ok {
					return fmt.Errorf("%w: JWK use parameters: key_ops member must be a string", presentation.ErrRefused)
				}
				switch operation {
				case "encrypt", "decrypt", "wrapKey", "unwrapKey", "deriveKey", "deriveBits":
					// Derivation declares key-management intent, not support for a particular JWE.
					encryption = true
				}
			}
		}
	}
	if encryption && missingUse {
		return fmt.Errorf("%w: JWK set local policy requires use on every key when encryption is declared", presentation.ErrRefused)
	}
	return nil
}
