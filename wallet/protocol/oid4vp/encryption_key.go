package oid4vp

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"slices"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/internal/mdocalg"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
)

type relyingPartyMetadata struct {
	raw       []byte
	fromChain bool
}

type responseEncryption struct {
	Key        jose.JSONWebKey
	Algorithm  jose.KeyAlgorithm
	Encryption jose.ContentEncryption
}

type requestAlgorithms struct {
	holder map[string][]string
	issuer map[string][]string
}

func requestMetadata(metadata relyingPartyMetadata, mode string) (requestAlgorithms, *responseEncryption, error) {
	algorithms, encryption, err := parseRequestMetadata(metadata.raw, mode)
	if err != nil {
		kind := presentation.ErrRefused
		if !metadata.fromChain {
			kind = presentation.ErrMalformed
		}
		return requestAlgorithms{}, nil, fmt.Errorf("%w: oid4vp: relying-party metadata: %w", kind, err)
	}
	return algorithms, encryption, nil
}

func parseRequestMetadata(raw []byte, mode string) (requestAlgorithms, *responseEncryption, error) {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	var metadata struct {
		JWKS struct {
			Keys []jsontext.Value `json:"keys"`
		} `json:"jwks"`
		Encryptions []string                             `json:"encrypted_response_enc_values_supported"`
		Formats     map[string]map[string]jsontext.Value `json:"vp_formats_supported"`
	}
	// OpenID4VP §5.1 requires ignoring other metadata, including client_name and logo_uri.
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return requestAlgorithms{}, nil, err
	}
	algorithms := requestAlgorithms{holder: map[string][]string{}}
	for format, fields := range metadata.Formats {
		name := "alg_values"
		switch format {
		case "dc+sd-jwt":
			name = "kb-jwt_alg_values"
		case "ldp_vc":
			name = "proof_type_values"
		case "mso_mdoc":
			name = "deviceauth_alg_values"
			if values, ok := fields["issuerauth_alg_values"]; ok {
				codes, err := parseCOSEAlgorithms(values)
				if err != nil {
					return requestAlgorithms{}, nil, fmt.Errorf("%s.issuerauth_alg_values: %w", format, err)
				}
				algorithms.issuer = map[string][]string{format: mdocalg.IssuerNames(codes)}
			}
		}
		if values, ok := fields[name]; ok {
			var allowed []string
			if format == "mso_mdoc" {
				numbers, err := parseCOSEAlgorithms(values)
				if err != nil {
					return requestAlgorithms{}, nil, fmt.Errorf("%s.%s: %w", format, name, err)
				}
				for _, n := range numbers {
					allowed = append(allowed, fmt.Sprint(n))
				}
			} else if err := json.Unmarshal(values, &allowed); err != nil {
				return requestAlgorithms{}, nil, fmt.Errorf("%s.%s: %w", format, name, err)
			}
			if len(allowed) == 0 || slices.Contains(allowed, "") {
				return requestAlgorithms{}, nil, fmt.Errorf("%s.%s must be non-empty", format, name)
			}
			algorithms.holder[format] = allowed
		}
	}
	var keys []jose.JSONWebKey
	ids := map[string]bool{}
	for _, rawKey := range metadata.JWKS.Keys {
		var parameters struct {
			Type      string `json:"kty"`
			Algorithm string `json:"alg"`
			Use       string `json:"use"`
		}
		if err := json.Unmarshal(rawKey, &parameters); err != nil {
			return requestAlgorithms{}, nil, fmt.Errorf("response key parameters: %w", err)
		}
		if parameters.Type != "EC" || parameters.Use != "" && parameters.Use != "enc" {
			continue
		}
		switch parameters.Algorithm {
		case "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW":
		default:
			continue
		}
		pub, err := key.ParsePublicKey(rawKey)
		if err != nil {
			return requestAlgorithms{}, nil, fmt.Errorf("response key: %w", err)
		}
		var fields struct {
			ID         string   `json:"kid"`
			Operations []string `json:"key_ops"`
		}
		if err := json.Unmarshal(rawKey, &fields); err != nil {
			return requestAlgorithms{}, nil, fmt.Errorf("response key metadata: %w", err)
		}
		if fields.ID == "" || ids[fields.ID] {
			return requestAlgorithms{}, nil, fmt.Errorf("response key kid must be non-empty and unique")
		}
		ids[fields.ID] = true
		if fields.Operations != nil && !slices.Contains(fields.Operations, "deriveKey") && !slices.Contains(fields.Operations, "deriveBits") {
			continue
		}
		cryptoKey, err := pub.CryptoKey()
		if err != nil {
			return requestAlgorithms{}, nil, err
		}
		keys = append(keys, jose.JSONWebKey{Key: cryptoKey, KeyID: fields.ID, Algorithm: parameters.Algorithm, Use: parameters.Use})
	}
	if mode != "direct_post.jwt" && mode != "dc_api.jwt" {
		return algorithms, nil, nil
	}
	if len(keys) == 0 {
		return requestAlgorithms{}, nil, fmt.Errorf("no usable response encryption key with alg")
	}
	offered := metadata.Encryptions
	if offered == nil {
		offered = []string{"A128GCM"}
	}
	for _, enc := range []jose.ContentEncryption{jose.A256GCM, jose.A192GCM, jose.A128GCM, jose.A256CBC_HS512, jose.A192CBC_HS384, jose.A128CBC_HS256} {
		if slices.Contains(offered, string(enc)) {
			return algorithms, &responseEncryption{Key: keys[0], Algorithm: jose.KeyAlgorithm(keys[0].Algorithm), Encryption: enc}, nil
		}
	}
	return requestAlgorithms{}, nil, fmt.Errorf("no supported response content encryption")
}

func parseCOSEAlgorithms(raw jsontext.Value) ([]int64, error) {
	var entries []*int64
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("must be non-empty")
	}
	codes := make([]int64, len(entries))
	for i, entry := range entries {
		if entry == nil {
			return nil, fmt.Errorf("algorithm at index %d is null", i)
		}
		codes[i] = *entry
	}
	return codes, nil
}
