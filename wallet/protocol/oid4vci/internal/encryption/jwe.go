// Package encryption encodes OID4VCI credential requests and decrypts their responses.
package encryption

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"mime"
	"slices"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/wire"
)

// Metadata lists the encryption capabilities advertised by the issuer.
type Metadata struct {
	Required   *bool    `json:"encryption_required"`
	Algorithms []string `json:"alg_values_supported"`
	Encodings  []string `json:"enc_values_supported"`
	JWKS       struct {
		Keys []jsontext.Value `json:"keys"`
	} `json:"jwks"`
}

// ResponseKey holds the decryption parameters negotiated for one request.
type ResponseKey struct {
	private   *ecdsa.PrivateKey
	algorithm jose.KeyAlgorithm
	encoding  jose.ContentEncryption
}

var responseKeyAlgorithms = []jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A128KW, jose.ECDH_ES_A192KW, jose.ECDH_ES_A256KW}

type encryptionKeyAttributes struct {
	ID         string   `json:"kid"`
	Use        string   `json:"use"`
	Algorithm  string   `json:"alg"`
	Operations []string `json:"key_ops"`
}

func (a encryptionKeyAttributes) isUsableForEncryption() bool {
	validUse := a.Use == "" || a.Use == "enc"
	validOperations := a.Operations == nil || slices.ContainsFunc(a.Operations, func(op string) bool {
		return slices.Contains([]string{"deriveKey", "deriveBits", "encrypt", "wrapKey"}, op)
	})
	validAlgorithm := slices.Contains(responseKeyAlgorithms, jose.KeyAlgorithm(a.Algorithm)) || a.Algorithm == string(jose.RSA_OAEP_256)
	return validUse && validOperations && validAlgorithm
}

func selectContentEncryption(m *Metadata) (jose.ContentEncryption, error) {
	if m != nil {
		for _, enc := range []jose.ContentEncryption{jose.A256GCM, jose.A128GCM} {
			if slices.Contains(m.Encodings, string(enc)) {
				return enc, nil
			}
		}
	}
	return "", fmt.Errorf("%w: no supported credential content encryption", errors.ErrUnsupported)
}

func selectResponseAlgorithm(m *Metadata) (jose.KeyAlgorithm, error) {
	if m != nil {
		for _, alg := range responseKeyAlgorithms {
			if slices.Contains(m.Algorithms, string(alg)) {
				return alg, nil
			}
		}
	}
	return "", fmt.Errorf("%w: no supported credential response algorithm", errors.ErrUnsupported)
}

func selectRequestEncryption(m *Metadata) (jose.Recipient, jose.ContentEncryption, error) {
	enc, err := selectContentEncryption(m)
	if err != nil {
		return jose.Recipient{}, "", err
	}
	seen := map[string]bool{}
	var selected *jose.Recipient
	var cause error
	for _, raw := range m.JWKS.Keys {
		var attributes encryptionKeyAttributes
		if err := wire.UnmarshalObject(raw, &attributes); err != nil {
			return jose.Recipient{}, "", err
		}
		if attributes.ID == "" || seen[attributes.ID] {
			return jose.Recipient{}, "", fmt.Errorf("%w: missing or duplicate encryption kid", wire.ErrMalformed)
		}
		seen[attributes.ID] = true
		alg := jose.KeyAlgorithm(attributes.Algorithm)
		if !attributes.isUsableForEncryption() {
			continue
		}
		public, err := key.ParsePublicKey(raw)
		if err != nil {
			return jose.Recipient{}, "", fmt.Errorf("%w: encryption JWK: %w", wire.ErrMalformed, err)
		}
		cryptoKey, err := public.CryptoKey()
		if err != nil {
			return jose.Recipient{}, "", err
		}
		recipient := jose.Recipient{Algorithm: alg, Key: cryptoKey, KeyID: attributes.ID}
		if _, err := jose.NewEncrypter(enc, recipient, nil); err != nil {
			cause = errors.Join(cause, err)
		} else if selected == nil {
			selected = &recipient
		}
	}
	if selected == nil {
		return jose.Recipient{}, "", fmt.Errorf("%w: no usable credential request encryption key", errors.Join(errors.ErrUnsupported, cause))
	}
	return *selected, enc, nil
}

// CheckMetadata checks the issuer's request and response encryption requirements.
func CheckMetadata(requestMetadata, responseMetadata *Metadata) error {
	for _, encryption := range []*Metadata{requestMetadata, responseMetadata} {
		if encryption != nil && encryption.Required == nil {
			return fmt.Errorf("%w: encryption_required is required", wire.ErrMalformed)
		}
	}
	_, _, requestErr := selectRequestEncryption(requestMetadata)
	if errors.Is(requestErr, wire.ErrMalformed) {
		return requestErr
	}
	if requestMetadata != nil && *requestMetadata.Required {
		if requestErr != nil {
			return requestErr
		}
	}
	if responseMetadata != nil && *responseMetadata.Required {
		_, algErr := selectResponseAlgorithm(responseMetadata)
		_, encErr := selectContentEncryption(responseMetadata)
		return errors.Join(requestErr, algErr, encErr)
	}
	return nil
}

// EncodeRequest encodes a Credential or Deferred Credential Request using the issuer's encryption options.
func EncodeRequest(request map[string]any, requestMetadata, responseMetadata *Metadata) ([]byte, string, *ResponseKey, error) {
	if err := CheckMetadata(requestMetadata, responseMetadata); err != nil {
		return nil, "", nil, err
	}
	recipient, enc, err := selectRequestEncryption(requestMetadata)
	if err != nil {
		raw, err := wire.Marshal(request)
		return raw, "application/json", nil, err
	}
	var response *ResponseKey
	alg, algErr := selectResponseAlgorithm(responseMetadata)
	responseEnc, encErr := selectContentEncryption(responseMetadata)
	if algErr == nil && encErr == nil {
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, "", nil, fmt.Errorf("oid4vci: response key: %w", err)
		}
		response = &ResponseKey{private, alg, responseEnc}
		request["credential_response_encryption"] = map[string]any{"jwk": jose.JSONWebKey{Key: private.Public(), Algorithm: string(alg), Use: "enc"}, "enc": responseEnc}
	}
	raw, err := wire.Marshal(request)
	if err != nil {
		return nil, "", nil, err
	}
	encrypter, err := jose.NewEncrypter(enc, recipient, nil)
	if err != nil {
		return nil, "", nil, fmt.Errorf("oid4vci: request encryption: %w", err)
	}
	message, err := encrypter.Encrypt(raw)
	if err != nil {
		return nil, "", nil, fmt.Errorf("oid4vci: encrypt request: %w", err)
	}
	compact, err := message.CompactSerialize()
	if err != nil {
		return nil, "", nil, fmt.Errorf("oid4vci: encode JWE: %w", err)
	}
	return []byte(compact), "application/jwt", response, nil
}

// DecodeResponse decodes a Credential Response using the negotiated encryption.
func DecodeResponse(resp *httpfetch.Response, encryption *ResponseKey, value any) error {
	if encryption == nil {
		return wire.DecodeJSONResponse(resp, value)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return fmt.Errorf("%w: encrypted response Content-Type: %w", wire.ErrMalformed, err)
	}
	if mediaType != "application/jwt" {
		return fmt.Errorf("%w: encrypted credential response required", wire.ErrMalformed)
	}
	message, err := jose.ParseEncryptedCompact(string(resp.Body), []jose.KeyAlgorithm{encryption.algorithm}, []jose.ContentEncryption{encryption.encoding})
	if err != nil {
		return fmt.Errorf("%w: credential JWE: %w", wire.ErrMalformed, err)
	}
	if message.Header.ExtraHeaders["zip"] != nil {
		return fmt.Errorf("%w: unrequested credential compression", wire.ErrMalformed)
	}
	raw, err := message.Decrypt(encryption.private)
	if err != nil {
		return fmt.Errorf("%w: decrypt credential: %w", wire.ErrMalformed, err)
	}
	return wire.UnmarshalObject(raw, value)
}
