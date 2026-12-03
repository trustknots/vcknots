package oid4vci

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"mime"
	"slices"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/key"
)

type responseEncryption struct {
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

func selectContentEncryption(m *encryptionMetadata) (jose.ContentEncryption, error) {
	if m != nil {
		for _, enc := range []jose.ContentEncryption{jose.A256GCM, jose.A128GCM} {
			if slices.Contains(m.Encodings, string(enc)) {
				return enc, nil
			}
		}
	}
	return "", fmt.Errorf("%w: no supported credential content encryption", errors.ErrUnsupported)
}

func selectResponseAlgorithm(m *encryptionMetadata) (jose.KeyAlgorithm, error) {
	if m != nil {
		for _, alg := range responseKeyAlgorithms {
			if slices.Contains(m.Algorithms, string(alg)) {
				return alg, nil
			}
		}
	}
	return "", fmt.Errorf("%w: no supported credential response algorithm", errors.ErrUnsupported)
}

func selectRequestEncryption(m *encryptionMetadata) (jose.Recipient, jose.ContentEncryption, error) {
	enc, err := selectContentEncryption(m)
	if err != nil {
		return jose.Recipient{}, "", err
	}
	seen := map[string]bool{}
	var selected *jose.Recipient
	var cause error
	for _, raw := range m.JWKS.Keys {
		var attributes encryptionKeyAttributes
		if err := unmarshalObject(raw, &attributes); err != nil {
			return jose.Recipient{}, "", err
		}
		if attributes.ID == "" || seen[attributes.ID] {
			return jose.Recipient{}, "", fmt.Errorf("%w: missing or duplicate encryption kid", ErrMalformed)
		}
		seen[attributes.ID] = true
		alg := jose.KeyAlgorithm(attributes.Algorithm)
		if !attributes.isUsableForEncryption() {
			continue
		}
		public, err := key.ParsePublicKey(raw)
		if err != nil {
			return jose.Recipient{}, "", fmt.Errorf("%w: encryption JWK: %w", ErrMalformed, err)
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

func (m issuerMetadata) validateEncryption() error {
	for _, encryption := range []*encryptionMetadata{m.RequestEncryption, m.ResponseEncryption} {
		if encryption != nil && encryption.Required == nil {
			return fmt.Errorf("%w: encryption_required is required", ErrMalformed)
		}
	}
	_, _, requestErr := selectRequestEncryption(m.RequestEncryption)
	if errors.Is(requestErr, ErrMalformed) {
		return requestErr
	}
	if m.RequestEncryption != nil && *m.RequestEncryption.Required {
		if requestErr != nil {
			return requestErr
		}
	}
	if m.ResponseEncryption != nil && *m.ResponseEncryption.Required {
		_, algErr := selectResponseAlgorithm(m.ResponseEncryption)
		_, encErr := selectContentEncryption(m.ResponseEncryption)
		return errors.Join(requestErr, algErr, encErr)
	}
	return nil
}

func (f *Flow) encodeCredentialRequest(request map[string]any) ([]byte, string, *responseEncryption, error) {
	if err := f.metadata.validateEncryption(); err != nil {
		return nil, "", nil, err
	}
	recipient, enc, err := selectRequestEncryption(f.metadata.RequestEncryption)
	if err != nil {
		raw, err := marshalMessage(request)
		return raw, "application/json", nil, err
	}
	var response *responseEncryption
	alg, algErr := selectResponseAlgorithm(f.metadata.ResponseEncryption)
	responseEnc, encErr := selectContentEncryption(f.metadata.ResponseEncryption)
	if algErr == nil && encErr == nil {
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, "", nil, fmt.Errorf("oid4vci: response key: %w", err)
		}
		response = &responseEncryption{private, alg, responseEnc}
		request["credential_response_encryption"] = map[string]any{"jwk": jose.JSONWebKey{Key: private.Public(), Algorithm: string(alg), Use: "enc"}, "enc": responseEnc}
	}
	raw, err := marshalMessage(request)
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

func decodeCredentialResponse(resp *httpfetch.Response, encryption *responseEncryption, value any) error {
	if encryption == nil {
		return decodeResponse(resp, value)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return fmt.Errorf("%w: encrypted response Content-Type: %w", ErrMalformed, err)
	}
	if mediaType != "application/jwt" {
		return fmt.Errorf("%w: encrypted credential response required", ErrMalformed)
	}
	message, err := jose.ParseEncryptedCompact(string(resp.Body), []jose.KeyAlgorithm{encryption.algorithm}, []jose.ContentEncryption{encryption.encoding})
	if err != nil {
		return fmt.Errorf("%w: credential JWE: %w", ErrMalformed, err)
	}
	if message.Header.ExtraHeaders["zip"] != nil {
		return fmt.Errorf("%w: unrequested credential compression", ErrMalformed)
	}
	raw, err := message.Decrypt(encryption.private)
	if err != nil {
		return fmt.Errorf("%w: decrypt credential: %w", ErrMalformed, err)
	}
	return unmarshalObject(raw, value)
}
