// Package wire parses OID4VCI messages without advancing the issuance flow.
package wire

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"mime"
	"slices"

	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
)

// ErrMalformed reports protocol input that cannot be used as an OpenID4VCI 1.0 message.
var ErrMalformed = errors.New("oid4vci: malformed protocol input")

// UnmarshalObject decodes an OID4VCI object and rejects listed draft fields.
func UnmarshalObject(raw []byte, target any, draftFields ...string) error {
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil {
		return fmt.Errorf("%w: JSON object: %w", ErrMalformed, err)
	}
	if members == nil {
		return fmt.Errorf("%w: expected a JSON object", ErrMalformed)
	}
	for _, name := range draftFields {
		if _, ok := members[name]; ok {
			return fmt.Errorf("%w: draft parameter %q", errors.ErrUnsupported, name)
		}
	}
	// OpenID4VCI §§4.1.1 and 12.2.4 require ignoring unrecognized extension members.
	if err := json.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("%w: JSON message: %w", ErrMalformed, err)
	}
	for name, value := range members {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) && slices.Contains([]string{"grants", "tx_code", "authorization_servers", "batch_credential_issuance", "credential_metadata", "key_attestations_required", "proof_types_supported", "credential_request_encryption", "credential_response_encryption", "dpop_signing_alg_values_supported"}, name) {
			return fmt.Errorf("%w: %s is null", ErrMalformed, name)
		}
	}
	return nil
}

// DecodeJSONResponse checks the media type and decodes an endpoint object.
func DecodeJSONResponse(resp *httpfetch.Response, value any) error {
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return fmt.Errorf("%w: response Content-Type: %w", ErrMalformed, err)
	}
	if mediaType != "application/json" {
		return fmt.Errorf("%w: response Content-Type %q", ErrMalformed, mediaType)
	}
	return UnmarshalObject(resp.Body, value)
}

// Marshal encodes a request to an OID4VCI endpoint.
func Marshal(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("oid4vci: encode message: %w", err)
	}
	return raw, nil
}
