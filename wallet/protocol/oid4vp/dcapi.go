package oid4vp

import (
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet/presentation"
)

const (
	dcapiUnsigned    = "openid4vp-v1-unsigned"
	dcapiSigned      = "openid4vp-v1-signed"
	dcapiMultisigned = "openid4vp-v1-multisigned"
)

func (c *Client) receiveDCAPIRequest(ctx context.Context, invocation DCAPIInvocation) (request, error) {
	params, err := parseDCAPIObject(invocation.Data)
	if err != nil {
		return request{}, err
	}
	var signatures []SignedRequest
	switch invocation.Protocol {
	case dcapiUnsigned:
		delete(params, "client_id")
		delete(params, "expected_origins")
	case dcapiSigned:
		compact, err := requestString(params["request"], "request")
		if err != nil {
			return request{}, err
		}
		s, claims, err := parseRequestObject(compact, c.options, false)
		if err != nil {
			return request{}, err
		}
		s.ClientID, err = requestString(claims["client_id"], "client_id")
		if err != nil {
			return request{}, err
		}
		allowed, err := c.dcapiPrefixAllowed(s.ClientID, invocation.Origin)
		if err != nil {
			return request{}, err
		}
		if !allowed {
			return request{}, fmt.Errorf("%w: oid4vp: DC API client_id is not allowed", presentation.ErrPrefix)
		}
		signatures, params = []SignedRequest{s}, claims
	case dcapiMultisigned:
		var multi struct {
			Payload    string `json:"payload"`
			Signatures []struct {
				Protected string `json:"protected"`
				Signature string `json:"signature"`
			} `json:"signatures"`
		}
		if err := json.Unmarshal(params["request"], &multi); err != nil {
			return request{}, fmt.Errorf("%w: oid4vp: multi-signed request: %w", presentation.ErrMalformed, err)
		}
		if multi.Payload == "" || len(multi.Signatures) == 0 {
			return request{}, fmt.Errorf("%w: oid4vp: multi-signed request needs payload and signatures", presentation.ErrMalformed)
		}
		payload, err := base64.RawURLEncoding.Strict().DecodeString(multi.Payload)
		if err != nil {
			return request{}, fmt.Errorf("%w: oid4vp: request payload: %w", presentation.ErrMalformed, err)
		}
		params, err = parseDCAPIObject(payload)
		if err != nil {
			return request{}, err
		}
		for _, name := range []string{"client_id", "verifier_info", "trust_chain"} {
			if _, ok := params[name]; ok {
				return request{}, fmt.Errorf("%w: oid4vp: multi-signed %s must be in the protected header", presentation.ErrMalformed, name)
			}
		}
		for _, entry := range multi.Signatures {
			s := SignedRequest{SigningInput: []byte(entry.Protected + "." + multi.Payload), Origin: invocation.Origin, multisigned: true}
			header, err := s.ProtectedHeader()
			if err != nil {
				return request{}, err
			}
			fields, err := parseDCAPIObject(header)
			if err != nil {
				return request{}, err
			}
			s.ClientID, err = requestString(fields["client_id"], "client_id")
			if err != nil {
				return request{}, err
			}
			allowed, err := c.dcapiPrefixAllowed(s.ClientID, invocation.Origin)
			if err != nil {
				return request{}, err
			}
			if !allowed {
				continue
			}
			parsed, _, err := parseRequestObject(string(s.SigningInput)+"."+entry.Signature, c.options, true)
			if err != nil {
				return request{}, err
			}
			parsed.ClientID, parsed.Origin = s.ClientID, s.Origin
			signatures = append(signatures, parsed)
		}
	default:
		return request{}, fmt.Errorf("%w: %w: oid4vp: DC API protocol %q", presentation.ErrRefused, errors.ErrUnsupported, invocation.Protocol)
	}
	mode, err := requestString(params["response_mode"], "response_mode")
	if err != nil {
		return request{}, err
	}
	if responseModes[mode] != presentation.ChannelDCAPI {
		return request{}, fmt.Errorf("%w: oid4vp: DC API response_mode %q", presentation.ErrMalformed, mode)
	}
	r := request{Request: presentation.Request{Channel: presentation.ChannelDCAPI, Origin: invocation.Origin, ProofAudience: string(presentation.PrefixOrigin) + ":" + invocation.Origin}, ResponseMode: mode}
	metadata := relyingPartyMetadata{raw: params["client_metadata"]}
	if invocation.Protocol != dcapiUnsigned {
		if len(signatures) == 0 {
			return request{}, fmt.Errorf("%w: oid4vp: no allowed DC API signature", presentation.ErrUnauthenticated)
		}
		for i := range signatures {
			signatures[i].Origin, signatures[i].ResponseMode = invocation.Origin, mode
		}
		var origins []string
		if err := json.Unmarshal(params["expected_origins"], &origins); err != nil {
			return request{}, fmt.Errorf("%w: oid4vp: expected_origins: %w", presentation.ErrUnauthenticated, err)
		}
		if len(origins) == 0 || slices.Contains(origins, "") || !slices.Contains(origins, invocation.Origin) {
			return request{}, fmt.Errorf("%w: oid4vp: platform origin is not in expected_origins", presentation.ErrUnauthenticated)
		}
		r.Request.Verifier, metadata, err = c.authenticate(ctx, signatures, params["client_metadata"])
		if err != nil {
			return request{}, err
		}
		r.SignedRequests = signatures
	}
	return parseRequestParams(params, r, metadata, c.options)
}

func parseDCAPIObject(raw []byte) (map[string]jsontext.Value, error) {
	if len(raw) > requestObjectLimit {
		return nil, fmt.Errorf("%w: oid4vp: DC API object exceeds %d bytes", presentation.ErrMalformed, requestObjectLimit)
	}
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("%w: oid4vp: DC API object: %w", presentation.ErrMalformed, err)
	}
	if fields == nil {
		return nil, fmt.Errorf("%w: oid4vp: DC API object is required", presentation.ErrMalformed)
	}
	return fields, nil
}

func (c *Client) dcapiPrefixAllowed(id, origin string) (bool, error) {
	prefix, value, ok := strings.Cut(id, ":")
	if !ok || value == "" {
		return false, fmt.Errorf("%w: oid4vp: client_id %q", presentation.ErrMalformed, id)
	}
	if presentation.Prefix(prefix) == presentation.PrefixOrigin {
		return false, fmt.Errorf("%w: oid4vp: origin prefix is reserved", presentation.ErrPrefix)
	}
	r := presentation.Request{Channel: presentation.ChannelDCAPI, Origin: origin, Verifier: presentation.Verifier{Authentications: []presentation.Authentication{{Prefix: presentation.Prefix(prefix), ClientID: id}}}}
	if err := c.presentations.ValidateVerifier(r); err != nil {
		if errors.Is(err, presentation.ErrPrefix) {
			return false, nil
		}
		return false, err
	}
	if presentation.Prefix(prefix) == presentation.PrefixRedirectURI {
		return false, fmt.Errorf("%w: oid4vp: redirect_uri requests cannot be signed", presentation.ErrUnauthenticated)
	}
	return true, nil
}
