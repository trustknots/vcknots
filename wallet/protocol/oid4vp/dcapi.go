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

type verifierPolicyRefusal struct {
	error
	clientID string
}

func (e verifierPolicyRefusal) Unwrap() error { return e.error }

type multisignedPolicyRefusal struct {
	error
	filtered    []verifierPolicyRefusal
	allFiltered bool
}

func (e multisignedPolicyRefusal) Unwrap() error { return e.error }

func (c *Client) receiveDCAPIRequest(ctx context.Context, invocation DCAPIInvocation) (request, error) {
	params, err := parseDCAPIObject(invocation.Data)
	if err != nil {
		return request{}, err
	}
	var signatures []SignedRequest
	var filteredByPolicy []verifierPolicyRefusal
	var signatureCount int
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
		_, err = c.dcapiPrefixAllowed(s.ClientID, invocation.Origin, false)
		if err != nil {
			var policy verifierPolicyRefusal
			if errors.As(err, &policy) && errors.Is(err, presentation.ErrPrefix) {
				if dcapiExpectedOrigin(claims["expected_origins"], invocation.Origin) != nil {
					err = policy.error
				}
				return request{}, fmt.Errorf("oid4vp: DC API client_id is not allowed: %w", err)
			}
			return request{}, err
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
		signatureCount = len(multi.Signatures)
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
			allowed, err := c.dcapiPrefixAllowed(s.ClientID, invocation.Origin, true)
			if err != nil {
				var policy verifierPolicyRefusal
				if errors.As(err, &policy) && errors.Is(err, presentation.ErrPrefix) {
					filteredByPolicy = append(filteredByPolicy, policy)
					continue
				}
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
		originErr := dcapiExpectedOrigin(params["expected_origins"], invocation.Origin)
		var authenticated requestAuthentication
		switch {
		case len(signatures) == 0:
			err = fmt.Errorf("%w: oid4vp: no allowed DC API signature", presentation.ErrUnauthenticated)
		case originErr != nil:
			return request{}, originErr
		default:
			for i := range signatures {
				signatures[i].Origin, signatures[i].ResponseMode = invocation.Origin, mode
			}
			authenticated, err = c.authenticate(ctx, signatures, params["client_metadata"])
		}
		if err != nil {
			var none noAuthenticatedRequest
			if len(filteredByPolicy) != 0 && originErr == nil && (len(signatures) == 0 || errors.As(err, &none)) {
				err = multisignedPolicyRefusal{err, filteredByPolicy, len(filteredByPolicy) == signatureCount}
			}
			return request{}, err
		}
		r.Request.Verifier = authenticated.verifier
		metadata = authenticated.metadata
		r.SignedRequests = authenticated.signatures
	}
	return parseRequestParams(params, r, metadata, c.options)
}

func dcapiExpectedOrigin(raw jsontext.Value, origin string) error {
	var origins []string
	if err := json.Unmarshal(raw, &origins); err != nil {
		return fmt.Errorf("%w: oid4vp: expected_origins: %w", presentation.ErrUnauthenticated, err)
	}
	if slices.Contains(origins, "") || !slices.Contains(origins, origin) {
		return fmt.Errorf("%w: oid4vp: platform origin is not in expected_origins", presentation.ErrUnauthenticated)
	}
	return nil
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

func (c *Client) dcapiPrefixAllowed(id, origin string, multisigned bool) (bool, error) {
	prefix, value, ok := strings.Cut(id, ":")
	if !ok || value == "" {
		return false, fmt.Errorf("%w: oid4vp: client_id %q", presentation.ErrMalformed, id)
	}
	if presentation.Prefix(prefix) == presentation.PrefixOrigin {
		return false, fmt.Errorf("%w: oid4vp: origin prefix is reserved", presentation.ErrPrefix)
	}
	r := presentation.Request{Channel: presentation.ChannelDCAPI, Origin: origin, Verifier: presentation.Verifier{Authentications: []presentation.Authentication{{Prefix: presentation.Prefix(prefix), ClientID: id}}}}
	if err := c.presentations.CheckVerifierAllowed(r); err != nil {
		return false, verifierPolicyRefusal{err, id}
	}
	if presentation.Prefix(prefix) == presentation.PrefixRedirectURI {
		return false, fmt.Errorf("%w: oid4vp: redirect_uri requests cannot be signed", presentation.ErrUnauthenticated)
	}
	if multisigned && c.options.AcceptAnyDCAPISignature && c.authenticators[presentation.Prefix(prefix)] == nil {
		return false, nil
	}
	return true, nil
}
