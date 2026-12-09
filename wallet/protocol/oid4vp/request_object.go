package oid4vp

import (
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/presentation"
)

func parseRequestObject(compact string, o Options, multisigned bool) (SignedRequest, map[string]jsontext.Value, error) {
	if len(compact) > requestObjectLimit {
		return SignedRequest{}, nil, fmt.Errorf("%w: oid4vp: request object exceeds %d bytes", presentation.ErrMalformed, requestObjectLimit)
	}
	allowed := jws.Algorithms()
	if len(o.SigningAlgorithms) > 0 {
		allowed = nil
		for _, a := range o.SigningAlgorithms {
			allowed = append(allowed, jose.SignatureAlgorithm(a))
		}
	}
	m, err := jws.Parse(compact, allowed)
	if err != nil {
		return SignedRequest{}, nil, fmt.Errorf("%w: oid4vp: request object: %w", presentation.ErrMalformed, err)
	}
	parts := strings.Split(compact, ".")
	signature := SignedRequest{SigningInput: []byte(parts[0] + "." + parts[1]), multisigned: multisigned}
	header, err := signature.ProtectedHeader()
	if err != nil {
		return SignedRequest{}, nil, err
	}
	var typ struct {
		Type string `json:"typ"`
	}
	// JOSE permits unknown non-critical protected header parameters.
	if err := json.Unmarshal(header, &typ); err != nil {
		return SignedRequest{}, nil, fmt.Errorf("%w: oid4vp: protected header: %w", presentation.ErrMalformed, err)
	}
	if typ.Type != "oauth-authz-req+jwt" {
		return SignedRequest{}, nil, fmt.Errorf("%w: oid4vp: request object typ %q", presentation.ErrMalformed, typ.Type)
	}
	var params map[string]jsontext.Value
	if err := json.Unmarshal(m.UnverifiedPayload(), &params); err != nil {
		return SignedRequest{}, nil, fmt.Errorf("%w: oid4vp: request claims: %w", presentation.ErrMalformed, err)
	}
	for _, name := range []string{"request", "request_uri", "request_uri_method"} {
		if _, ok := params[name]; ok {
			return SignedRequest{}, nil, fmt.Errorf("%w: oid4vp: nested %s", presentation.ErrMalformed, name)
		}
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		return SignedRequest{}, nil, fmt.Errorf("%w: oid4vp: signature: %w", presentation.ErrMalformed, err)
	}
	signature.Signature = sig
	return signature, params, nil
}

func verifyRequestClaims(s SignedRequest, o Options, verification credential.VerificationTime) error {
	_, params, err := parseRequestObject(string(s.SigningInput)+"."+base64.RawURLEncoding.EncodeToString(s.Signature), o, s.multisigned)
	if err != nil {
		return err
	}
	if s.multisigned {
		header, err := s.ProtectedHeader()
		if err != nil {
			return err
		}
		fields, err := parseDCAPIObject(header)
		if err != nil {
			return err
		}
		params["client_id"] = fields["client_id"]
	}
	var clientID string
	if err := json.Unmarshal(params["client_id"], &clientID); err != nil {
		return fmt.Errorf("%w: oid4vp: client_id: %w", presentation.ErrMalformed, err)
	}
	if clientID != s.ClientID {
		return fmt.Errorf("%w: oid4vp: signed client_id mismatch", presentation.ErrUnauthenticated)
	}
	if _, present := params["aud"]; present || s.Origin == "" {
		var audiences []string
		if raw := params["aud"]; len(raw) > 0 && raw[0] == '"' {
			var aud string
			if err := json.Unmarshal(raw, &aud); err != nil {
				return fmt.Errorf("%w: oid4vp: aud: %w", presentation.ErrUnauthenticated, err)
			}
			audiences = []string{aud}
		} else if err := json.Unmarshal(raw, &audiences); err != nil {
			return fmt.Errorf("%w: oid4vp: aud: %w", presentation.ErrUnauthenticated, err)
		}
		expected := o.WalletAudience
		if len(expected) == 0 {
			expected = []string{"https://self-issued.me/v2"}
		}
		if len(audiences) == 0 || slices.Contains(audiences, "") || !slices.ContainsFunc(expected, func(a string) bool { return slices.Contains(audiences, a) }) {
			return fmt.Errorf("%w: oid4vp: request object audience does not identify this wallet", presentation.ErrUnauthenticated)
		}
	}
	for _, name := range []string{"exp", "nbf", "iat"} {
		raw, ok := params[name]
		if !ok {
			continue
		}
		if err := VerifyNumericDate(raw, name, verification); err != nil {
			return fmt.Errorf("oid4vp: request object: %w", err)
		}
	}
	return nil
}
