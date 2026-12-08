package oid4vp

import (
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/trustknots/vcknots/wallet/presentation"
)

// Delivery carries the result of an HTTP response POST or a DC API handoff.
type Delivery struct {
	// RedirectURI is an optional HTTPS URL returned by the verifier after a direct POST.
	RedirectURI string
	// DCAPI is set when the host must return a response through the Digital Credentials API.
	DCAPI *DCAPIResponse
}

// DCAPIResponse is the payload the host returns to the platform for the original invocation.
type DCAPIResponse struct {
	// Protocol echoes the invocation's protocol.
	Protocol string
	// Data is a JSON response object. A dc_api.jwt presentation wraps the compact
	// JWE in a response member. A decline returns a plain error object in either mode.
	Data json.RawMessage
}

func validateDeliveryRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: oid4vp: redirect_uri: %w", presentation.ErrMalformed, err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: oid4vp: redirect_uri requires an absolute HTTPS URL", presentation.ErrMalformed)
	}
	return nil
}
