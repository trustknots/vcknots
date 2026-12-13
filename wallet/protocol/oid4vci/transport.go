// Package oid4vci implements the Wallet's OpenID4VCI 1.0 protocol boundary.
package oid4vci

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/wire"
)

// ErrMalformed reports protocol input that cannot be used as an OpenID4VCI 1.0 message.
var ErrMalformed = wire.ErrMalformed

// ErrRefused reports a definitive refusal by an OAuth or credential endpoint.
var ErrRefused = errors.New("oid4vci: issuer refused the request")

type endpointError struct {
	Code         string `json:"error"`
	Description  string `json:"error_description"`
	tokenRefusal bool
}

func (e *endpointError) Error() string { return "oid4vci: " + e.Code + ": " + e.Description }
func (e *endpointError) Unwrap() error { return ErrRefused }

type responseKind uint8

const (
	responseSuccess responseKind = iota
	responseChallenge
	responseRefusal
	responseUnknown
)

type endpointResponse struct {
	kind  responseKind
	nonce string
	err   error
}

func classifyResponse(resp *httpfetch.Response, authorizationServer bool) endpointResponse {
	result := endpointResponse{nonce: resp.Header.Get("DPoP-Nonce")}
	if len(resp.Header.Values("DPoP-Nonce")) > 1 {
		result.kind = responseUnknown
		result.err = fmt.Errorf("%w: multiple DPoP nonces", ErrMalformed)
		return result
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return result
	}
	if httpfetch.IsUnavailableStatus(resp.StatusCode) {
		result.kind = responseUnknown
		result.err = fmt.Errorf("%w: oid4vci: HTTP status %d", wallet.ErrUnavailable, resp.StatusCode)
		return result
	}
	failure := endpointError{}
	if resp.StatusCode == http.StatusUnauthorized && !authorizationServer {
		params, err := wire.ParseDPoPChallenge(resp.Header.Values("WWW-Authenticate"))
		if err != nil {
			result.kind = responseUnknown
			result.err = err
			return result
		}
		failure.Code, failure.Description = params["error"], params["error_description"]
	}
	if failure.Code == "" && len(resp.Body) != 0 {
		if err := wire.UnmarshalObject(resp.Body, &failure); err != nil {
			result.kind = responseRefusal
			result.err = fmt.Errorf("%w: %w", ErrRefused, err)
			return result
		}
	}
	if failure.Code == "" {
		failure.Code = fmt.Sprintf("http_%d", resp.StatusCode)
	}
	result.kind, result.err = responseRefusal, &failure
	if failure.Code == "use_dpop_nonce" && result.nonce != "" && (authorizationServer && resp.StatusCode == 400 || !authorizationServer && resp.StatusCode == 401) {
		result.kind = responseChallenge
	}
	return result
}

func (f *Flow) isAuthorizationServerEndpoint(endpoint string) bool {
	return endpoint == f.authorization.TokenEndpoint || endpoint == f.authorization.PAREndpoint
}

func (f *Flow) nonceScope(endpoint string) string {
	if f.isAuthorizationServerEndpoint(endpoint) || endpoint == f.authorization.ChallengeEndpoint {
		return "as:" + f.authorization.Issuer
	}
	return "issuer:" + f.metadata.CredentialIssuer
}

type requestPurpose uint8

const (
	unauthenticatedRequest requestPurpose = iota
	resourceRequest
	tokenExchange
	pushedAuthorization
	attestationChallengeRequest
)

func (f *Flow) post(ctx context.Context, endpoint, contentType string, body []byte, purpose requestPurpose) (*httpfetch.Response, error) {
	authenticated := purpose == resourceRequest
	dpopRetried, attestationRetried := false, false
	for {
		if authenticated {
			if err := f.accessTokenError(); err != nil {
				return nil, err
			}
		}
		// Each attempt, a DPoP or attestation retry included, is its own
		// effect: it signs and sends again.
		if err := f.gate.checkBeforeEffect(ctx); err != nil {
			return nil, err
		}
		if f.sending != 0 {
			if err := f.claimSend(ctx, f.sending); err != nil {
				return nil, err
			}
		}
		attemptBody := body
		if f.registration != nil && (purpose == tokenExchange || purpose == pushedAuthorization) {
			var err error
			attemptBody, err = f.privateAssertionForm(ctx, body)
			if err != nil {
				return nil, err
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(attemptBody))
		if err != nil {
			return nil, fmt.Errorf("oid4vci: request: %w", err)
		}
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Accept", "application/json")
		if authenticated {
			req.Header.Set("Authorization", f.token.Type+" "+f.token.AccessToken)
		}
		if f.dpop != nil && purpose != attestationChallengeRequest {
			proof, err := f.signDPoP(ctx, endpoint, authenticated)
			if err != nil {
				return nil, err
			}
			req.Header.Set("DPoP", proof)
		}
		if err := f.signClientAttestation(ctx, req); err != nil {
			return nil, err
		}
		if err := httpfetch.Validate(ctx, f.client.options.HTTPClient); err != nil {
			return nil, err
		}
		started := f.client.options.Now().UTC().Round(0)
		if jwt := req.Header.Get("OAuth-Client-Attestation"); jwt != "" {
			if err := f.client.checkWalletAttestationForDispatch(jwt, f.authorization.Issuer, started); err != nil {
				return nil, err
			}
		}
		if authenticated || purpose == tokenExchange {
			f.stage = outcomeUnknown
			f.authorizationState = authorizationState{}
		}
		resp, err := httpfetch.Do(f.client.options.HTTPClient, req, httpfetch.Options{AllowHTTP: f.client.options.AllowHTTP})
		if err != nil {
			if errors.Is(err, wallet.ErrConfig) {
				return nil, err
			}
			if errors.Is(err, httpfetch.ErrBodyTooLarge) {
				return nil, fmt.Errorf("%w: response: %w", ErrMalformed, err)
			}
			return nil, fmt.Errorf("%w: oid4vci: request: %w", wallet.ErrUnavailable, err)
		}
		if purpose == tokenExchange && resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if f.pendingToken != nil {
				return nil, fmt.Errorf("%w: token response already captured", ErrState)
			}
			origin := "initial"
			if f.refresh != nil {
				origin = "refresh"
			}
			p := &pendingTokenResponse{Origin: origin, StatusCode: resp.StatusCode, Header: resp.Header.Clone(), Body: bytes.Clone(resp.Body), RequestStartedAt: started, ReceivedAt: f.client.options.Now().UTC().Round(0), RequestContext: f.requestContext, Original: f.refreshOriginal, Mapping: f.refreshMapping, Disposition: "received"}
			p.RequestContext.ScopeConfigurations = slices.Clone(f.requestContext.ScopeConfigurations)
			f.pendingToken = p
		}
		result := classifyResponse(resp, f.isAuthorizationServerEndpoint(endpoint))
		sentChallenge := ""
		if f.attestation != nil && (f.isAuthorizationServerEndpoint(endpoint) || endpoint == f.authorization.ChallengeEndpoint) {
			if len(resp.Header.Values(attestationChallengeHeader)) > 1 {
				return nil, fmt.Errorf("%w: multiple attestation challenges", ErrMalformed)
			}
			sentChallenge = f.attestation.Challenge
			if challenge := strings.TrimSpace(resp.Header.Get(attestationChallengeHeader)); challenge != "" {
				f.rememberAttestationChallenge(challenge)
			}
		}
		if result.nonce != "" {
			if f.nonces == nil {
				f.nonces = map[string]string{}
			}
			f.nonces[f.nonceScope(endpoint)] = result.nonce
		}
		switch result.kind {
		case responseSuccess:
			return resp, nil
		case responseChallenge:
			if f.dpop != nil && !dpopRetried {
				dpopRetried = true
				if err := f.answer(ctx, wallet.TargetOutcome{Kind: wallet.OutcomeRetry}); err != nil {
					return nil, err
				}
				continue
			}
			return nil, result.err
		default:
			var failure *endpointError
			hasFailure := errors.As(result.err, &failure)
			if f.attestation != nil && f.isAuthorizationServerEndpoint(endpoint) && resp.StatusCode == http.StatusBadRequest && hasFailure && failure.Code == "use_attestation_challenge" && f.attestation.Challenge != "" && f.attestation.Challenge != sentChallenge && !attestationRetried {
				attestationRetried = true
				if err := f.answer(ctx, wallet.TargetOutcome{Kind: wallet.OutcomeRetry}); err != nil {
					return nil, err
				}
				continue
			}
			if hasFailure {
				failure.tokenRefusal = purpose == tokenExchange
			}
			return nil, result.err
		}
	}
}
