package oid4vci

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/issuance"
)

// ErrRefused reports a definitive refusal by an OAuth or credential endpoint.
var ErrRefused = errors.New("oid4vci: issuer refused the request")

type endpointError struct {
	Code        string `json:"error"`
	Description string `json:"error_description"`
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
		params, err := parseDPoPChallenge(resp.Header.Values("WWW-Authenticate"))
		if err != nil {
			result.kind = responseUnknown
			result.err = err
			return result
		}
		failure.Code, failure.Description = params["error"], params["error_description"]
	}
	if failure.Code == "" && len(resp.Body) != 0 {
		if err := unmarshalObject(resp.Body, &failure); err != nil {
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

func parseDPoPChallenge(headers []string) (map[string]string, error) {
	for _, header := range headers {
		var fields []string
		start, quoted, escaped := 0, false, false
		for i, r := range header {
			if escaped {
				escaped = false
				continue
			}
			if r == '\\' && quoted {
				escaped = true
				continue
			}
			if r == '"' {
				quoted = !quoted
			}
			if r == ',' && !quoted {
				fields = append(fields, strings.TrimSpace(header[start:i]))
				start = i + 1
			}
		}
		fields = append(fields, strings.TrimSpace(header[start:]))
		for i, field := range fields {
			scheme, params, ok := strings.Cut(field, " ")
			if !ok || !strings.EqualFold(scheme, "DPoP") {
				continue
			}
			for _, next := range fields[i+1:] {
				key, _, hasEquals := strings.Cut(next, "=")
				if !hasEquals || strings.ContainsAny(strings.TrimSpace(key), " \t") {
					break
				}
				params += ";" + next
			}
			_, values, err := mime.ParseMediaType("DPoP;" + params)
			if err != nil {
				return nil, fmt.Errorf("%w: DPoP challenge: %w", ErrMalformed, err)
			}
			return values, nil
		}
	}
	return nil, nil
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
		if err := httpfetch.Validate(ctx, f.client.http); err != nil {
			return nil, err
		}
		if authenticated || purpose == tokenExchange {
			f.stage = outcomeUnknown
			f.authorizationState = authorizationState{}
		}
		started := f.client.options.Now().UTC().Round(0)
		resp, err := httpfetch.Do(f.client.http, req, httpfetch.Options{AllowHTTP: f.client.options.AllowHTTP})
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
				continue
			}
			return nil, result.err
		default:
			var failure *endpointError
			if f.attestation != nil && f.isAuthorizationServerEndpoint(endpoint) && resp.StatusCode == http.StatusBadRequest && errors.As(result.err, &failure) && failure.Code == "use_attestation_challenge" && f.attestation.Challenge != "" && f.attestation.Challenge != sentChallenge && !attestationRetried {
				attestationRetried = true
				continue
			}
			return nil, result.err
		}
	}
}

func (f *Flow) refuse(ctx context.Context, cause error) error {
	if f.issuance != nil && f.issuance.State() != issuance.StateFailed && f.issuance.State() != issuance.StateCompleted {
		next, err := issuance.Restore(f.issuance.Record())
		if err != nil {
			return errors.Join(cause, err)
		}
		event, err := f.client.issuances.Fail(context.WithoutCancel(ctx), next, cause)
		if err != nil {
			return errors.Join(cause, err)
		}
		f.issuance = next
		if event.ID != "" {
			f.notify(ctx, event)
		}
	}
	f.stage = ended
	f.authorizationState = authorizationState{}
	f.pendingBatch, f.terminalRecovery, f.transactionID = nil, nil, ""
	if (f.pendingToken == nil || f.pendingToken.Origin == "initial" && f.pendingToken.Disposition == "initial_authorized") && f.dpop != nil && f.refresh == nil && (f.token.RefreshToken == "" || f.targetIndex == 0) && (f.issuance == nil || f.issuance.State() == issuance.StateFailed) {
		f.pendingToken = nil
		f.unusedDPoP = &unusedDPoPKey{ID: f.dpop.ID}
		f.stage = outcomeUnknown
		if err := f.deleteUnusedDPoP(context.WithoutCancel(ctx)); err != nil {
			return errors.Join(cause, err)
		}
	}
	return cause
}

func (f *Flow) validateUnusedDPoP() error {
	if f.unusedDPoP == nil {
		return nil
	}
	if f.pendingToken != nil || f.stage != outcomeUnknown || f.refresh != nil || f.view.Grant == refreshToken || f.pendingBatch != nil || f.terminalRecovery != nil || f.transactionID != "" {
		return fmt.Errorf("%w: unused DPoP key outside terminal initial issuance", ErrMalformed)
	}
	if f.issuance != nil && f.issuance.State() == issuance.StateCompleted {
		if len(f.targets) == 0 || f.targetIndex != len(f.targets) || f.token.RefreshToken != "" || f.grantID != "" || f.grantVersion != 0 {
			return fmt.Errorf("%w: completed issuance still needs its DPoP key", ErrMalformed)
		}
	} else if f.targetIndex > 0 && f.token.RefreshToken != "" || f.issuance != nil && f.issuance.State() != issuance.StateFailed {
		return fmt.Errorf("%w: unused DPoP key outside initial refusal", ErrMalformed)
	}
	if f.dpop == nil || f.unusedDPoP.ID == "" || f.unusedDPoP.ID != f.dpop.ID || f.dpop.Algorithm.SignatureSize() == 0 {
		return fmt.Errorf("%w: unused DPoP key reference mismatch", ErrMalformed)
	}
	if _, err := f.dpop.Public.Thumbprint(); err != nil {
		return fmt.Errorf("%w: unused DPoP key: %w", ErrMalformed, err)
	}
	return nil
}

func (f *Flow) deleteUnusedDPoP(ctx context.Context) error {
	if err := f.validateUnusedDPoP(); err != nil {
		return err
	}
	if f.client == nil || f.client.issuances == nil {
		return fmt.Errorf("%w: unused DPoP key requires issuance operations", wallet.ErrConfig)
	}
	keys := f.client.issuances.GrantKeyStore()
	if keys == nil {
		return fmt.Errorf("%w: unused DPoP key requires a key store", wallet.ErrConfig)
	}
	if err := keys.Delete(ctx, f.unusedDPoP.ID); err != nil {
		return fmt.Errorf("delete unused DPoP key: %w", err)
	}
	f.unusedDPoP, f.dpop, f.stage = nil, nil, ended
	f.token = tokenResponse{}
	return nil
}

func decodeResponse(resp *httpfetch.Response, value any) error {
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return fmt.Errorf("%w: response Content-Type: %w", ErrMalformed, err)
	}
	if mediaType != "application/json" {
		return fmt.Errorf("%w: response Content-Type %q", ErrMalformed, mediaType)
	}
	return unmarshalObject(resp.Body, value)
}

func marshalMessage(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("oid4vci: encode message: %w", err)
	}
	return raw, nil
}
