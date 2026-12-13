package oid4vp

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/internal/dcql"
)

const requestObjectLimit = 1 << 20

type request struct {
	Request        presentation.Request
	ResponseMode   string
	ResponseURI    string
	State          string
	Encryption     *responseEncryption
	ClientID       string
	SignedRequests []SignedRequest
	input          requestInput
}

func (c *Client) receiveRequest(ctx context.Context, input requestInput) (result request, err error) {
	o := c.options
	invocation := input.Invocation
	defer func() { result.input = input }()
	if err := input.validate(); err != nil {
		return request{}, err
	}
	if input.DCAPI != nil {
		return c.receiveDCAPIRequest(ctx, *input.DCAPI)
	}
	u, err := url.Parse(invocation)
	if err != nil {
		return request{}, fmt.Errorf("%w: oid4vp: invocation: %w", presentation.ErrMalformed, err)
	}
	if u.Scheme == "" {
		return request{}, fmt.Errorf("%w: oid4vp: invocation has no scheme", presentation.ErrMalformed)
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return request{}, fmt.Errorf("%w: oid4vp: query: %w", presentation.ErrMalformed, err)
	}
	if err := refuseDraft(values); err != nil {
		return request{}, err
	}
	params := map[string]string{}
	for k, v := range values {
		if len(v) != 1 {
			return request{}, fmt.Errorf("%w: oid4vp: repeated query parameter %q", presentation.ErrMalformed, k)
		}
		params[k] = v[0]
	}
	prefix, err := clientIDPrefix(params["client_id"])
	if err != nil {
		return request{}, err
	}
	if c.authenticators[prefix] == nil {
		return request{}, fmt.Errorf("%w: oid4vp: unregistered prefix %q", presentation.ErrPrefix, prefix)
	}
	_, byValue := params["request"]
	_, byReference := params["request_uri"]
	if input.RequestObject != "" && !byReference || input.WalletNonce != "" && input.RequestObject == "" {
		return request{}, fmt.Errorf("%w: oid4vp: stored request object without request_uri", presentation.ErrMalformed)
	}
	if byValue && byReference {
		return request{}, fmt.Errorf("%w: oid4vp: request and request_uri are mutually exclusive", presentation.ErrMalformed)
	}
	if _, ok := params["request_uri_method"]; ok && !byReference {
		return request{}, fmt.Errorf("%w: oid4vp: request_uri_method without request_uri", presentation.ErrMalformed)
	}
	if prefix == presentation.PrefixRedirectURI {
		if err := validateEndpoint(strings.TrimPrefix(params["client_id"], "redirect_uri:"), o.AllowHTTP); err != nil {
			return request{}, err
		}
	}
	if prefix == presentation.PrefixRedirectURI && (byValue || byReference) {
		return request{}, fmt.Errorf("%w: oid4vp: redirect_uri requires an unsigned request", presentation.ErrUnauthenticated)
	}
	if byValue || byReference {
		compact, nonce := params["request"], ""
		if byReference {
			compact, nonce, err = receiveRequestObject(ctx, params, input, o)
			if err != nil {
				return request{}, err
			}
		}
		signature, claims, err := parseRequestObject(compact, o, false)
		if err != nil {
			return request{}, err
		}
		signature.ClientID = params["client_id"]
		r, err := c.receiveParams(ctx, claims, signature)

		if len(r.Request.Verifier.Authentications) == 0 {
			return request{}, err
		}
		if nonce != "" {
			if echoErr := verifyWalletNonce(claims, nonce); echoErr != nil {
				return request{}, echoErr
			}
		}
		if byReference {
			input.RequestObject, input.WalletNonce = compact, nonce
		}
		return r, err
	}
	if prefix != presentation.PrefixRedirectURI {
		return request{}, fmt.Errorf("%w: oid4vp: unsigned request requires redirect_uri", presentation.ErrUnauthenticated)
	}
	raw := map[string]jsontext.Value{}
	for k, v := range params {
		switch k {
		case "dcql_query", "client_metadata", "transaction_data", "verifier_info":
			raw[k] = jsontext.Value(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				return request{}, fmt.Errorf("%w: oid4vp: query parameter %s: %w", presentation.ErrMalformed, k, err)
			}
			raw[k] = b
		}
	}
	return c.receiveParams(ctx, raw, SignedRequest{ClientID: params["client_id"]})
}

func receiveRequestObject(ctx context.Context, params map[string]string, input requestInput, o Options) (string, string, error) {
	if err := validateEndpoint(params["request_uri"], o.AllowHTTP); err != nil {
		return "", "", err
	}
	method := params["request_uri_method"]
	if _, ok := params["request_uri_method"]; !ok {
		method = "get"
	}
	var body *strings.Reader
	nonce := input.WalletNonce
	switch method {
	case "get":
		if nonce != "" {
			return "", "", fmt.Errorf("%w: oid4vp: wallet_nonce with request_uri GET", presentation.ErrMalformed)
		}
		body = strings.NewReader("")
	case "post":
		if input.RequestObject == "" {
			nonce = o.NewToken()
		}
		if nonce == "" {
			return "", "", fmt.Errorf("%w: oid4vp: missing stored wallet_nonce", presentation.ErrMalformed)
		}
		body = strings.NewReader(url.Values{"wallet_nonce": {nonce}}.Encode())
	default:
		return "", "", fmt.Errorf("%w: oid4vp: request_uri_method %q", presentation.ErrMalformed, method)
	}
	if input.RequestObject != "" {
		return input.RequestObject, nonce, nil
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), params["request_uri"], body)
	if err != nil {
		return "", "", fmt.Errorf("%w: oid4vp: request_uri: %w", presentation.ErrMalformed, err)
	}
	req.Header.Set("Accept", "application/oauth-authz-req+jwt")
	if method == "post" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := httpfetch.Do(o.HTTPClient, req, httpfetch.Options{AllowHTTP: o.AllowHTTP, Limit: requestObjectLimit})
	if err != nil {
		if errors.Is(err, errconfig.ErrConfig) {
			return "", "", err
		}
		if errors.Is(err, httpfetch.ErrBodyTooLarge) || errors.Is(err, httpfetch.ErrScheme) {
			return "", "", fmt.Errorf("%w: oid4vp: request_uri: %w", presentation.ErrRefused, err)
		}
		return "", "", fmt.Errorf("%w: oid4vp: request_uri: %w", wallet.ErrUnavailable, err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("%w: oid4vp: request_uri returned HTTP %d", wallet.ErrUnavailable, resp.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return "", "", fmt.Errorf("%w: oid4vp: request_uri content type: %w", presentation.ErrMalformed, err)
	}
	if mediaType != "application/oauth-authz-req+jwt" {
		return "", "", fmt.Errorf("%w: oid4vp: request_uri content type %q", presentation.ErrMalformed, mediaType)
	}
	return string(resp.Body), nonce, nil
}

func (c *Client) receiveParams(ctx context.Context, params map[string]jsontext.Value, signature SignedRequest) (request, error) {
	o := c.options
	stringsByName := map[string]string{}
	for _, name := range []string{"client_id", "response_mode", "response_uri", "redirect_uri"} {
		if raw, ok := params[name]; ok {
			value, err := requestString(raw, name)
			if err != nil {
				return request{}, err
			}
			stringsByName[name] = value
		}
	}
	if stringsByName["client_id"] != signature.ClientID {
		return request{}, fmt.Errorf("%w: oid4vp: client_id mismatch", presentation.ErrMalformed)
	}
	endpointParams := maps.Clone(stringsByName)
	switch stringsByName["response_mode"] {
	case "direct_post", "direct_post.jwt":
		delete(endpointParams, "redirect_uri")
	}
	endpoint, err := responseEndpoint(endpointParams, o.AllowHTTP)
	if err != nil {
		return request{}, err
	}
	signature.ResponseURI, signature.ResponseMode = endpoint, stringsByName["response_mode"]
	authenticated, err := c.authenticate(ctx, []SignedRequest{signature}, []byte(params["client_metadata"]))
	if err != nil {
		return request{}, err
	}
	r := request{
		Request:      presentation.Request{Channel: presentation.ChannelRedirect, Verifier: authenticated.verifier, ProofAudience: signature.ClientID},
		ResponseMode: stringsByName["response_mode"], ClientID: signature.ClientID, SignedRequests: authenticated.signatures,
	}
	r.ResponseURI = endpoint
	return parseRequestParams(params, r, authenticated.metadata, o)
}

func parseRequestParams(params map[string]jsontext.Value, r request, metadata relyingPartyMetadata, o Options) (request, error) {
	if len(o.ResponseModes) != 0 && !slices.Contains(o.ResponseModes, r.ResponseMode) {
		return r, fmt.Errorf("%w: %w: oid4vp: response mode %q is not allowed", presentation.ErrRefused, errors.ErrUnsupported, r.ResponseMode)
	}
	stringsByName := map[string]string{"client_id": r.ClientID, "response_mode": r.ResponseMode, "response_uri": r.ResponseURI}
	names := []string{"nonce", "response_type"}
	if r.Request.Channel == presentation.ChannelRedirect {
		names = append(names, "state", "scope", "redirect_uri")
	}
	var err error
	for _, name := range names {
		if raw, ok := params[name]; ok {
			value, err := requestString(raw, name)
			if err != nil {
				return r, err
			}
			stringsByName[name] = value
		}
	}
	r.State, r.Request.Nonce = stringsByName["state"], stringsByName["nonce"]
	algorithms, encryption, err := requestMetadata(metadata, r.ResponseMode)
	if err != nil {
		return r, err
	}
	r.Request.Algorithms, r.Request.IssuerAlgorithms, r.Encryption = algorithms.holder, algorithms.issuer, encryption
	if r.Request.Channel == presentation.ChannelRedirect {
		if err := refuseDraft(params); err != nil {
			return r, err
		}
		if _, err := responseEndpoint(stringsByName, o.AllowHTTP); err != nil {
			return r, err
		}
	}
	if stringsByName["scope"] != "" {
		return r, &AuthorizationError{Reason: presentation.DeclineReasonUnknownQuery, Err: fmt.Errorf("%w: oid4vp: scope is not supported", presentation.ErrMalformed)}
	}
	if kind := stringsByName["response_type"]; kind != "vp_token" {
		reason := presentation.DeclineReasonUnsupportedResponse
		if kind == "" {
			reason = presentation.DeclineReasonInvalidRequest
		}
		return r, &AuthorizationError{Reason: reason, Err: fmt.Errorf("%w: oid4vp: unsupported response_type", presentation.ErrMalformed)}
	}
	if r.Request.Nonce == "" {
		return r, fmt.Errorf("%w: oid4vp: nonce is required", presentation.ErrMalformed)
	}
	r.Request.Query, err = dcql.Parse(params["dcql_query"])
	if err != nil {
		return r, err
	}
	if slices.ContainsFunc(r.Request.Query.Credentials, func(query presentation.CredentialQuery) bool {
		return query.Format == "mso_mdoc"
	}) {
		r.Request.SessionTranscript, err = mdocTranscript(r)
		if err != nil {
			return r, err
		}
	}
	if raw, ok := params["transaction_data"]; ok {
		r.Request.TransactionData, err = parseTransactionEntries(raw, o.TransactionDataTypes)
		if err != nil {
			return r, err
		}
	}
	return r, nil
}

func requestString(raw jsontext.Value, name string) (string, error) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", fmt.Errorf("%w: oid4vp: %s must be a string", presentation.ErrMalformed, name)
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", fmt.Errorf("%w: oid4vp: %s: %w", presentation.ErrMalformed, name, err)
	}
	return value, nil
}

func verifyWalletNonce(params map[string]jsontext.Value, nonce string) error {
	var echoed string
	if err := json.Unmarshal(params["wallet_nonce"], &echoed); err != nil {
		return fmt.Errorf("%w: oid4vp: wallet_nonce: %w", presentation.ErrUnauthenticated, err)
	}
	if echoed != nonce {
		return fmt.Errorf("%w: oid4vp: wallet_nonce mismatch", presentation.ErrUnauthenticated)
	}
	return nil
}
