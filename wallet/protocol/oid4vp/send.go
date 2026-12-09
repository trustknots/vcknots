package oid4vp

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// Send posts or hands off the session's approved presentation or recorded decline.
// An HTTP delivery attempt consumes the Exchange even when the request or response
// fails. A DC API handoff consumes it when Send returns the response to the host
// and closes an approved Session with [presentation.OutcomeUnknown]. Subsequent
// calls return [presentation.ErrState].
func (e *Exchange) Send(ctx context.Context) (delivery Delivery, err error) {
	s, err := e.Session()
	if err != nil {
		return Delivery{}, err
	}
	if e.sent {
		return Delivery{}, fmt.Errorf("%w: oid4vp: response already sent", presentation.ErrState)
	}
	declined := s.State() == presentation.StateClosed && s.Outcome() == presentation.OutcomeDeclined
	var encrypter jose.Encrypter
	if !declined || e.request.Request.Channel != presentation.ChannelDCAPI {
		encrypter, err = e.request.responseEncrypter(e.client.options.AllowHTTP)
		if err != nil {
			return Delivery{}, err
		}
	}
	if e.request.Request.Channel != presentation.ChannelDCAPI {
		if err := httpfetch.Validate(ctx, e.client.options.HTTPClient); err != nil {
			return Delivery{}, err
		}
	}
	response := map[string]any{}
	if declined {
		decision, err := s.Declined()
		if err != nil {
			return Delivery{}, err
		}
		response["error"] = responseCode(decision.Reason)
	} else {
		tokens, err := e.client.presentations.CreateTokens(ctx, s)
		if err != nil {
			return Delivery{}, err
		}
		vpToken := map[string][]json.RawMessage{}
		for _, token := range tokens {
			raw := bytes.TrimSpace(token.Token)
			if token.QueryID == "" || !json.Valid(raw) || (raw[0] != '"' && raw[0] != '{') {
				return Delivery{}, fmt.Errorf("oid4vp: format returned an invalid presentation token")
			}
			vpToken[token.QueryID] = append(vpToken[token.QueryID], token.Token)
		}
		response["vp_token"] = vpToken
	}
	if e.request.State != "" {
		response["state"] = e.request.State
	}
	if e.request.Request.Channel == presentation.ChannelDCAPI {
		raw, err := json.Marshal(response)
		if err != nil {
			return Delivery{}, fmt.Errorf("oid4vp: DC API response: %w", err)
		}
		if encrypter != nil {
			form, err := responseForm(response, encrypter)
			if err != nil {
				return Delivery{}, err
			}
			raw, err = json.Marshal(map[string]string{"response": form.Get("response")})
			if err != nil {
				return Delivery{}, fmt.Errorf("oid4vp: DC API response: %w", err)
			}
		}
		if !declined {
			if _, err := s.Complete(presentation.OutcomeUnknown); err != nil {
				return Delivery{}, err
			}
		}
		e.sent = true
		return Delivery{DCAPI: &DCAPIResponse{Protocol: e.request.input.DCAPI.Protocol, Data: raw}}, nil
	}
	form, err := responseForm(response, encrypter)
	if err != nil {
		return Delivery{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.request.ResponseURI, strings.NewReader(form.Encode()))
	if err != nil {
		return Delivery{}, fmt.Errorf("oid4vp: response request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	e.sent = true
	outcome := presentation.OutcomeUnknown
	defer func() {
		if !declined {
			if _, completeErr := s.Complete(outcome); completeErr != nil {
				err = errors.Join(err, fmt.Errorf("oid4vp: record delivery: %w", completeErr))
			}
		}
	}()
	resp, sendErr := httpfetch.Do(e.client.options.HTTPClient, req, httpfetch.Options{AllowHTTP: e.client.options.AllowHTTP})
	if sendErr != nil {
		kind := wallet.ErrUnavailable
		if errors.Is(sendErr, httpfetch.ErrBodyTooLarge) || errors.Is(sendErr, httpfetch.ErrScheme) {
			kind = presentation.ErrRefused
		}
		return Delivery{}, fmt.Errorf("%w: oid4vp: send response: %w", kind, sendErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		outcome = presentation.OutcomeUndelivered
		kind := presentation.ErrRefused
		if httpfetch.IsUnavailableStatus(resp.StatusCode) {
			kind = wallet.ErrUnavailable
		}
		return Delivery{}, fmt.Errorf("%w: oid4vp: response endpoint returned HTTP %d", kind, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return Delivery{}, fmt.Errorf("%w: oid4vp: response endpoint returned HTTP %d, want 200", presentation.ErrMalformed, resp.StatusCode)
	}
	mediaType, _, parseErr := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if parseErr != nil {
		return Delivery{}, fmt.Errorf("%w: oid4vp: response content type: %w", presentation.ErrMalformed, parseErr)
	}
	if mediaType != "application/json" {
		return Delivery{}, fmt.Errorf("%w: oid4vp: response content type %q", presentation.ErrMalformed, mediaType)
	}
	body := bytes.TrimSpace(resp.Body)
	if len(body) == 0 || body[0] != '{' {
		return Delivery{}, fmt.Errorf("%w: oid4vp: response is not a JSON object", presentation.ErrMalformed)
	}
	var result struct {
		RedirectURI jsontext.Value `json:"redirect_uri"`
	}
	if err := jsonv2.Unmarshal(body, &result); err != nil {
		return Delivery{}, fmt.Errorf("%w: oid4vp: response endpoint JSON: %w", presentation.ErrMalformed, err)
	}
	if result.RedirectURI != nil {
		uri, err := requestString(result.RedirectURI, "redirect_uri")
		if err != nil {
			return Delivery{}, err
		}
		if err := validateDeliveryRedirectURI(uri); err != nil {
			return Delivery{}, err
		}
		delivery.RedirectURI = uri
	}
	outcome = presentation.OutcomeDelivered
	return delivery, nil
}

func (r request) responseEncrypter(allowHTTP bool) (jose.Encrypter, error) {
	if r.Request.Channel == presentation.ChannelDCAPI {
		if (r.ResponseMode != "dc_api" && r.ResponseMode != "dc_api.jwt") || r.ResponseURI != "" {
			return nil, fmt.Errorf("%w: oid4vp: invalid DC API response target", presentation.ErrMalformed)
		}
	} else if _, err := responseEndpoint(map[string]string{"client_id": r.ClientID, "response_mode": r.ResponseMode, "response_uri": r.ResponseURI}, allowHTTP); err != nil {
		return nil, err
	}
	if r.ResponseMode != "direct_post.jwt" && r.ResponseMode != "dc_api.jwt" {
		return nil, nil
	}
	selection := r.Encryption
	if selection == nil {
		return nil, fmt.Errorf("%w: oid4vp: no response encryption key", presentation.ErrMalformed)
	}
	encrypter, err := jose.NewEncrypter(selection.Encryption, jose.Recipient{Algorithm: selection.Algorithm, Key: selection.Key.Key, KeyID: selection.Key.KeyID}, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: oid4vp: response encrypter: %w", presentation.ErrMalformed, err)
	}
	return encrypter, nil
}

func responseForm(response map[string]any, encrypter jose.Encrypter) (url.Values, error) {
	form := url.Values{}
	if encrypter == nil {
		for name, value := range response {
			if text, ok := value.(string); ok {
				form.Set(name, text)
				continue
			}
			raw, err := json.Marshal(value)
			if err != nil {
				return nil, fmt.Errorf("oid4vp: response %s: %w", name, err)
			}
			form.Set(name, string(raw))
		}
		return form, nil
	}
	raw, err := json.Marshal(response)
	if err != nil {
		return nil, fmt.Errorf("oid4vp: response JSON: %w", err)
	}
	message, err := encrypter.Encrypt(raw)
	if err != nil {
		return nil, fmt.Errorf("oid4vp: encrypt response: %w", err)
	}
	compact, err := message.CompactSerialize()
	if err != nil {
		return nil, fmt.Errorf("oid4vp: serialize response: %w", err)
	}
	form.Set("response", compact)
	return form, nil
}
