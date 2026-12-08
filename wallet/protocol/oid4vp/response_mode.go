package oid4vp

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/trustknots/vcknots/wallet/presentation"
)

var responseModes = map[string]presentation.Channel{
	"direct_post":     presentation.ChannelRedirect,
	"direct_post.jwt": presentation.ChannelRedirect,
	"dc_api":          presentation.ChannelDCAPI,
	"dc_api.jwt":      presentation.ChannelDCAPI,
}

func responseEndpoint(params map[string]string, allowHTTP bool) (string, error) {
	mode, clientID := params["response_mode"], params["client_id"]
	endpoint := ""
	present := false
	if responseModes[mode] != presentation.ChannelRedirect {
		return "", fmt.Errorf("%w: %w: oid4vp: response_mode %q", presentation.ErrRefused, errors.ErrUnsupported, mode)
	}
	if _, ok := params["redirect_uri"]; ok {
		return "", fmt.Errorf("%w: oid4vp: redirect_uri with %s", presentation.ErrMalformed, mode)
	}
	endpoint, present = params["response_uri"]
	if !present {
		endpoint, _ = strings.CutPrefix(clientID, "redirect_uri:")
	}
	if err := validateEndpoint(endpoint, allowHTTP); err != nil {
		return "", err
	}
	return endpoint, nil
}

func validateEndpoint(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: oid4vp: endpoint: %w", presentation.ErrMalformed, err)
	}
	if u.Host == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && !(allowHTTP && u.Scheme == "http")) {
		return fmt.Errorf("%w: oid4vp: endpoint requires an absolute HTTPS URL: %q", presentation.ErrMalformed, raw)
	}
	return nil
}
