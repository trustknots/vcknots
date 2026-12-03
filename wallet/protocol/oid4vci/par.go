package oid4vci

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"time"
)

func (f *Flow) pushAuthorization(ctx context.Context, form url.Values) (string, error) {
	if err := f.client.verifyURL(f.authorization.PAREndpoint, false); err != nil {
		return "", err
	}
	if err := f.requestAttestationChallenge(ctx); err != nil {
		return "", err
	}
	resp, err := f.post(ctx, f.authorization.PAREndpoint, "application/x-www-form-urlencoded", []byte(form.Encode()), pushedAuthorization)
	if err != nil {
		if errors.Is(err, ErrRefused) {
			return "", f.refuse(ctx, err)
		}
		return "", err
	}
	var pushed struct {
		RequestURI string `json:"request_uri"`
		ExpiresIn  int64  `json:"expires_in"`
	}
	if err := decodeResponse(resp, &pushed); err != nil {
		return "", err
	}
	u, err := url.Parse(pushed.RequestURI)
	if err != nil {
		return "", fmt.Errorf("%w: PAR request URI: %w", ErrMalformed, err)
	}
	if resp.StatusCode != http.StatusCreated || !u.IsAbs() || pushed.ExpiresIn <= 0 || pushed.ExpiresIn > math.MaxInt64/int64(time.Second) {
		return "", fmt.Errorf("%w: invalid PAR response", ErrMalformed)
	}
	return pushed.RequestURI, nil
}
