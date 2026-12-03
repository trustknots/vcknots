package oid4vci

import (
	"context"
	"fmt"
)

func (f *Flow) requestNonce(ctx context.Context) (string, error) {
	if f.metadata.NonceEndpoint == "" {
		return "", nil
	}
	resp, err := f.post(ctx, f.metadata.NonceEndpoint, "application/json", nil, unauthenticatedRequest)
	if err != nil {
		return "", err
	}
	var nonce struct {
		Value string `json:"c_nonce"`
	}
	if err := decodeResponse(resp, &nonce); err != nil {
		return "", err
	}
	if nonce.Value == "" {
		return "", fmt.Errorf("%w: empty c_nonce", ErrMalformed)
	}
	return nonce.Value, nil
}
