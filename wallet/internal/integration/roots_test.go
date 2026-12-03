package integration_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
)

type rootsFunc func(context.Context, credential.TrustPurpose) ([]credential.RootOfTrust, error)

func (f rootsFunc) Roots(ctx context.Context, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	return f(ctx, purpose)
}

func TestLoadRootsSourceErrors(t *testing.T) {
	offline := errors.New("roots source offline")
	available := errors.Join(wallet.ErrUnavailable, offline)
	config := errors.Join(wallet.ErrConfig, errors.New("roots source misconfigured"))
	for _, tc := range []struct {
		name        string
		cause, want error
	}{
		{"empty answer", nil, wallet.ErrConfig},
		{"offline", offline, wallet.ErrUnavailable},
		{"already unavailable", available, wallet.ErrUnavailable},
		{"cancelled", context.Canceled, wallet.ErrUnavailable},
		{"configuration", config, wallet.ErrConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			source := rootsFunc(func(got context.Context, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error) {
				if got != ctx || purpose != credential.TrustPurposeStatusLists {
					t.Fatal("source received another context or purpose")
				}
				return nil, tc.cause
			})
			_, err := wallet.LoadRoots(ctx, source, credential.TrustPurposeStatusLists)
			if !errors.Is(err, tc.want) || tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatalf("LoadRoots = %v; want %v with cause %v", err, tc.want, tc.cause)
			}
			if !strings.Contains(err.Error(), "status lists") {
				t.Fatalf("LoadRoots omitted purpose name: %v", err)
			}
			other := wallet.ErrConfig
			if errors.Is(tc.want, wallet.ErrConfig) {
				other = wallet.ErrUnavailable
			}
			if errors.Is(tc.cause, available) && strings.Count(err.Error(), wallet.ErrUnavailable.Error()) != 1 {
				t.Fatalf("LoadRoots classified unavailable twice: %v", err)
			}
			if errors.Is(err, other) {
				t.Fatalf("LoadRoots = %v; also matches %v", err, other)
			}
		})
	}
	if _, err := wallet.LoadRoots(t.Context(), nil, credential.TrustPurposeIssuerKeys); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("nil source = %v", err)
	}
}
