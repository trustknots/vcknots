package trust_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/trust"
)

type rootsFunc func(context.Context, trust.Purpose) ([]trust.Root, error)

func (f rootsFunc) Roots(ctx context.Context, purpose trust.Purpose) ([]trust.Root, error) {
	return f(ctx, purpose)
}

func TestLoadRootsSourceErrors(t *testing.T) {
	offline := errors.New("roots source offline")
	available := errors.Join(porterr.ErrUnavailable, offline)
	config := errors.Join(errconfig.ErrConfig, errors.New("roots source misconfigured"))
	for _, tc := range []struct {
		name        string
		cause, want error
	}{
		{"empty answer", nil, errconfig.ErrConfig},
		{"offline", offline, porterr.ErrUnavailable},
		{"already unavailable", available, porterr.ErrUnavailable},
		{"cancelled", context.Canceled, porterr.ErrUnavailable},
		{"configuration", config, errconfig.ErrConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			source := rootsFunc(func(got context.Context, purpose trust.Purpose) ([]trust.Root, error) {
				if got != ctx || purpose != trust.PurposeStatusLists {
					t.Fatal("source received another context or purpose")
				}
				return nil, tc.cause
			})
			_, err := trust.LoadRoots(ctx, source, trust.PurposeStatusLists)
			if !errors.Is(err, tc.want) || tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatalf("LoadRoots = %v; want %v with cause %v", err, tc.want, tc.cause)
			}
			if !strings.Contains(err.Error(), "status lists") {
				t.Fatalf("LoadRoots omitted purpose name: %v", err)
			}
			other := errconfig.ErrConfig
			if errors.Is(tc.want, errconfig.ErrConfig) {
				other = porterr.ErrUnavailable
			}
			if errors.Is(tc.cause, available) && strings.Count(err.Error(), porterr.ErrUnavailable.Error()) != 1 {
				t.Fatalf("LoadRoots classified unavailable twice: %v", err)
			}
			if errors.Is(err, other) {
				t.Fatalf("LoadRoots = %v; also matches %v", err, other)
			}
		})
	}
	if _, err := trust.LoadRoots(t.Context(), nil, trust.PurposeIssuerKeys); !errors.Is(err, errconfig.ErrConfig) {
		t.Fatalf("nil source = %v", err)
	}
}
