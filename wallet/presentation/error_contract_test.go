package presentation_test

import (
	"errors"
	"strings"
	"testing"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/presentation"
)

var errArgument = errors.New("test: argument fault")

func TestRefusalKinds(t *testing.T) {
	tests := []struct {
		name string
		edit func(*presentation.Request)
		kind error
	}{
		{"malformed", func(r *presentation.Request) { r.Nonce = "" }, presentation.ErrMalformed},
		{"transaction", func(r *presentation.Request) { r.TransactionData = []presentation.TransactionData{{}} }, presentation.ErrInvalidTransaction},
		{"unauthenticated", func(r *presentation.Request) { r.Verifier.Authentications = nil }, presentation.ErrUnauthenticated},
		{"prefix", func(r *presentation.Request) { r.Verifier.Authentications[0].Prefix = presentation.PrefixOrigin }, presentation.ErrPrefix},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := redirectRequest(query(pidQuery()))
			tt.edit(&req)
			_, err := presentation.NewSession(sessionID, req, policy, nil, nil)
			if !errors.Is(err, presentation.ErrRefused) || !errors.Is(err, tt.kind) {
				t.Fatalf("NewSession error = %v, want ErrRefused and %v", err, tt.kind)
			}
			if !errors.Is(tt.kind, presentation.ErrRefused) {
				t.Errorf("%v does not match ErrRefused", tt.kind)
			}
			if count := strings.Count(err.Error(), "presentation:"); count != 1 {
				t.Errorf("error = %q, want presentation package once, got %d", err, count)
			}
			for _, other := range tests {
				if !errors.Is(other.kind, tt.kind) && errors.Is(err, other.kind) {
					t.Errorf("error = %v also matches %v", err, other.kind)
				}
			}
		})
	}
}

func assertError(t *testing.T, err, want error) {
	t.Helper()
	if errors.Is(want, errArgument) {
		if err == nil {
			t.Fatal("argument fault succeeded")
		}
		for _, s := range []error{wallet.ErrConfig, presentation.ErrRefused, presentation.ErrMalformed, presentation.ErrUnauthenticated, presentation.ErrPrefix, presentation.ErrState, presentation.ErrStale, presentation.ErrNotDisclosable, presentation.ErrUnsatisfied} {
			if errors.Is(err, s) {
				t.Fatalf("argument fault %v matches %v", err, s)
			}
		}
		return
	}
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
	if errors.Is(want, wallet.ErrConfig) {
		for _, expected := range []error{presentation.ErrRefused, presentation.ErrMalformed, presentation.ErrUnauthenticated, presentation.ErrPrefix, presentation.ErrState, presentation.ErrStale, presentation.ErrNotDisclosable, presentation.ErrUnsatisfied} {
			if errors.Is(err, expected) {
				t.Fatalf("configuration matches expected sentinel %v: %v", expected, err)
			}
		}
	}
	if !errors.Is(want, wallet.ErrConfig) && errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("refusal matches ErrConfig: %v", err)
	}
}
