package contract_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/presentation"
)

func TestRefusalCodes(t *testing.T) {
	for _, tt := range []struct {
		kind error
		code string
	}{
		{presentation.ErrMalformed, "presentation_malformed"},
		{presentation.ErrInvalidTransaction, "presentation_invalid_transaction_data"},
		{presentation.ErrUnauthenticated, "unauthenticated"},
		{presentation.ErrPrefix, "prefix"},
	} {
		t.Run(tt.code, func(t *testing.T) {
			err := fmt.Errorf("operation: %w: %w", tt.kind, wallet.ErrUnavailable)
			want := []string{"presentation_refused", tt.code, "unavailable"}
			if got := abi.NewError(err).Codes; !slices.Equal(got, want) {
				t.Fatalf("Codes = %v, want %v", got, want)
			}
		})
	}
}
