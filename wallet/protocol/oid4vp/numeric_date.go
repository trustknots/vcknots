package oid4vp

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/numericdate"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// VerifyNumericDate verifies a claim using the receive's time and skew.
func VerifyNumericDate(raw jsontext.Value, claim string, verification credential.VerificationTime) error {
	if err := verification.Validate(); err != nil {
		return err
	}
	date, err := numericdate.Parse(raw)
	if err == nil {
		err = numericdate.Verify(date, claim, verification.Now, verification.ClockSkew)
	}
	if err == nil {
		return nil
	}
	if errors.Is(err, numericdate.ErrMalformed) {
		return fmt.Errorf("%w: %s must be a NumericDate: %w", presentation.ErrMalformed, claim, err)
	}
	if errors.Is(err, numericdate.ErrValidity) {
		return fmt.Errorf("%w: %w", presentation.ErrUnauthenticated, err)
	}
	return err
}
