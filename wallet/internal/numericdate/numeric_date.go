package numericdate

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/clockskew"
)

var (
	// ErrMalformed reports a value that cannot be parsed as a NumericDate.
	ErrMalformed = errors.New("malformed NumericDate")
	// ErrValidity reports a NumericDate outside its permitted time boundary.
	ErrValidity = errors.New("outside NumericDate validity")
)

// Verify verifies an exp, nbf or iat claim at now with nonnegative clock skew.
// Expiry is exclusive; nbf and iat are inclusive, including fractional seconds.
func Verify(date *big.Rat, claim string, now time.Time, skew time.Duration) error {
	if err := clockskew.Validate(skew); err != nil {
		return err
	}
	if claim != "exp" && claim != "nbf" && claim != "iat" {
		return fmt.Errorf("unsupported NumericDate claim %q", claim)
	}
	bound := now.Add(skew)
	if claim == "exp" {
		bound = now.Add(-skew)
	}
	instant := new(big.Rat).Add(new(big.Rat).SetInt64(bound.Unix()), big.NewRat(int64(bound.Nanosecond()), int64(time.Second)))
	if claim == "exp" && instant.Cmp(date) >= 0 || claim != "exp" && instant.Cmp(date) < 0 {
		return fmt.Errorf("%w: outside %s validity", ErrValidity, claim)
	}
	return nil
}

// Parse parses a JSON NumericDate without losing fractional seconds.
func Parse(raw jsontext.Value) (*big.Rat, error) {
	if raw.Kind() != '0' || !raw.IsValid() {
		return nil, ErrMalformed
	}
	date, err := parseNumericDate(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return date, nil
}

func parseNumericDate(text string) (*big.Rat, error) {
	if len(text) == 0 || len(text) > 128 || (text[0] != '-' && (text[0] < '0' || text[0] > '9')) {
		return nil, fmt.Errorf("invalid NumericDate %q", text)
	}
	if i := strings.IndexAny(text, "eE"); i >= 0 {
		exponent, err := strconv.Atoi(text[i+1:])
		if err != nil {
			return nil, fmt.Errorf("NumericDate exponent: %w", err)
		}
		if exponent < -1024 || exponent > 1024 {
			return nil, fmt.Errorf("NumericDate exponent exceeds supported range")
		}
	}
	date, ok := new(big.Rat).SetString(text)
	if !ok {
		return nil, fmt.Errorf("invalid NumericDate %q", text)
	}
	return date, nil
}
