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

// Ceiling returns the first representable instant at or after the NumericDate.
// Both inclusive not-before and exclusive expiry comparisons keep their meaning
// at every time.Time instant. exact reports whether the NumericDate needed rounding.
func Ceiling(date *big.Rat) (at time.Time, exact bool, err error) {
	units := big.NewInt(int64(time.Second))
	nanos := new(big.Rat).Mul(date, new(big.Rat).SetInt(units))
	var rounded, remainder big.Int
	rounded.QuoRem(nanos.Num(), nanos.Denom(), &remainder)
	if remainder.Sign() > 0 {
		rounded.Add(&rounded, big.NewInt(1))
	}
	var seconds, fraction big.Int
	seconds.QuoRem(&rounded, units, &fraction)
	// Leave room for time.Unix to add its internal epoch offset.
	if !seconds.IsInt64() || seconds.Int64() <= -(1<<62) || seconds.Int64() >= 1<<62 {
		return time.Time{}, false, fmt.Errorf("%w: NumericDate exceeds supported time range", ErrMalformed)
	}
	return time.Unix(seconds.Int64(), fraction.Int64()).UTC(), remainder.Sign() == 0, nil
}

func parseNumericDate(text string) (*big.Rat, error) {
	if strings.TrimSpace(text) != text {
		return nil, fmt.Errorf("NumericDate must be a number token")
	}
	mantissa, exponentText := text, "0"
	if i := strings.IndexAny(text, "eE"); i >= 0 {
		mantissa, exponentText = text[:i], text[i+1:]
	}
	exponent, err := strconv.ParseInt(exponentText, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("NumericDate exponent exceeds supported range")
	}
	if strings.Trim(mantissa, "-.0") == "" {
		return new(big.Rat), nil
	}
	// Formatting zeros do not add precision and should not consume the input budget.
	if strings.Contains(mantissa, ".") {
		mantissa = strings.TrimSuffix(strings.TrimRight(mantissa, "0"), ".")
	}
	if exponent < -1024 || exponent > 1024 {
		return nil, fmt.Errorf("NumericDate exponent exceeds supported range")
	}
	if len(mantissa) > 128 {
		return nil, fmt.Errorf("NumericDate precision exceeds supported range")
	}
	date, ok := new(big.Rat).SetString(mantissa + "e" + strconv.FormatInt(exponent, 10))
	if !ok {
		return nil, fmt.Errorf("invalid NumericDate %q", text)
	}
	return date, nil
}
