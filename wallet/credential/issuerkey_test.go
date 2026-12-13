package credential_test

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
)

func TestPolicyNegativeClockSkew(t *testing.T) {
	if err := (credential.Policy{ClockSkew: -time.Nanosecond}).Validate(); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("Validate = %v, want ErrConfig", err)
	}
}

func TestValidateClockSkew(t *testing.T) {
	for _, tc := range []struct {
		skew time.Duration
		want error
	}{
		{math.MinInt64, wallet.ErrConfig},
		{-time.Nanosecond, wallet.ErrConfig},
		{0, nil},
		{time.Nanosecond, nil},
		{math.MaxInt64, nil},
	} {
		if err := credential.ValidateClockSkew(tc.skew); !errors.Is(err, tc.want) {
			t.Fatalf("ValidateClockSkew(%s) = %v; want %v", tc.skew, err, tc.want)
		}
	}
}

func TestVerificationTimeValidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		time credential.VerificationTime
		want error
	}{
		{"zero", credential.VerificationTime{}, wallet.ErrConfig},
		{"negative skew", credential.VerificationTime{Now: time.Unix(1, 0), ClockSkew: -time.Nanosecond}, wallet.ErrConfig},
		{"zero skew", credential.VerificationTime{Now: time.Unix(1, 0)}, nil},
		{"positive skew", credential.VerificationTime{Now: time.Unix(1, 0), ClockSkew: time.Second}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.time.Validate(); tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("Validate = %v, want %v", err, tc.want)
			}
		})
	}
	err := (credential.VerificationTime{ClockSkew: -time.Nanosecond}).Validate()
	if !errors.Is(err, wallet.ErrConfig) || !strings.Contains(err.Error(), "verification time is required") {
		t.Fatalf("missing instant must precede negative skew: %v", err)
	}
}
