package clockskew_test

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/clockskew"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		skew time.Duration
		want error
	}{
		{math.MinInt64, errconfig.ErrConfig},
		{-time.Nanosecond, errconfig.ErrConfig},
		{0, nil},
		{time.Nanosecond, nil},
		{math.MaxInt64, nil},
	} {
		t.Run(tc.skew.String(), func(t *testing.T) {
			if err := clockskew.Validate(tc.skew); !errors.Is(err, tc.want) {
				t.Fatalf("Validate(%s) = %v; want %v", tc.skew, err, tc.want)
			}
		})
	}
}
