package numericdate

import (
	"encoding/json/jsontext"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

func TestInput(t *testing.T) {
	for _, raw := range []jsontext.Value{nil, []byte(`null`), []byte(`"100"`), []byte(`1/2`), []byte(`1e1025`)} {
		if _, err := Parse(raw); !errors.Is(err, ErrMalformed) {
			t.Fatalf("Verify(%q) = %v; want malformed", raw, err)
		}
	}
	if err := Verify(big.NewRat(100, 1), "exp", time.Unix(0, 0), -time.Nanosecond); !errors.Is(err, errconfig.ErrConfig) {
		t.Fatalf("negative skew = %v; want ErrConfig", err)
	}
	if err := Verify(big.NewRat(100, 1), "other", time.Unix(0, 0), 0); err == nil {
		t.Fatal("unsupported claim accepted")
	}
	if err := Verify(nil, "other", time.Unix(0, 0), -time.Nanosecond); !errors.Is(err, errconfig.ErrConfig) {
		t.Fatalf("negative skew must precede claim processing: %v", err)
	}
	for _, skew := range []time.Duration{0, time.Second} {
		if err := Verify(big.NewRat(100, 1), "exp", time.Unix(0, 0), skew); err != nil {
			t.Fatalf("valid skew %s: %v", skew, err)
		}
	}
}
