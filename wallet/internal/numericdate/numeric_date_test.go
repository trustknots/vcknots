package numericdate

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"pgregory.net/rapid"
)

func TestNumericDateIgnoresFormattingZeros(t *testing.T) {
	zeros := strings.Repeat("0", 128)
	for _, test := range []struct{ raw, want string }{
		{"1800000000.2" + zeros, "1800000000.2"},
		{"18000000002e-" + zeros + "1", "1800000000.2"},
		{"-0.000e1025", "0"},
	} {
		got, err := Parse(jsontext.Value(test.raw))
		want, ok := new(big.Rat).SetString(test.want)
		if err != nil || !ok || got.Cmp(want) != 0 {
			t.Fatalf("Parse(%s) = %v, %v; want %s", test.raw, got, err, test.want)
		}
	}
}

func TestCeilingPreservesValidityProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		seconds := rapid.Int64Range(0, 30_000_000_000).Draw(t, "seconds")
		nanos := rapid.IntRange(0, 999_999_999).Draw(t, "nanoseconds")
		tenth := rapid.IntRange(0, 9).Draw(t, "tenth of a nanosecond")
		sign := ""
		if rapid.Bool().Draw(t, "negative") {
			sign = "-"
		}
		raw := jsontext.Value(fmt.Sprintf("%s%d.%09d%d", sign, seconds, nanos, tenth))
		value, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		bound, exact, err := Ceiling(value)
		if err != nil || exact != (tenth == 0) {
			t.Fatalf("NumericDate %s: at=%v, exact=%t, err=%v", raw, bound, exact, err)
		}
		skew := time.Duration(rapid.IntRange(0, 500).Draw(t, "skew")) * time.Nanosecond
		probe := bound.Add(time.Duration(rapid.IntRange(-2, 2).Draw(t, "distance")) * time.Nanosecond)
		if got, want := !probe.Before(bound), Verify(value, "nbf", probe.Add(-skew), skew) == nil; got != want {
			t.Fatalf("not-before for %s at %s: rounded=%t exact=%t", raw, probe, got, want)
		}
		if got, want := probe.Before(bound), Verify(value, "exp", probe.Add(skew), skew) == nil; got != want {
			t.Fatalf("expiry for %s at %s: rounded=%t exact=%t", raw, probe, got, want)
		}
	})
}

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
