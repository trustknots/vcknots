package numericdate

import (
	"encoding/json/jsontext"
	"errors"
	"math/big"
	"testing"
)

func FuzzNumericDate(f *testing.F) {
	for _, raw := range []string{"0", "-0.125", "1767323045.000000001", "1e1024", "1e1025", "1/2", "null", "01", ""} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		date, err := Parse(jsontext.Value(raw))
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("unclassified NumericDate error: %v", err)
			}
			return
		}
		want, ok := new(big.Rat).SetString(raw)
		if !ok || !jsontext.Value(raw).IsValid() || date.Cmp(want) != 0 {
			t.Fatal("accepted NumericDate lost precision or JSON syntax")
		}
	})
}
