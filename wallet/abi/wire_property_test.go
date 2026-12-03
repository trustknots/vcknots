package abi_test

import (
	"bytes"
	"math"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"pgregory.net/rapid"
)

func TestGrantUpdateWireProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		input := wallet.GrantUpdate{
			ID:             rapid.StringMatching("[a-z]{1,24}").Draw(t, "grant ID"),
			Expect:         rapid.Uint64Range(1<<53, math.MaxUint64).Draw(t, "version"),
			ExpectDatasets: []credential.DatasetID{"dataset"},
			Value:          rapid.SliceOfN(rapid.Byte(), 1, 64).Draw(t, "opaque value"),
		}
		encoded, err := abi.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		var decoded wallet.GrantUpdate
		if err := abi.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.ID != input.ID || decoded.Expect != input.Expect ||
			!slices.Equal(decoded.ExpectDatasets, input.ExpectDatasets) || !bytes.Equal(decoded.Value, input.Value) {
			t.Fatalf("wire round trip changed grant %q at version %d", input.ID, input.Expect)
		}
	})
}
