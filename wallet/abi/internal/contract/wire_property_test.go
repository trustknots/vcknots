package contract_test

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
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

func TestClaimNumberWireProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.Uint64Range(1<<53, math.MaxUint64-1).Draw(t, "integer")
		want, neighbor := json.Number(strconv.FormatUint(n, 10)), json.Number(strconv.FormatUint(n+1, 10))
		values := []any{n, n + 1}
		query := presentation.ClaimsQuery{Path: credential.ClaimPath{"serial", 0}, Values: values}
		raw, err := abi.Marshal(query)
		if err != nil {
			t.Fatal(err)
		}
		var decoded presentation.ClaimsQuery
		if err := abi.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(decoded.Values, []any{want, neighbor}) || !decoded.Path.Equal(query.Path) {
			t.Fatalf("query wire values changed: %+v", decoded)
		}
		parsed := credential.ParsedCredential{Format: "external", Claims: credential.Claims{"serial": values}}
		raw, err = abi.Marshal(parsed)
		if err != nil {
			t.Fatal(err)
		}
		var restored credential.ParsedCredential
		if err := abi.Unmarshal(raw, &restored); err != nil {
			t.Fatal(err)
		}
		if claim, ok := restored.Claims["serial"].([]any); !ok || !slices.Equal(claim, []any{want, neighbor}) {
			t.Fatalf("credential wire values changed: %+v", restored.Claims)
		}
	})
}
