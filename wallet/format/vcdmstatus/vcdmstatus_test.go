package vcdmstatus_test

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"testing"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/vcdmstatus"
)

const exampleType = "https://status.example/ns#ExampleStatusEntry"

func example() vcdmstatus.Codec {
	return vcdmstatus.Codec{Types: []string{exampleType}, Decode: func(entry map[string]any) (credential.StatusReference, error) {
		list, ok := entry["list"].(string)
		if !ok {
			return credential.StatusReference{}, errors.New("list must be a string")
		}
		index, err := strconv.Atoi(fmt.Sprint(entry["index"]))
		if err != nil {
			return credential.StatusReference{}, err
		}
		return credential.StatusReference{Mechanism: "example-list", URI: list, Index: index}, nil
	}}
}

func bitstring(index int) map[string]any {
	return map[string]any{"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": strconv.Itoa(index), "statusListCredential": "https://issuer.example/status"}
}

func custom(index int) map[string]any {
	return map[string]any{"type": exampleType, "list": "https://status.example/list", "index": strconv.Itoa(index)}
}

func TestNewRegistryRefusesAmbiguousOrIncompleteCodecs(t *testing.T) {
	decode := example().Decode
	for name, codecs := range map[string][]vcdmstatus.Codec{
		"none":            nil,
		"no types":        {{Decode: decode}},
		"empty type":      {{Types: []string{""}, Decode: decode}},
		"no decoder":      {{Types: []string{exampleType}}},
		"shared type":     {example(), {Types: []string{"other", exampleType}, Decode: decode}},
		"bitstring twice": {vcdmstatus.Bitstring(), vcdmstatus.Bitstring()},
	} {
		if _, err := vcdmstatus.NewRegistry(codecs...); err == nil {
			t.Errorf("%s: NewRegistry accepted the codecs", name)
		}
	}
	if _, err := vcdmstatus.NewRegistry(vcdmstatus.Codec{Types: []string{exampleType, exampleType}, Decode: decode}); err != nil {
		t.Errorf("repeated type in one codec: %v", err)
	}
}

func TestRegistryDispatchesByDeclaredType(t *testing.T) {
	registry, err := vcdmstatus.NewRegistry(vcdmstatus.Bitstring(), example())
	if err != nil {
		t.Fatal(err)
	}
	refs, err := registry.Decode([]any{custom(4), bitstring(9), custom(2)})
	if err != nil {
		t.Fatal(err)
	}
	want := []credential.StatusReference{
		{Mechanism: "example-list", URI: "https://status.example/list", Index: 4},
		{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://issuer.example/status", Index: 9, Purpose: "revocation", Size: 1},
		{Mechanism: "example-list", URI: "https://status.example/list", Index: 2},
	}
	if !reflect.DeepEqual(refs, want) {
		t.Fatalf("Decode = %+v; want %+v", refs, want)
	}
	if _, err := (vcdmstatus.Registry{}).Decode(custom(1)); err == nil {
		t.Fatal("zero Registry decoded an unregistered type")
	}
	for name, entry := range map[string]map[string]any{
		"unknown type":          {"type": "OtherStatusEntry", "list": "https://status.example/list", "index": "1"},
		"two codecs":            {"type": []any{exampleType, "BitstringStatusListEntry"}, "list": "https://status.example/list", "index": "1"},
		"no type":               {"list": "https://status.example/list", "index": "1"},
		"invalid reference":     {"type": exampleType, "list": "relative", "index": "1"},
		"codec refusal":         {"type": exampleType, "list": "https://status.example/list", "index": "one"},
		"malformed bitstring":   {"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "-1", "statusListCredential": "https://issuer.example/status"},
		"type guessed by field": {"statusPurpose": "revocation", "statusListIndex": "1", "statusListCredential": "https://issuer.example/status"},
	} {
		if refs, err := registry.Decode([]any{bitstring(1), entry}); err == nil {
			t.Errorf("%s: Decode = %+v; want refusal", name, refs)
		}
	}
	for name, value := range map[string]any{"null": nil, "empty": []any{}, "scalar": "entry", "scalar item": []any{bitstring(1), "entry"}} {
		if refs, err := registry.Decode(value); err == nil {
			t.Errorf("%s: Decode = %+v; want refusal", name, refs)
		}
	}
}

func TestRegistryValidatesBitstringReferencesFromAnyCodec(t *testing.T) {
	registry, err := vcdmstatus.NewRegistry(vcdmstatus.Codec{Types: []string{exampleType}, Decode: func(map[string]any) (credential.StatusReference, error) {
		return credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://issuer.example/status", Purpose: "message", Size: 2}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if refs, err := registry.Decode(custom(1)); err == nil {
		t.Fatalf("Decode = %+v; want a multibit reference without messages refused", refs)
	}
}

func TestRegistryIsImmutableAndCodecsGetPrivateEntries(t *testing.T) {
	codec := example()
	decode := codec.Decode
	codec.Decode = func(entry map[string]any) (credential.StatusReference, error) {
		ref, err := decode(entry)
		entry["list"] = "https://status.example/changed"
		return ref, err
	}
	registry, err := vcdmstatus.NewRegistry(codec)
	if err != nil {
		t.Fatal(err)
	}
	codec.Types[0] = "changed"
	entry := custom(3)
	refs, err := registry.Decode(entry)
	if err != nil || len(refs) != 1 {
		t.Fatalf("Decode after changing the caller's types = %+v, %v", refs, err)
	}
	if entry["list"] != "https://status.example/list" {
		t.Fatalf("codec changed the caller's entry: %v", entry)
	}
}

// TestRegistryProperty decodes generated entry arrays: every supported entry keeps its position, and any
// unsupported entry refuses the whole value. The zero Registry and an explicit Bitstring Registry agree.
func TestRegistryProperty(t *testing.T) {
	registry, err := vcdmstatus.NewRegistry(vcdmstatus.Bitstring(), example())
	if err != nil {
		t.Fatal(err)
	}
	explicit, err := vcdmstatus.NewRegistry(vcdmstatus.Bitstring())
	if err != nil {
		t.Fatal(err)
	}
	rapid.Check(t, func(t *rapid.T) {
		kinds := rapid.SliceOfN(rapid.SampledFrom([]string{"bitstring", "custom", "unknown", "malformed"}), 1, 8).Draw(t, "kinds")
		entries := make([]any, len(kinds))
		var want []credential.StatusReference
		valid, bitstringOnly := true, true
		for i, kind := range kinds {
			index := rapid.IntRange(0, 1<<20).Draw(t, "index")
			switch kind {
			case "bitstring":
				entries[i] = bitstring(index)
				want = append(want, credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://issuer.example/status", Index: index, Purpose: "revocation", Size: 1})
			case "custom":
				entries[i] = custom(index)
				want = append(want, credential.StatusReference{Mechanism: "example-list", URI: "https://status.example/list", Index: index})
				bitstringOnly = false
			case "unknown":
				entry := custom(index)
				entry["type"] = "UnknownStatusEntry"
				entries[i], valid = entry, false
			case "malformed":
				entry := bitstring(index)
				delete(entry, "statusPurpose")
				entries[i], valid = entry, false
			}
		}
		refs, err := registry.Decode(entries)
		if valid != (err == nil) || valid && !reflect.DeepEqual(refs, want) {
			t.Fatalf("Decode(%v) = %+v, %v; want %+v, valid %v", kinds, refs, err, want, valid)
		}
		zeroRefs, zeroErr := (vcdmstatus.Registry{}).Decode(entries)
		explicitRefs, explicitErr := explicit.Decode(entries)
		if !reflect.DeepEqual(zeroRefs, explicitRefs) || (zeroErr == nil) != (explicitErr == nil) || (zeroErr == nil) != (valid && bitstringOnly) {
			t.Fatalf("zero Registry = %+v, %v; explicit Bitstring Registry = %+v, %v", zeroRefs, zeroErr, explicitRefs, explicitErr)
		}
		if zeroErr == nil && !reflect.DeepEqual(zeroRefs, want) {
			t.Fatalf("zero Registry = %+v; want %+v", zeroRefs, want)
		}
	})
}

func TestDecodeEntriesUsesSuppliedTypes(t *testing.T) {
	registry, err := vcdmstatus.NewRegistry(vcdmstatus.Bitstring(), example())
	if err != nil {
		t.Fatal(err)
	}
	entry := custom(5)
	entry["type"] = "BitstringStatusListEntry"
	refs, err := registry.DecodeEntries([]vcdmstatus.Entry{{Types: []string{exampleType}, Value: entry}})
	if err != nil || len(refs) != 1 || refs[0].Mechanism != "example-list" {
		t.Fatalf("DecodeEntries = %+v, %v; want the supplied type to select the codec", refs, err)
	}
	if _, err := registry.DecodeEntries([]vcdmstatus.Entry{{Value: bitstring(1)}}); err == nil {
		t.Fatal("DecodeEntries accepted an entry with no supplied types")
	}
}
