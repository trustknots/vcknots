package abi

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func FuzzHostDocument(f *testing.F) {
	names := make([]string, 0, len(documents))
	for name := range documents {
		names = append(names, name)
	}
	slices.Sort(names)
	for index, name := range names {
		raw, err := os.ReadFile(filepath.Join("testdata", name+".json"))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(index), raw)
	}
	f.Fuzz(func(t *testing.T, index uint8, raw []byte) {
		prototype := documents[names[int(index)%len(names)]]
		value := reflect.New(reflect.TypeOf(prototype)).Interface()
		if err := Unmarshal(raw, value); err != nil {
			return
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err == nil && object != nil {
			object["fuzz_unknown_member"] = json.RawMessage(`true`)
			extended, err := json.Marshal(object)
			if err != nil {
				t.Fatal(err)
			}
			if err := Unmarshal(extended, reflect.New(reflect.TypeOf(prototype)).Interface()); err == nil {
				t.Fatal("unknown host document member accepted")
			}
		}
		encoded, err := Marshal(value)
		if err != nil {
			// Structural decoding permits incomplete values such as an absent PublicKey.
			return
		}
		again := reflect.New(reflect.TypeOf(prototype)).Interface()
		if err := Unmarshal(encoded, again); err != nil {
			t.Fatalf("host document cannot reparse: %v", err)
		}
		second, err := Marshal(again)
		if err != nil || !bytes.Equal(encoded, second) {
			t.Fatalf("host document round trip differs: %v", err)
		}
	})
}
