package abi

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func FuzzOpCall(f *testing.F) {
	paths, err := filepath.Glob(filepath.Join("testdata", "op", "*-request.json"))
	if err != nil || len(paths) == 0 {
		f.Fatalf("op request fixtures: %v", err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(strings.TrimSuffix(filepath.Base(path), "-request.json"), uint64(1), raw)
	}
	f.Add("open", uint64(0), []byte(`{"input":{"ports":{}}}`))
	f.Add("release", uint64(0), []byte(`{"input":null}`))
	f.Add("credentials.unknown", uint64(1), []byte(`{"input":{}}`))
	f.Fuzz(func(t *testing.T, op string, reference uint64, raw []byte) {
		table := NewOpTable(func(string) (HostFunc, error) { return nil, errors.New("no host port is registered") })
		encoded, err := table.Call(t.Context(), reference, op, raw)
		if err != nil {
			t.Fatalf("op failure escaped the response: %v", err)
		}
		var response Response
		if err := Unmarshal(encoded, &response); err != nil {
			t.Fatalf("op response cannot reparse: %v", err)
		}
		if response.Error == nil {
			t.Fatalf("op %q succeeded without a registered repository port", op)
		}
		for _, code := range response.Error.Codes {
			if code == "internal" || !slices.ContainsFunc(ErrorCodes(), func(entry ErrorCode) bool { return entry.Code == code }) {
				t.Fatalf("host input produced unclassified code %q: %s", code, response.Error.Message)
			}
		}
	})
}
