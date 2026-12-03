package wasm

import (
	"bytes"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
)

func FuzzWasmFormat(f *testing.F) {
	format := plugin(f, pluginBinary(f))
	f.Add(fixture(f).Raw)
	f.Add([]byte(`{"name":null}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		parsed, err := format.Parse(t.Context(), raw)
		if err != nil {
			return
		}
		if !bytes.Equal(parsed.Raw(), raw) || parsed.Format != "xtest" {
			t.Fatal("plugin parse lost raw bytes or format")
		}
		if _, err := credential.NewParsedCredential(raw, parsed); err != nil {
			t.Fatalf("plugin returned invalid parsed credential: %v", err)
		}
	})
}
