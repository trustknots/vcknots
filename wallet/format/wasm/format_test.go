package wasm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	json "encoding/json/v2"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/formattest"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
)

func plugin(t testing.TB, binary []byte) *Format {
	t.Helper()
	f, err := New(t.Context(), binary, "xtest", Options{Timeout: DefaultTimeout})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return f
}

func pluginBinary(t testing.TB) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/plugin.wasm")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type countingStore struct {
	key.Store
	calls atomic.Int64
}

type refusingStore struct {
	key.Store
	err error
}

func (s refusingStore) sign(context.Context, []byte) ([]byte, error) {
	return nil, s.err
}

func (s *countingStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	s.calls.Add(1)
	return s.Store.Sign(ctx, id, alg, message)
}

func fixture(t testing.TB) formattest.Fixture {
	t.Helper()
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, 32))
	public := func(private ed25519.PrivateKey) key.PublicKey {
		t.Helper()
		k, ok := private.Public().(ed25519.PublicKey)
		if !ok {
			t.Fatal("Ed25519 private key did not supply an Ed25519 public key")
		}
		value, err := key.ParsePublicKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(k) + `"}`))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	right := public(private)
	wrong := public(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{18}, 32)))
	signature := ed25519.Sign(private, []byte("Alice"))
	doc := map[string]any{"name": "Alice", "proof": base64.StdEncoding.EncodeToString(signature)}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	signature[ed25519.SignatureSize-1] ^= 0x80
	doc["proof"] = base64.StdEncoding.EncodeToString(signature)
	invalidProofRaw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	store := &countingStore{Store: &soft.Store{}}
	refs, err := store.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	return formattest.Fixture{
		VerificationTime: credential.VerificationTime{Now: time.Unix(0, 0)},
		Raw:              raw, InvalidProofRaw: invalidProofRaw,
		Keys:      []credential.ResolvedKeys{{KeyResolution: credential.KeyResolutionDID, Identity: credential.KeyIdentity{Kind: credential.KeyIdentityKindDID, Value: "did:example:issuer"}, Root: "test-root", Candidates: []key.PublicKey{wrong, right}}},
		WrongKeys: []credential.ResolvedKeys{{KeyResolution: credential.KeyResolutionDID, Identity: credential.KeyIdentity{Kind: credential.KeyIdentityKindDID, Value: "did:example:issuer"}, Root: "test-root", Candidates: []key.PublicKey{wrong}}}, Store: store,
		PortCalls:  func() int { return int(store.calls.Load()) },
		TokenInput: presentation.TokenInput{Now: time.Unix(10, 0).UTC(), Raw: raw, Holder: &refs[0], Disclose: []credential.ClaimPath{{"name"}}, Audience: "https://verifier.example", Nonce: "test-nonce"},
		Disclosed: func(token []byte) ([]credential.ClaimPath, error) {
			var value map[string]any
			if err := json.Unmarshal(token, &value); err != nil {
				return nil, err
			}
			if value["name"] != "Alice" {
				return nil, errors.New("token lost disclosed name")
			}
			return []credential.ClaimPath{{"name"}}, nil
		},
	}
}

func TestFormat(t *testing.T) { formattest.TestFormat(t, plugin(t, pluginBinary(t)), fixture(t)) }

func TestPluginWithImportsRefused(t *testing.T) {
	for _, mode := range []string{"import_function", "import_memory", "import_table", "import_global"} {
		t.Run(mode, func(t *testing.T) {
			f, err := New(t.Context(), moduleBytes(mode), "xtest", Options{Timeout: DefaultTimeout})
			if f != nil || !errors.Is(err, wallet.ErrConfig) || !strings.Contains(err.Error(), "imports are forbidden") {
				t.Fatalf("New = %v, %v", f, err)
			}
		})
	}
}

func TestPluginABIVersionRefused(t *testing.T) {
	for _, mode := range []string{"version2", "version_outside"} {
		f, err := New(t.Context(), moduleBytes(mode), "xtest", Options{Timeout: DefaultTimeout})
		if f != nil || !errors.Is(err, wallet.ErrConfig) || !strings.Contains(err.Error(), "plugin ABI version") {
			t.Fatalf("%s: New = %v, %v", mode, f, err)
		}
	}
}

func TestPluginTrapContained(t *testing.T) {
	f := plugin(t, moduleBytes("trap"))
	if _, err := f.Parse(t.Context(), []byte("x")); err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("Parse trap = %v", err)
	}
	good := plugin(t, pluginBinary(t))
	if _, err := good.Parse(t.Context(), fixture(t).Raw); err != nil {
		t.Fatalf("host after trap: %v", err)
	}
}

func TestLoopingPluginInterrupted(t *testing.T) {
	f := plugin(t, moduleBytes("loop"))
	// A real deadline must interrupt guest machine code, which a fake clock cannot drive.
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := f.Parse(ctx, []byte("x")); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("loop = %v, want deadline cause", err)
		}
	case <-time.After(1200 * time.Millisecond):
		t.Fatal("plugin loop outlived its context and 1 second slack")
	}
}

func TestPluginMemoryLimit(t *testing.T) {
	t.Run("initial", func(t *testing.T) {
		f, err := New(t.Context(), moduleBytes("memory_min"), "xtest", Options{Timeout: DefaultTimeout})
		if f != nil || !errors.Is(err, wallet.ErrConfig) || !strings.Contains(err.Error(), "memory") {
			t.Fatalf("New = %v, %v", f, err)
		}
	})
	t.Run("grow", func(t *testing.T) {
		f := plugin(t, moduleBytes("memory_grow"))
		if _, err := f.Parse(t.Context(), []byte("x")); !errors.Is(err, credential.ErrRefused) {
			t.Fatalf("growth beyond 16 MiB = %v, want refused growth", err)
		}
	})
}

func TestPluginBoundaryRefusals(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{"oversized", "response exceeds"}, {"outside", "outside memory"}, {"invalid_json", "decode parse"}, {"alloc_trap", "allocate parse"}, {"free_trap", "free parse"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f := plugin(t, moduleBytes(tc.mode))
			if _, err := f.Parse(t.Context(), []byte("x")); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse = %v, want %s", err, tc.want)
			}
		})
	}
	t.Run("signature", func(t *testing.T) {
		f, err := New(t.Context(), moduleBytes("signature"), "xtest", Options{Timeout: DefaultTimeout})
		if f != nil || !errors.Is(err, wallet.ErrConfig) || !strings.Contains(err.Error(), "parse") {
			t.Fatalf("New = %v, %v", f, err)
		}
	})
	t.Run("document", func(t *testing.T) {
		f := plugin(t, pluginBinary(t))
		if _, err := f.Parse(t.Context(), make([]byte, documentLimit)); err == nil || !strings.Contains(err.Error(), "request exceeds") {
			t.Fatalf("Parse large input = %v", err)
		}
	})
}

func TestPluginSigningStaysInHost(t *testing.T) {
	f := plugin(t, pluginBinary(t))
	fixture := fixture(t)
	presented, err := f.CreatePresentation(t.Context(), fixture.TokenInput, fixture.TokenInput.Holder.Signer(fixture.Store))
	if err != nil {
		t.Fatal(err)
	}
	var token map[string]any
	if err := json.Unmarshal(presented.Token, &token); err != nil {
		t.Fatal(err)
	}
	encoded, ok := token["signature"].(string)
	if !ok {
		t.Fatalf("signature = %T, want string", token["signature"])
	}
	signature, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	delete(token, "signature")
	message, err := json.Marshal(token, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	var jwk struct {
		X string `json:"x"`
	}
	if err := json.Unmarshal(fixture.TokenInput.Holder.Public.JWK(), &jwk); err != nil {
		t.Fatal(err)
	}
	public, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(public, message, signature) {
		t.Fatal("presentation is not signed by the Go holder")
	}
}

func TestPluginSigningRefusals(t *testing.T) {
	fixture := fixture(t)
	f := plugin(t, pluginBinary(t))
	cause := errors.New("host signer cancelled")
	if _, err := f.CreatePresentation(t.Context(), fixture.TokenInput, (refusingStore{err: cause}).sign); !errors.Is(err, cause) {
		t.Fatalf("CreatePresentation lost Store cause: %v", err)
	}
	if _, err := f.CreatePresentation(t.Context(), fixture.TokenInput, nil); err == nil {
		t.Fatal("CreatePresentation accepted a nil holder store")
	}
	f = plugin(t, moduleBytes("algorithm"))
	before := fixture.PortCalls()
	if _, err := f.CreatePresentation(t.Context(), fixture.TokenInput, fixture.TokenInput.Holder.Signer(fixture.Store)); err == nil || !strings.Contains(err.Error(), "algorithm") {
		t.Fatalf("CreatePresentation accepted a different signing algorithm: %v", err)
	}
	if fixture.PortCalls() != before {
		t.Fatal("mismatched algorithm reached the holder Store")
	}
}

func TestPluginConcurrentCalls(t *testing.T) {
	f := plugin(t, pluginBinary(t))
	raw := fixture(t).Raw
	for range 8 {
		t.Run("parse", func(t *testing.T) {
			t.Parallel()
			if _, err := f.Parse(t.Context(), raw); err != nil {
				t.Error(err)
			}
		})
	}
}

func BenchmarkWasmParse(b *testing.B) {
	f := plugin(b, pluginBinary(b))
	raw := fixture(b).Raw
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := f.Parse(b.Context(), raw); err != nil {
			b.Fatal(err)
		}
	}
}

func moduleBytes(mode string) []byte {
	uleb := func(v uint64) []byte { return binary.AppendUvarint(nil, v) }
	sleb := func(v int64) []byte {
		var out []byte
		for {
			next := byte(v & 127)
			v >>= 7
			last := v == 0 && next&64 == 0 || v == -1 && next&64 != 0
			if !last {
				next |= 128
			}
			out = append(out, next)
			if last {
				return out
			}
		}
	}
	text := func(s string) []byte { return append(uleb(uint64(len(s))), []byte(s)...) }
	code := []byte{0, 97, 115, 109, 1, 0, 0, 0}
	section := func(id byte, value []byte) {
		code = append(code, id)
		code = append(code, uleb(uint64(len(value)))...)
		code = append(code, value...)
	}
	section(1, []byte{4, 0x60, 0, 1, 0x7e, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 0, 0x60, 2, 0x7f, 0x7f, 1, 0x7e})
	offset := byte(0)
	if strings.HasPrefix(mode, "import_") {
		entry := append([]byte{1}, text("host_module")...)
		entry = append(entry, text("resource")...)
		switch mode {
		case "import_function":
			entry = append(entry, 0, 0)
			offset = 1
		case "import_memory":
			entry = append(entry, 2, 0, 1)
		case "import_table":
			entry = append(entry, 1, 0x70, 0, 1)
		case "import_global":
			entry = append(entry, 3, 0x7f, 0)
		}
		section(2, entry)
	}
	section(3, []byte{7, 0, 1, 2, 3, 3, 3, 3})
	if strings.HasPrefix(mode, "table_") {
		switch mode {
		case "table_unbounded":
			section(4, []byte{1, 0x70, 0, 0})
		case "table_max":
			section(4, append([]byte{1, 0x70, 1, 0}, uleb(tableElementLimit+1)...))
		case "table_min":
			limits := append(uleb(tableElementLimit+1), uleb(tableElementLimit+1)...)
			section(4, append([]byte{1, 0x70, 1}, limits...))
		case "table_multiple":
			section(4, []byte{2, 0x70, 1, 0, 1, 0x70, 1, 0, 1})
		case "table_bounded":
			section(4, append([]byte{1, 0x70, 1, 0}, uleb(tableElementLimit)...))
		}
	}
	if mode != "import_memory" {
		minimum := uint64(1)
		if mode == "memory_min" {
			minimum = 257
		}
		section(5, append([]byte{1, 0}, uleb(minimum)...))
	}
	exports := []byte{8}
	for i, name := range []string{"abi_version", "alloc", "free", "parse", "verify", "create_presentation_signing_input", "finish_presentation"} {
		index := byte(i) + offset
		if mode == "signature" && name == "parse" {
			index = offset
		}
		exports = append(exports, text(name)...)
		exports = append(exports, 0, index)
	}
	exports = append(exports, text("memory")...)
	exports = append(exports, 2, 0)
	section(7, exports)
	version := "1.0.0"
	if mode == "version2" {
		version = "2.0.0"
	}
	alloc := append([]byte{0x41}, sleb(1024)...)
	if mode == "alloc_trap" {
		alloc = []byte{0, 0x41, 0}
	}
	free := []byte{}
	if mode == "free_trap" {
		free = []byte{0}
	}
	operation := []byte{0x42, 0}
	switch mode {
	case "trap":
		operation = []byte{0, 0x42, 0}
	case "loop":
		operation = []byte{0x03, 0x40, 0x0c, 0, 0x0b, 0x42, 0}
	case "memory_grow":
		operation = append([]byte{0x41}, sleb(256)...)
		operation = append(operation, 0x40, 0, 0x41, 0x7f, 0x47, 0x04, 0x40, 0, 0x0b, 0x42, 0)
	case "oversized":
		operation = append([]byte{0x42}, sleb(documentLimit+1)...)
	case "outside":
		operation = append([]byte{0x42}, sleb(int64(uint64(65530)<<32|32))...)
	case "invalid_json", "free_trap":
		operation = append([]byte{0x42}, sleb(1)...)
	case "algorithm":
		operation = append([]byte{0x42}, sleb(int64(len(`{"state":{},"message":"bXNn","algorithm":"ES256"}`)))...)
	case "wrong_id":
		operation = append([]byte{0x42}, sleb(int64(len(`{"format":"other","key_locators":[{}]}`)))...)
	case "table_bounded":
		operation = append([]byte{0xd0, 0x70, 0x41}, sleb(tableElementLimit+1)...)
		operation = append(operation, 0xfc, 0x0f, 0, 0x41, 0x7f, 0x47, 0x04, 0x40, 0, 0x0b, 0x42, 0)
	}
	versionPointer := uint64(8192)
	if mode == "version_outside" {
		versionPointer = 65535
	}
	versionResult := append([]byte{0x42}, sleb(int64(versionPointer<<32|uint64(len(version))))...)
	bodies := [][]byte{versionResult, alloc, free, operation, operation, operation, operation}
	payload := []byte{7}
	for _, body := range bodies {
		body = append(append([]byte{0}, body...), 0x0b)
		payload = append(payload, uleb(uint64(len(body)))...)
		payload = append(payload, body...)
	}
	section(10, payload)
	data := append([]byte{1, 0, 0x41}, sleb(8192)...)
	data = append(data, 0x0b, byte(len(version)))
	data = append(data, version...)
	if mode == "algorithm" || mode == "wrong_id" {
		data[0] = 2
		document := []byte(`{"state":{},"message":"bXNn","algorithm":"ES256"}`)
		if mode == "wrong_id" {
			document = []byte(`{"format":"other","key_locators":[{}]}`)
		}
		data = append(data, 0, 0x41, 0, 0x0b)
		data = append(data, uleb(uint64(len(document)))...)
		data = append(data, document...)
	}
	section(11, data)
	return code
}

func TestPluginTableLimit(t *testing.T) {
	for _, mode := range []string{"table_unbounded", "table_max", "table_min", "table_multiple"} {
		t.Run(mode, func(t *testing.T) {
			f, err := New(t.Context(), moduleBytes(mode), "xtest", Options{Timeout: DefaultTimeout})
			if f != nil {
				if err := f.Close(context.Background()); err != nil {
					t.Error(err)
				}
			}
			if f != nil || !errors.Is(err, wallet.ErrConfig) || !strings.Contains(err.Error(), "table") {
				t.Fatalf("New = %v, %v", f, err)
			}
		})
	}
	f := plugin(t, moduleBytes("table_bounded"))
	if _, err := f.Parse(t.Context(), []byte("x")); !errors.Is(err, credential.ErrRefused) {
		t.Fatalf("table growth beyond explicit maximum = %v", err)
	}
}

func TestPluginWithoutDeadlineInterrupted(t *testing.T) {
	f, err := New(t.Context(), moduleBytes("loop"), "xtest", Options{Timeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	done := make(chan error, 1)
	// A real timer must interrupt guest code without a caller deadline.
	go func() { _, err := f.Parse(context.Background(), []byte("x")); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Parse without deadline = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("plugin ignored the configured timeout without a caller deadline")
	}
}

func TestPluginFormatIDRefused(t *testing.T) {
	f := plugin(t, moduleBytes("wrong_id"))
	if _, err := f.Parse(t.Context(), []byte("x")); err == nil || !strings.Contains(err.Error(), "returned format") {
		t.Fatalf("Parse with another format ID = %v", err)
	}
}

func TestPluginOptionsRefused(t *testing.T) {
	for _, timeout := range []time.Duration{0, -time.Second} {
		if _, err := New(t.Context(), moduleBytes("trap"), "xtest", Options{Timeout: timeout}); !errors.Is(err, wallet.ErrConfig) || !strings.Contains(err.Error(), "positive timeout") {
			t.Fatalf("New with timeout %v = %v", timeout, err)
		}
	}
}

func TestPluginModuleRefused(t *testing.T) {
	for _, raw := range [][]byte{nil, {0, 97, 115, 109, 1, 0, 0, 0, 4, 10}, {0, 97, 115, 109, 1, 0, 0, 0, 4, 1, 1}} {
		if _, err := New(t.Context(), raw, "xtest", Options{Timeout: DefaultTimeout}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("New malformed module = %v", err)
		}
	}
}
