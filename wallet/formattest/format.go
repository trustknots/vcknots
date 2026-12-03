// Package formattest supplies the Format contract kit.
package formattest

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// Fixture supplies the inputs and observations for [TestFormat].
// PresentInput.Raw must match Raw and include a holder that Store can sign for.
type Fixture struct {
	Raw          []byte
	Keys         []credential.IssuerKey
	WrongKeys    []credential.IssuerKey
	PresentInput presentation.PresentInput
	Store        key.Store
	// PortCalls returns the cumulative calls to injected ports so TestFormat can check that Parse makes none.
	PortCalls func() int
	// Disclosed reads the claim paths from the resulting token independently of Present.
	Disclosed func(token []byte) ([]credential.ClaimPath, error)
}

// TestFormat tests deterministic parsing, proof verification, token disclosure and holder signing against fixture.
func TestFormat(t *testing.T, adapter format.Format, fixture Fixture) {
	t.Helper()
	ctx := t.Context()
	if fixture.PortCalls == nil || fixture.Disclosed == nil || len(fixture.Raw) == 0 || fixture.PresentInput.Holder == nil || fixture.Store == nil {
		t.Fatal("fixture must supply raw, port and token inspection, a holder and its store")
	}
	before := fixture.PortCalls()
	parsed, err := adapter.Parse(ctx, fixture.Raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	again, err := adapter.Parse(ctx, fixture.Raw)
	if err != nil || !reflect.DeepEqual(parsed, again) {
		t.Fatalf("Parse is not deterministic: %v", err)
	}
	if calls := fixture.PortCalls() - before; calls != 0 {
		t.Fatalf("Parse made %d port calls", calls)
	}
	if !bytes.Equal(parsed.Raw(), fixture.Raw) || parsed.Format != adapter.ID() {
		t.Fatal("Parse did not preserve Raw or Format ID")
	}
	if _, err := credential.NewParsedCredential(fixture.Raw, parsed); err != nil {
		t.Fatalf("Parse returned invalid fields: %v", err)
	}
	if len(fixture.Keys) != len(parsed.KeyLocators) || len(fixture.WrongKeys) != len(fixture.Keys) {
		t.Fatal("fixture must supply correct and wrong keys for every locator")
	}
	for _, raw := range [][]byte{nil, {0xff, 0x00}} {
		if _, err := adapter.Parse(ctx, raw); !errors.Is(err, credential.ErrRefused) {
			t.Errorf("Parse malformed %x = %v, want ErrRefused", raw, err)
		}
	}
	verification, err := adapter.VerifyProof(ctx, fixture.Raw, fixture.Keys)
	if err != nil || verification.RawDigest != parsed.Digest() {
		t.Fatalf("VerifyProof = %+v, %v, want proof bound to Raw", verification, err)
	}
	if len(verification.Candidates) != len(fixture.Keys) {
		t.Fatalf("VerifyProof selected %d candidates for %d locators", len(verification.Candidates), len(fixture.Keys))
	}
	for i, n := range verification.Candidates {
		if n < 0 || n >= len(fixture.Keys[i].Candidates) {
			t.Fatalf("VerifyProof selected candidate %d for locator %d", n, i)
		}
		keys := slices.Clone(fixture.Keys)
		keys[i].Candidates = append(slices.Clone(fixture.WrongKeys[i].Candidates), keys[i].Candidates...)
		shifted, err := adapter.VerifyProof(ctx, fixture.Raw, keys)
		if err != nil || len(shifted.Candidates) != len(keys) || shifted.Candidates[i] != n+len(fixture.WrongKeys[i].Candidates) {
			t.Errorf("VerifyProof with shifted candidates = %+v, %v", shifted, err)
		}
	}
	for i := range fixture.Keys {
		keys := slices.Clone(fixture.Keys)
		keys[i] = fixture.WrongKeys[i]
		if _, err := adapter.VerifyProof(ctx, fixture.Raw, keys); !errors.Is(err, credential.ErrRefused) {
			t.Errorf("VerifyProof with wrong candidates for locator %d = %v, want ErrRefused", i, err)
		}
	}
	flipped := bytes.Clone(fixture.Raw)
	flipped[len(flipped)/2] ^= 1
	if _, err := adapter.VerifyProof(ctx, flipped, fixture.Keys); !errors.Is(err, credential.ErrRefused) {
		t.Errorf("VerifyProof with flipped byte = %v, want ErrRefused", err)
	}
	in := fixture.PresentInput
	if !bytes.Equal(in.Raw, fixture.Raw) {
		t.Fatal("PresentInput.Raw must match fixture.Raw")
	}
	for _, holder := range []*key.Ref{nil, in.Holder} {
		in.Holder = holder
		store := &recordingStore{Store: fixture.Store}
		presented, err := adapter.Present(ctx, in, store)
		if err != nil {
			t.Fatalf("Present: %v", err)
		}
		want := in.Disclose
		if !parsed.Disclosure.Selectable {
			want = claimPaths(map[string]any(parsed.Claims), nil)
			t.Log("non-selective format: the entire claims tree is disclosed")
		}
		if !equalPaths(presented.Disclosed, want) {
			t.Errorf("Present.Disclosed = %v, want %v", presented.Disclosed, want)
		}
		disclosed, err := fixture.Disclosed(presented.Token)
		if err != nil || !equalPaths(disclosed, want) {
			t.Errorf("Present token discloses %v, %v; want %v", disclosed, err, want)
		}
		if signs := store.signs.Load(); holder != nil && signs == 0 || holder == nil && signs != 0 {
			t.Errorf("Present Sign calls = %d with Holder=%t", signs, holder != nil)
		}
		if presented.KeyBound != (holder != nil) || len(presented.Token) == 0 {
			t.Errorf("Present = %+v, want nonempty token and KeyBound=%t", presented, holder != nil)
		}
	}
}

type recordingStore struct {
	key.Store
	signs atomic.Int64
}

func (s *recordingStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	s.signs.Add(1)
	return s.Store.Sign(ctx, id, alg, message)
}

func equalPaths(got, want []credential.ClaimPath) bool {
	if len(got) != len(want) {
		return false
	}
	for i, p := range got {
		if !slices.ContainsFunc(want, p.Equal) || slices.ContainsFunc(got[:i], p.Equal) {
			return false
		}
	}
	return true
}

func claimPaths(value any, path credential.ClaimPath) []credential.ClaimPath {
	var paths []credential.ClaimPath
	switch value := value.(type) {
	case map[string]any:
		for name, child := range value {
			paths = append(paths, claimPaths(child, append(slices.Clone(path), name))...)
		}
	case []any:
		for i, child := range value {
			paths = append(paths, claimPaths(child, append(slices.Clone(path), i))...)
		}
	default:
		paths = append(paths, path)
	}
	return paths
}
