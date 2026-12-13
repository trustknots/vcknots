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
// TokenInput.Raw must match Raw and include a holder that Store can sign for.
type Fixture struct {
	VerificationTime credential.VerificationTime
	Raw              []byte
	// InvalidProofRaw preserves the credential claims and locators with an invalid issuer proof.
	InvalidProofRaw []byte
	Keys            []credential.ResolvedKeys
	WrongKeys       []credential.ResolvedKeys
	TokenInput      presentation.TokenInput
	Store           key.Signer
	// PortCalls returns the cumulative calls to injected ports so TestFormat can check that Parse makes none.
	PortCalls func() int
	// Disclosed reads the claim paths from the resulting token independently of Present.
	Disclosed func(token []byte) ([]credential.ClaimPath, error)
}

// TestFormat tests deterministic parsing, proof verification, token disclosure and holder signing against fixture.
func TestFormat(t *testing.T, adapter format.Format, fixture Fixture) {
	t.Helper()
	ctx := t.Context()
	if err := fixture.VerificationTime.Validate(); err != nil {
		t.Fatalf("fixture verification time: %v", err)
	}
	if fixture.PortCalls == nil || fixture.Disclosed == nil || len(fixture.Raw) == 0 || fixture.TokenInput.Holder == nil || fixture.Store == nil {
		t.Fatal("fixture must supply raw, port and token inspection, a holder and its store")
	}
	if len(fixture.InvalidProofRaw) == 0 || bytes.Equal(fixture.InvalidProofRaw, fixture.Raw) {
		t.Fatal("fixture must supply distinct, nonempty InvalidProofRaw")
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
	verification, err := adapter.VerifyProof(ctx, fixture.Raw, fixture.Keys, fixture.VerificationTime)
	if err != nil || verification.RawDigest != parsed.Digest() || !verification.At.Equal(fixture.VerificationTime.Now) {
		t.Fatalf("VerifyProof = %+v, %v, want proof bound to Raw and the supplied verification time", verification, err)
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
		shifted, err := adapter.VerifyProof(ctx, fixture.Raw, keys, fixture.VerificationTime)
		if err != nil || len(shifted.Candidates) != len(keys) || shifted.Candidates[i] != n+len(fixture.WrongKeys[i].Candidates) {
			t.Errorf("VerifyProof with shifted candidates = %+v, %v", shifted, err)
		}
	}
	for i := range fixture.Keys {
		keys := slices.Clone(fixture.Keys)
		keys[i] = fixture.WrongKeys[i]
		if _, err := adapter.VerifyProof(ctx, fixture.Raw, keys, fixture.VerificationTime); !errors.Is(err, credential.ErrRefused) {
			t.Errorf("VerifyProof with wrong candidates for locator %d = %v, want ErrRefused", i, err)
		}
	}
	invalid, err := adapter.Parse(ctx, fixture.InvalidProofRaw)
	if err != nil {
		t.Fatalf("Parse with invalid issuer proof: %v", err)
	}
	if !reflect.DeepEqual(invalid.KeyLocators, parsed.KeyLocators) {
		t.Fatal("InvalidProofRaw changed the key locators")
	}
	if _, err := adapter.VerifyProof(ctx, fixture.InvalidProofRaw, fixture.Keys, fixture.VerificationTime); !errors.Is(err, credential.ErrRefused) {
		t.Errorf("VerifyProof with invalid issuer proof = %v, want ErrRefused", err)
	}
	in := fixture.TokenInput
	if !bytes.Equal(in.Raw, fixture.Raw) {
		t.Fatal("TokenInput.Raw must match fixture.Raw")
	}
	for _, holder := range []*key.Ref{nil, in.Holder} {
		in.Holder = holder
		var signs atomic.Int64
		var sign format.HolderSigner
		if holder != nil {
			sign = func(ctx context.Context, message []byte) ([]byte, error) {
				signs.Add(1)
				return fixture.Store.Sign(ctx, holder.ID, holder.Algorithm, message)
			}
		}
		presented, err := adapter.CreatePresentation(ctx, in, sign)
		if holder == nil && format.RequiresHolderBinding(adapter) {
			if !errors.Is(err, presentation.ErrRefused) || signs.Load() != 0 || len(presented.Token) != 0 {
				t.Fatalf("Present without required holder = %+v, %v; want refusal without signing", presented, err)
			}
			continue
		}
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
		if signs := signs.Load(); holder != nil && signs == 0 {
			t.Errorf("Present Sign calls = %d with Holder=%t", signs, holder != nil)
		}
		if presented.KeyBound != (holder != nil) || len(presented.Token) == 0 {
			t.Errorf("Present = %+v, want nonempty token and KeyBound=%t", presented, holder != nil)
		}
		if holder != nil {
			badSigner := func(ctx context.Context, message []byte) ([]byte, error) {
				signature, err := sign(ctx, message)
				if err != nil {
					t.Fatalf("fixture could not sign: %v", err)
				}
				bad := bytes.Clone(signature)
				bad[len(bad)-1] ^= 1
				return bad, nil
			}
			out, err := adapter.CreatePresentation(ctx, in, badSigner)
			if err == nil || len(out.Token) != 0 || out.KeyBound {
				t.Errorf("Present accepted a corrupted holder signature: %+v, %v", out, err)
			}
		}
	}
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
