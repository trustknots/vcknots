package status_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/wasm"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/internal/testkit"
)

func TestStatusAcrossFormatPorts(t *testing.T) {
	custom := credential.StatusReference{
		Mechanism: "example-list", URI: "https://status.example/list", Index: 7, Purpose: "eligibility",
		Messages: []credential.StatusMessage{{Value: 9, Message: "active"}},
	}
	token := credential.StatusReference{Mechanism: credential.StatusMechanismTokenStatusList, URI: custom.URI, Index: custom.Index}
	bitstring := credential.StatusReference{
		Mechanism: credential.StatusMechanismBitstringStatusList, URI: custom.URI, Index: custom.Index, Purpose: "message", Size: 2,
		Messages: []credential.StatusMessage{{Value: 0}, {Value: 1}, {Value: 2}, {Value: 3}},
	}
	for _, port := range []string{"native", "abi", "wasm"} {
		t.Run(port, func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				ref        credential.StatusReference
				configured bool
				strict     bool
				wantErr    error
			}{
				{"registered custom", custom, true, true, nil},
				{"unconfigured permissive", custom, false, false, nil},
				{"unconfigured strict", custom, false, true, credential.ErrUnchecked},
				{"token", token, true, true, nil},
				{"bitstring", bitstring, true, true, nil},
				{"bitstring single-bit", credential.StatusReference{Mechanism: bitstring.Mechanism, URI: bitstring.URI, Purpose: "revocation", Size: 1}, true, true, nil},
			} {
				t.Run(tc.name, func(t *testing.T) {
					o, native, _ := scenario.Options(t)
					f, raw := statusPort(t, port, native, tc.ref)
					o.Formats = []wallet.Format{f}
					o.CredentialPolicy.Status.RefuseUnchecked = tc.strict
					calls := 0
					resolver := scenario.StatusResolver{
						ListMechanism: tc.ref.Mechanism,
						ResolveFunc: func(_ context.Context, ref credential.StatusReference, _ wallet.StatusListTrust) (credential.StatusCheck, error) {
							calls++
							if !ref.Equal(tc.ref) {
								t.Fatalf("resolver reference = %+v; want %+v", ref, tc.ref)
							}
							return credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now}, nil
						},
					}
					if !tc.configured {
						resolver.ListMechanism = "other-list"
					}
					o.Status = []wallet.StatusResolver{resolver}
					w, err := wallet.New(o)
					if err != nil {
						t.Fatal(err)
					}
					event, err := w.Credentials().Import(t.Context(), raw, f.ID())
					if tc.wantErr != nil {
						if !errors.Is(err, tc.wantErr) || !errors.Is(err, credential.ErrRefused) || calls != 0 {
							t.Fatalf("Import = %v, resolver calls = %d; want unchecked refusal", err, calls)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					stored, err := w.Credentials().Get(t.Context(), event.ID)
					if err != nil {
						t.Fatal(err)
					}
					wantCalls := 0
					if tc.configured {
						wantCalls = 1
					}
					if checks := stored.StatusChecks(); calls != wantCalls || len(checks) != wantCalls || (wantCalls == 1 && !checks[0].Reference.Equal(tc.ref)) {
						t.Fatalf("resolver calls = %d; stored status = %+v; want %d matching checks", calls, checks, wantCalls)
					}
				})
			}
		})
	}
}

func TestHostedFormatRejectsMalformedStatus(t *testing.T) {
	for _, port := range []string{"abi", "wasm"} {
		t.Run(port, func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				change func(*credential.StatusReference)
			}{
				{"missing mechanism", func(r *credential.StatusReference) { r.Mechanism = "" }},
				{"missing URI", func(r *credential.StatusReference) { r.URI = "" }},
				{"relative URI", func(r *credential.StatusReference) { r.URI = "/list" }},
				{"malformed URI", func(r *credential.StatusReference) { r.URI = "https://[" }},
				{"missing HTTP host", func(r *credential.StatusReference) { r.URI = "https:///list" }},
				{"negative index", func(r *credential.StatusReference) { r.Index = -1 }},
				{"missing purpose", func(r *credential.StatusReference) { r.Purpose = "" }},
				{"zero size", func(r *credential.StatusReference) { r.Size = 0 }},
				{"oversized size", func(r *credential.StatusReference) { r.Size = 64 }},
				{"absent mapping", func(r *credential.StatusReference) { r.Messages = nil }},
				{"empty mapping", func(r *credential.StatusReference) { r.Messages = []credential.StatusMessage{} }},
				{"short mapping", func(r *credential.StatusReference) { r.Messages = r.Messages[:1] }},
				{"extra messages", func(r *credential.StatusReference) {
					r.Messages = append(r.Messages, credential.StatusMessage{Value: 4})
				}},
				{"message order", func(r *credential.StatusReference) { r.Messages[1].Value = 0 }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ref := credential.StatusReference{
						Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://status.example/list",
						Purpose: "message", Size: 2, Messages: []credential.StatusMessage{{Value: 0}, {Value: 1}, {Value: 2}, {Value: 3}},
					}
					tc.change(&ref)
					f, raw := statusPort(t, port, &scenario.SignedFormat{}, ref)
					if _, err := f.Parse(t.Context(), raw); !errors.Is(err, credential.ErrMalformed) || !errors.Is(err, credential.ErrRefused) {
						t.Fatalf("Parse = %v; want malformed refusal", err)
					}
				})
			}
		})
	}
}

func statusPort(t *testing.T, port string, native *scenario.SignedFormat, ref credential.StatusReference) (wallet.Format, []byte) {
	t.Helper()
	switch port {
	case "native":
		return native, scenario.Sign(t, scenario.Payload{Name: "Ada", Status: []credential.StatusReference{ref}})
	case "abi":
		raw := scenario.Sign(t, scenario.Payload{Name: "Ada", Status: []credential.StatusReference{ref}})
		host := func(ctx context.Context, method string, request []byte) ([]byte, error) {
			var out any
			switch method {
			case "format.parse":
				out = credential.ParsedCredential{
					Format: native.ID(), Claims: credential.Claims{"name": "Ada"},
					KeyLocators: []credential.KeyLocator{{KeyID: "0"}}, StatusReferences: []credential.StatusReference{ref},
				}
			case "format.verify_proof":
				var envelope abi.Request
				if err := abi.Unmarshal(request, &envelope); err != nil {
					return nil, err
				}
				var in struct {
					Format string `json:"format"`
					Value  struct {
						Raw  []byte                    `json:"raw"`
						Keys []credential.ResolvedKeys `json:"keys"`
						Now  time.Time                 `json:"now"`
						Skew int64                     `json:"clock_skew_ns"`
					} `json:"value"`
				}
				if err := abi.Unmarshal(envelope.Input, &in); err != nil {
					return nil, err
				}
				proof, err := native.VerifyProof(ctx, in.Value.Raw, in.Value.Keys, credential.VerificationTime{Now: in.Value.Now, ClockSkew: time.Duration(in.Value.Skew)})
				if err != nil {
					return nil, err
				}
				out = proof
			default:
				return nil, fmt.Errorf("unexpected format method %s", method)
			}
			encoded, err := abi.Marshal(out)
			if err != nil {
				return nil, err
			}
			return abi.Marshal(abi.Response{Output: encoded})
		}
		return abi.NewFormat(host, native.ID()), raw
	case "wasm":
		binary, err := os.ReadFile("../../../format/wasm/testdata/plugin.wasm")
		if err != nil {
			t.Fatal(err)
		}
		f, err := wasm.New(t.Context(), binary, native.ID(), wasm.Options{Timeout: wasm.DefaultTimeout})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.Close(context.Background()); err != nil {
				t.Error(err)
			}
		})
		status, err := abi.Marshal([]credential.StatusReference{ref})
		if err != nil {
			t.Fatal(err)
		}
		const name = "Ada"
		private := testkit.RequireType[ed25519.PrivateKey](t, fixture.Key(t, jose.EdDSA))
		raw, err := json.Marshal(struct {
			Name   string `json:"name"`
			Proof  []byte `json:"proof"`
			Status string `json:"status"`
		}{name, ed25519.Sign(private, []byte(name+"\x00"+string(status))), string(status)})
		if err != nil {
			t.Fatal(err)
		}
		return f, raw
	}
	t.Fatalf("unknown format port %q", port)
	return nil, nil
}
