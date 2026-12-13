package status_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/format/vcdmstatus"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
)

// TestRegisteredVCDMStatusReachesResolvers admits signed native credentials whose credentialStatus mixes the
// Bitstring default with a host-registered entry, and refuses an entry no codec declares before any resolver runs.
func TestRegisteredVCDMStatusReachesResolvers(t *testing.T) {
	const ns = "https://status.example/ns#"
	registry, err := vcdmstatus.NewRegistry(vcdmstatus.Bitstring(), vcdmstatus.Codec{Types: []string{ns + "ExampleStatusEntry"}, Decode: func(entry map[string]any) (credential.StatusReference, error) {
		list, ok := entry[ns+"list"].(string)
		if !ok {
			return credential.StatusReference{}, errors.New("list must be a string")
		}
		return credential.StatusReference{Mechanism: "example-list", URI: list, Index: 7, Purpose: "eligibility"}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	custom := credential.StatusReference{Mechanism: "example-list", URI: "https://status.example/list", Index: 7, Purpose: "eligibility"}
	bitstring := credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://issuer.example/status", Index: 5, Purpose: "revocation", Size: 1}
	customEntry := map[string]any{"type": ns + "ExampleStatusEntry", ns + "list": custom.URI}
	bitstringEntry := map[string]any{"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "5", "statusListCredential": bitstring.URI}
	unknownEntry := map[string]any{"type": ns + "OtherStatusEntry", ns + "list": custom.URI}
	for _, f := range []wallet.Format{jwtvc.Format{Status: registry}, ldpvc.Format{Status: registry}} {
		for _, row := range []struct {
			name    string
			entries []any
			want    []credential.StatusReference
		}{
			{"mixed", []any{customEntry, bitstringEntry}, []credential.StatusReference{custom, bitstring}},
			{"custom", []any{customEntry}, []credential.StatusReference{custom}},
			{"unknown", []any{bitstringEntry, unknownEntry}, nil},
		} {
			t.Run(f.ID()+"/"+row.name, func(t *testing.T) {
				o, _, _ := scenario.Options(t)
				o.Formats = []wallet.Format{f}
				o.CredentialPolicy.Formats = []string{f.ID()}
				o.CredentialPolicy.SigningAlgorithms = append(o.CredentialPolicy.SigningAlgorithms, dataintegrity.CryptosuiteEdDSARDFC2022)
				o.CredentialPolicy.Status.RefuseUnchecked = true
				var seen []credential.StatusReference
				resolver := func(mechanism credential.StatusMechanism) wallet.StatusResolver {
					return scenario.StatusResolver{ListMechanism: mechanism, ResolveFunc: func(_ context.Context, ref credential.StatusReference, _ wallet.StatusListTrust) (credential.StatusCheck, error) {
						seen = append(seen, ref)
						return credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now}, nil
					}}
				}
				o.Status = []wallet.StatusResolver{resolver(custom.Mechanism), resolver(bitstring.Mechanism)}
				w, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				event, err := w.Credentials().Import(t.Context(), scenario.VCWithStatus(t, f.ID(), row.entries), f.ID())
				if row.want == nil {
					if !errors.Is(err, credential.ErrRefused) || len(seen) != 0 {
						t.Fatalf("Import = %v after resolving %+v; want refusal before status resolution", err, seen)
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
				checks := stored.StatusChecks()
				if len(seen) != len(row.want) || len(checks) != len(row.want) {
					t.Fatalf("resolved %+v and stored %+v; want %+v", seen, checks, row.want)
				}
				for i, want := range row.want {
					if !checks[i].Reference.Equal(want) || !slices.ContainsFunc(seen, want.Equal) {
						t.Fatalf("stored check %d = %+v, resolved %+v; want %+v", i, checks[i], seen, want)
					}
				}
			})
		}
	}
	t.Run("zero formats refuse the registered entry", func(t *testing.T) {
		for _, f := range []wallet.Format{jwtvc.Format{}, ldpvc.Format{}} {
			if _, err := f.Parse(t.Context(), scenario.VCWithStatus(t, f.ID(), []any{customEntry})); !errors.Is(err, credential.ErrRefused) {
				t.Errorf("%s zero Format Parse = %v; want refusal", f.ID(), err)
			}
		}
	})
}
