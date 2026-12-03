package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
)

func TestStatusListTrust(t *testing.T) {
	for _, mechanism := range []credential.StatusMechanism{credential.StatusMechanismTokenStatusList, credential.StatusMechanismBitstringStatusList} {
		for _, signer := range []string{"same", "other issuer", "other root", "other mechanism", "bad signature"} {
			if mechanism == credential.StatusMechanismTokenStatusList && signer == "bad signature" {
				continue
			}
			t.Run(string(mechanism)+"/"+signer, func(t *testing.T) {
				o, f, r := testOptions(t)
				var trace []string
				f.trace = &trace
				subjects := 0
				r.resolve = func(request credential.ResolveRequest) (credential.IssuerKey, error) {
					resolved := r.key
					if request.Subject != credential.KeySubjectStatusIssuer {
						return resolved, nil
					}
					subjects++
					switch signer {
					case "other issuer":
						resolved.Issuer.Value = "CN=Other"
					case "other root":
						resolved.Root = "other"
					case "other mechanism":
						resolved.KeyResolution = credential.KeyResolutionJWTVCIssuer
					}
					return resolved, nil
				}
				ref := credential.StatusReference{Mechanism: mechanism, URI: "https://status.example", Purpose: "revocation", Size: 1}
				o.Status = []wallet.StatusResolver{statusResolver{mechanism: mechanism, resolve: func(ctx context.Context, ref credential.StatusReference, trust wallet.StatusListTrust) (credential.StatusCheck, error) {
					var err error
					if mechanism == credential.StatusMechanismTokenStatusList {
						_, err = trust.ResolveKey(ctx, credential.KeyLocator{KeyID: "list"}, "https://untrusted.example")
					} else {
						raw := signedRaw(t, signedPayload{Name: "list", Issuer: "https://untrusted.example"})
						if signer == "bad signature" {
							var token signedToken
							if err := json.Unmarshal(raw, &token); err != nil {
								t.Fatal(err)
							}
							token.Signature[0] ^= 1
							raw, err = json.Marshal(token)
							if err != nil {
								t.Fatal(err)
							}
						}
						_, _, err = trust.VerifyCredential(ctx, raw, f.ID())
					}
					meaning := credential.MeaningValid
					if err != nil {
						if !errors.Is(err, credential.ErrRefused) {
							t.Fatalf("trust error = %v", err)
						}
						meaning = credential.MeaningListRefused
					}
					return credential.StatusCheck{Reference: ref, Meaning: meaning, CheckedAt: fixture.Now}, nil
				}}}
				w, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				_, err = w.Credentials().Import(t.Context(), signedRaw(t, signedPayload{Name: "Ada", Status: []credential.StatusReference{ref}}), f.ID())
				refused := signer != "same"
				if refused && !errors.Is(err, credential.ErrListRefused) || !refused && err != nil || subjects != 1 {
					t.Fatalf("Import = %v; StatusIssuer calls=%d", err, subjects)
				}
				if mechanism == credential.StatusMechanismBitstringStatusList && signer != "bad signature" && !slices.Equal(trace, []string{"Parse", "VerifyProof", "Parse", "VerifyProof"}) {
					t.Fatalf("BSL proof pipeline = %v", trace)
				}
			})
		}
	}
}
