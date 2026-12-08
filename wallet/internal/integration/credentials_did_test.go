package integration_test

import (
	"context"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/issuance"
)

func TestReceiveDIDMethods(t *testing.T) {
	for _, boundary := range []string{"Credentials", "Issuances"} {
		for _, tt := range []struct {
			name     string
			locators []credential.KeyLocator
			nonDID   bool
			refused  bool
			wantErr  error
		}{
			{name: "allowed kid", locators: []credential.KeyLocator{{KeyID: "did:key:issuer#key"}}},
			{name: "forbidden kid", locators: []credential.KeyLocator{{KeyID: "did:web:issuer.example#key"}}, refused: true},
			{name: "allowed verification method", locators: []credential.KeyLocator{{VerificationMethod: "did:key:issuer#key"}}},
			{name: "forbidden verification method", locators: []credential.KeyLocator{{VerificationMethod: "did:web:issuer.example#key"}}, refused: true},
			{name: "verification method wins", locators: []credential.KeyLocator{{KeyID: "did:web:issuer.example#key", VerificationMethod: "did:key:issuer#key"}}},
			{name: "kid cannot bypass", locators: []credential.KeyLocator{{KeyID: "did:key:issuer#key", VerificationMethod: "did:web:issuer.example#key"}}, refused: true},
			{name: "all locators before resolution", locators: []credential.KeyLocator{{KeyID: "did:key:issuer#key"}, {KeyID: "did:web:issuer.example#key"}}, refused: true},
			{name: "exact method", locators: []credential.KeyLocator{{KeyID: "did:keyboard:issuer#key"}}, refused: true},
			{name: "missing DID prefix", locators: []credential.KeyLocator{{KeyID: "key:issuer#key"}}, refused: true, wantErr: credential.ErrKeyResolution},
			{name: "relative key", locators: []credential.KeyLocator{{KeyID: "#key-1"}}, refused: true, wantErr: credential.ErrKeyResolution},
			{name: "x5c only", locators: []credential.KeyLocator{{X5C: [][]byte{{1}}}}, refused: true, wantErr: credential.ErrKeyResolution},
			{name: "non DID mechanism", locators: []credential.KeyLocator{{KeyID: "did:web:issuer.example#key"}}, nonDID: true},
		} {
			t.Run(boundary+"/"+tt.name, func(t *testing.T) {
				o, f, resolver := scenario.Options(t)
				o.Formats = []wallet.Format{scenario.LocatorFormat{SignedFormat: f, Locators: tt.locators}}
				o.CredentialPolicy.DIDMethods = []string{"key"}
				if !tt.nonDID {
					o.CredentialPolicy.Issuers[0].KeyResolution = credential.KeyResolutionDID
					resolver.Keys.KeyResolution = credential.KeyResolutionDID
					resolver.Keys.Identity = credential.KeyIdentity{Kind: credential.KeyIdentityKindDID, Value: "did:key:issuer"}
				}
				calls := 0
				resolver.ResolveFunc = func(credential.ResolveRequest) (credential.ResolvedKeys, error) {
					calls++
					return resolver.Keys, nil
				}
				repo := &countingRepository{Repository: o.Repository}
				o.Repository = repo
				w, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				raw := scenario.Sign(t, scenario.Payload{Name: "Ada", ProofCount: len(tt.locators)})
				if boundary == "Credentials" {
					_, err = w.Credentials().Receive(t.Context(), raw, f.ID(), credential.Expectation{Dataset: "did-policy"})
				} else {
					var is *issuance.Issuance
					is, err = w.Issuances().Begin("https://issuer.example", nil)
					if err != nil {
						t.Fatal(err)
					}
					o.CredentialPolicy.DIDMethods = []string{"web"}
					w, err = wallet.New(o)
					if err != nil {
						t.Fatal(err)
					}
					_, err = w.Issuances().ReceiveIssuedBatch(t.Context(), is, wallet.Batch{Format: f.ID(), Credentials: [][]byte{raw}})
				}
				wantCalls, wantStored := len(tt.locators), 1
				if tt.refused {
					wantCalls, wantStored = 0, 0
					wantErr := tt.wantErr
					if wantErr == nil {
						wantErr = credential.ErrDIDMethod
					}
					if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, wantErr) {
						t.Errorf("Receive = %v, want ErrRefused and %v", err, wantErr)
					}
					if errors.Is(wantErr, credential.ErrKeyResolution) && errors.Is(err, credential.ErrDIDMethod) {
						t.Errorf("non-DID locator was classified as a DID method refusal: %v", err)
					}
				} else if err != nil {
					t.Errorf("Receive = %v", err)
				}
				records, listErr := repo.Repository.List(t.Context())
				if calls != wantCalls || repo.puts.Load() != int64(wantStored) || len(records) != wantStored || listErr != nil {
					t.Fatalf("resolves=%d, writes=%d, stored=%d, err=%v; want %d/%d/%d", calls, repo.puts.Load(), len(records), listErr, wantCalls, wantStored, wantStored)
				}
			})
		}
	}
}

func TestReceiveStatusDIDMethods(t *testing.T) {
	for _, boundary := range []string{"Credentials", "Issuances"} {
		for _, tt := range []struct {
			name             string
			verifyCredential bool
			allowed          bool
		}{{"ResolveKey/refused", false, false}, {"VerifyCredential/refused", true, false}, {"ResolveKey/allowed", false, true}, {"VerifyCredential/allowed", true, true}} {
			t.Run(boundary+"/"+tt.name, func(t *testing.T) {
				o, f, resolver := scenario.Options(t)
				o.CredentialPolicy.DIDMethods = []string{"key"}
				o.CredentialPolicy.Issuers[0].KeyResolution = credential.KeyResolutionDID
				resolver.Keys.KeyResolution = credential.KeyResolutionDID
				resolver.Keys.Identity = credential.KeyIdentity{Kind: credential.KeyIdentityKindDID, Value: "did:key:issuer"}
				locator := credential.KeyLocator{KeyID: "did:web:attacker.example#key"}
				if tt.allowed {
					locator.KeyID = "did:key:issuer#key"
				}
				listFormat := scenario.LocatorFormat{SignedFormat: f, FormatID: "list", Locators: []credential.KeyLocator{locator}}
				o.Formats = []wallet.Format{scenario.LocatorFormat{SignedFormat: f, Locators: []credential.KeyLocator{{KeyID: "did:key:issuer#key"}}}, listFormat}
				credentialCalls, statusCalls := 0, 0
				resolver.ResolveFunc = func(req credential.ResolveRequest) (credential.ResolvedKeys, error) {
					if req.Subject == credential.KeySubjectStatusIssuer {
						statusCalls++
					} else {
						credentialCalls++
					}
					return resolver.Keys, nil
				}
				ref := credential.StatusReference{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example"}
				o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: ref.Mechanism, ResolveFunc: func(ctx context.Context, ref credential.StatusReference, trust wallet.StatusListTrust) (credential.StatusCheck, error) {
					var err error
					if !tt.verifyCredential {
						_, err = trust.ResolveKey(ctx, locator, "", credential.VerificationTime{Now: fixture.Now})
					} else {
						_, _, err = trust.VerifyCredential(ctx, scenario.Sign(t, scenario.Payload{Name: "list"}), listFormat.ID(), credential.VerificationTime{Now: fixture.Now})
					}
					return credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: fixture.Now}, err
				}}}
				repo := &countingRepository{Repository: o.Repository}
				o.Repository = repo
				w, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				raw := scenario.Sign(t, scenario.Payload{Name: "Ada", Status: []credential.StatusReference{ref}})
				if boundary == "Credentials" {
					_, err = w.Credentials().Receive(t.Context(), raw, f.ID(), credential.Expectation{Dataset: "status-policy"})
				} else {
					var is *issuance.Issuance
					is, err = w.Issuances().Begin("https://issuer.example", nil)
					if err != nil {
						t.Fatal(err)
					}
					o.CredentialPolicy.DIDMethods = []string{"web"}
					w, err = wallet.New(o)
					if err != nil {
						t.Fatal(err)
					}
					_, err = w.Issuances().ReceiveIssuedBatch(t.Context(), is, wallet.Batch{Format: f.ID(), Credentials: [][]byte{raw}})
				}
				wantStatusCalls, wantStored := 0, 0
				if tt.allowed {
					wantStatusCalls, wantStored = 1, 1
					if err != nil {
						t.Errorf("Receive = %v", err)
					}
				} else if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, credential.ErrDIDMethod) {
					t.Errorf("Receive = %v, want ErrRefused and ErrDIDMethod", err)
				}
				records, listErr := repo.Repository.List(t.Context())
				if credentialCalls != 1 || statusCalls != wantStatusCalls || repo.puts.Load() != int64(wantStored) || len(records) != wantStored || listErr != nil {
					t.Fatalf("credential calls=%d, status calls=%d, writes=%d, stored=%d, err=%v", credentialCalls, statusCalls, repo.puts.Load(), len(records), listErr)
				}
			})
		}
	}
}
