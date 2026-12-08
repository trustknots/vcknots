package status_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/testkit"
	"github.com/trustknots/vcknots/wallet/status/tokenlist"
)

func TestStatusListTrust(t *testing.T) {
	for _, mechanism := range []credential.StatusMechanism{credential.StatusMechanismTokenStatusList, credential.StatusMechanismBitstringStatusList} {
		for _, signer := range []string{"same", "other issuer", "other root", "other mechanism", "bad signature"} {
			if mechanism == credential.StatusMechanismTokenStatusList && signer == "bad signature" {
				continue
			}
			t.Run(string(mechanism)+"/"+signer, func(t *testing.T) {
				o, f, r := scenario.Options(t)
				var trace []string
				f.Trace = &trace
				subjects := 0
				r.ResolveFunc = func(request credential.ResolveRequest) (credential.ResolvedKeys, error) {
					resolved := r.Keys
					if request.Subject != credential.KeySubjectStatusIssuer {
						return resolved, nil
					}
					subjects++
					switch signer {
					case "other issuer":
						resolved.Identity.Value = "CN=Other"
					case "other root":
						resolved.Root = "other"
					case "other mechanism":
						resolved.KeyResolution = credential.KeyResolutionJWTVCIssuer
					}
					return resolved, nil
				}
				ref := credential.StatusReference{Mechanism: mechanism, URI: "https://status.example", Purpose: "revocation", Size: 1}
				o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: mechanism, ResolveFunc: func(ctx context.Context, ref credential.StatusReference, trust wallet.StatusListTrust) (credential.StatusCheck, error) {
					var err error
					if mechanism == credential.StatusMechanismTokenStatusList {
						_, err = trust.ResolveKey(ctx, credential.KeyLocator{KeyID: "list"}, "https://untrusted.example", credential.VerificationTime{Now: fixture.Now})
					} else {
						raw := scenario.Sign(t, scenario.Payload{Name: "list", Issuer: "https://untrusted.example"})
						if signer == "bad signature" {
							var token scenario.SignedToken
							if err := json.Unmarshal(raw, &token); err != nil {
								t.Fatal(err)
							}
							token.Signature[0] ^= 1
							raw, err = json.Marshal(token)
							if err != nil {
								t.Fatal(err)
							}
						}
						_, _, err = trust.VerifyCredential(ctx, raw, f.ID(), credential.VerificationTime{Now: fixture.Now})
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
				_, err = w.Credentials().Import(t.Context(), scenario.Sign(t, scenario.Payload{Name: "Ada", Status: []credential.StatusReference{ref}}), f.ID())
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

func TestStatusListUsesObservationTime(t *testing.T) {
	start := fixture.Now
	observed := start.Add(time.Second)
	ref := credential.StatusReference{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example/list"}
	for _, row := range []struct {
		name     string
		issuedAt time.Time
		wantErr  error
	}{
		{name: "issued during fetch", issuedAt: observed},
		{name: "issued after observation", issuedAt: observed.Add(time.Second), wantErr: credential.ErrListRefused},
	} {
		t.Run(row.name, func(t *testing.T) {
			o, f, issuer := scenario.Options(t)
			now := start
			o.Now = func() time.Time { return now }
			var issuerTime time.Time
			issuer.ResolveFunc = func(req credential.ResolveRequest) (credential.ResolvedKeys, error) {
				if req.Subject == credential.KeySubjectStatusIssuer {
					issuerTime = req.Time.Now
				}
				return issuer.Keys, nil
			}
			// The compressed list holds one byte of valid status bits.
			payload, err := json.Marshal(map[string]any{
				"iss": "https://issuer.example", "sub": ref.URI, "iat": row.issuedAt.Unix(),
				"exp": observed.Add(time.Minute).Unix(), "status_list": map[string]any{"bits": 1, "lst": "eJxjAAAAAQAB"},
			})
			if err != nil {
				t.Fatal(err)
			}
			private := testkit.RequireType[ed25519.PrivateKey](t, fixture.Key(t, jose.EdDSA))
			rawList, err := jws.Sign(jose.EdDSA, map[string]any{"typ": "statuslist+jwt", "kid": "list"}, payload, func(message []byte) ([]byte, error) {
				return ed25519.Sign(private, message), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Timeout: time.Second, Transport: scenario.RoundTripFunc(func(req *http.Request) (*http.Response, error) {
				now = observed
				return &http.Response{
					StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/statuslist+jwt"}},
					Body: io.NopCloser(strings.NewReader(rawList)), Request: req,
				}, nil
			})}
			resolver, err := tokenlist.New(tokenlist.Options{Client: client})
			if err != nil {
				t.Fatal(err)
			}
			o.Status = []wallet.StatusResolver{resolver}
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			raw := scenario.Sign(t, scenario.Payload{Name: "Ada", Status: []credential.StatusReference{ref}})
			_, err = w.Credentials().Import(t.Context(), raw, f.ID())
			if !errors.Is(err, row.wantErr) {
				t.Fatalf("import result = %v, want %v", err, row.wantErr)
			}
			if !issuerTime.Equal(observed) {
				t.Fatalf("list signer verified at %s, want %s", issuerTime, observed)
			}
			if row.wantErr == nil {
				stored, err := w.Credentials().Get(t.Context(), credential.IDFromRaw(raw))
				if err != nil {
					t.Fatal(err)
				}
				checks := stored.StatusChecks()
				if len(checks) != 1 || !checks[0].CheckedAt.Equal(observed) || !stored.Verification().At.Equal(start) {
					t.Fatalf("credential verification = %s, status checks = %+v", stored.Verification().At, checks)
				}
			}
		})
	}
}
