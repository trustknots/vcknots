package credential_test

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
)

func TestAcceptRefusals(t *testing.T) {
	tests := []struct {
		name   string
		change func(*fixture)
		want   error // nil: accepted
		check  func(*testing.T, credential.Credential)
	}{
		{
			name: "x5c credential without iss: bound by the leaf's SAN, ClaimedIssuer not needed", change: func(f *fixture) { f.fields.ClaimedIssuer = "" },
			check: func(t *testing.T, c credential.Credential) {
				if c.BoundKey() != "k1" {
					t.Errorf("BoundKey = %q, want k1", c.BoundKey())
				}
			},
		},
		{name: "format not in policy", change: func(f *fixture) { f.fields.Format = "jwt_vc_json" }, want: credential.ErrFormat},
		{name: "signing algorithm not in policy", change: func(f *fixture) { f.v.Algorithm = "RS256" }, want: credential.ErrAlgorithm},
		{name: "key resolved by a mechanism the rule does not name", change: func(f *fixture) { f.v.KeyResolution = credential.KeyResolutionJWTVCIssuer }, want: credential.ErrKeyResolution},
		{name: "no rule and no default rule", change: func(f *fixture) {
			f.p.Issuers = f.p.Issuers[:1]
			f.e.Issuance.CredentialIssuer = "https://other.example"
		}, want: credential.ErrNoRule},

		{name: "SAN: dNSName names another host", change: func(f *fixture) { f.v.Issuer.DNSNames = []string{"other.example"} }, want: credential.ErrBinding},
		{name: "SAN: dNSName compared case-insensitively", change: func(f *fixture) { f.v.Issuer.DNSNames = []string{"Issuer.Example"} }},
		{name: "SAN: URI SAN equal to the host does not bind", change: func(f *fixture) {
			f.v.Issuer.DNSNames = nil
			f.v.Issuer.URIs = []string{"issuer.example"}
		}, want: credential.ErrBinding},
		{name: "SAN: dNSName equal to the identifier does not bind", change: func(f *fixture) { f.v.Issuer.DNSNames = []string{issuer} }, want: credential.ErrBinding},
		{name: "SAN: URI SAN equal to the identifier binds", change: func(f *fixture) {
			f.v.Issuer.DNSNames = nil
			f.v.Issuer.URIs = []string{issuer}
		}},
		{name: "SAN: host compared without the port", change: func(f *fixture) {
			f.rule(issuer).CredentialIssuer = issuer + ":8443"
			f.e.Issuance.CredentialIssuer = issuer + ":8443"
		}},
		{name: "SAN: dNSName compared with an ASCII-only case fold", change: func(f *fixture) {
			f.v.Issuer.DNSNames = []string{"iſſuer.example"} // U+017F folds to s under Unicode rules
		}, want: credential.ErrBinding},
		{name: "SAN: http identifier does not bind", change: func(f *fixture) {
			f.rule(issuer).CredentialIssuer = "http://issuer.example"
			f.e.Issuance.CredentialIssuer = "http://issuer.example"
		}, want: credential.ErrBinding},
		{name: "SAN: identifier with a query does not bind", change: func(f *fixture) {
			f.rule(issuer).CredentialIssuer = issuer + "?a=b"
			f.e.Issuance.CredentialIssuer = issuer + "?a=b"
		}, want: credential.ErrBinding},
		{name: "SAN: identifier with userinfo before the bound host does not bind", change: func(f *fixture) {
			f.rule(issuer).CredentialIssuer = "https://user@issuer.example"
			f.e.Issuance.CredentialIssuer = "https://user@issuer.example"
		}, want: credential.ErrBinding},
		{name: "SAN: identifier with userinfo does not bind", change: func(f *fixture) {
			f.rule(issuer).CredentialIssuer = "https://issuer.example@evil.example"
			f.e.Issuance.CredentialIssuer = "https://issuer.example@evil.example"
		}, want: credential.ErrBinding},
		{name: "Mapping: issuer not mapped", change: func(f *fixture) {
			*f.rule(issuer) = credential.IssuerRule{CredentialIssuer: issuer, KeyResolution: credential.KeyResolutionX5C, Binding: credential.BindingMapping, Mapped: []string{"CN=Other"}}
		}, want: credential.ErrBinding},
		{name: "Mapping: issuer mapped", change: func(f *fixture) {
			*f.rule(issuer) = credential.IssuerRule{CredentialIssuer: issuer, KeyResolution: credential.KeyResolutionX5C, Binding: credential.BindingMapping, Mapped: []string{"CN=Issuer"}}
			f.v.Issuer.DNSNames = nil
		}},
		{name: "None: binds any issuer", change: func(f *fixture) {
			f.rule(issuer).Binding = credential.BindingNone
			f.v.Issuer.DNSNames = nil
		}},
		{name: "Credential Issuer without its own rule is bound under the default rule", change: func(f *fixture) {
			f.rule("").Binding = credential.BindingSAN
			f.e.Issuance.CredentialIssuer = "https://unlisted.example"
		}, want: credential.ErrBinding},
		{name: "import: no Credential Issuer, Binding not judged", change: func(f *fixture) {
			f.rule("").Binding = credential.BindingSAN
			f.e.Issuance.CredentialIssuer = ""
			f.v.Issuer.DNSNames = nil
		}},

		{name: "expected type missing", change: func(f *fixture) { f.e.Types = append(f.e.Types, "urn:other") }, want: credential.ErrTypes},
		{name: "expired beyond skew", change: func(f *fixture) { f.fields.Validity.NotAfter = now.Add(-2 * time.Minute) }, want: credential.ErrExpired},
		{name: "expired within skew", change: func(f *fixture) { f.fields.Validity.NotAfter = now.Add(-30 * time.Second) }},
		{name: "not yet valid beyond skew", change: func(f *fixture) {
			f.fields.Validity = credential.Validity{NotBefore: now.Add(2 * time.Minute)}
		}, want: credential.ErrNotYetValid},
		{name: "not yet valid within skew", change: func(f *fixture) {
			f.fields.Validity = credential.Validity{NotBefore: now.Add(30 * time.Second)}
		}},

		{name: "key binding required, bound to another key", change: func(f *fixture) {
			f.e.BoundKeys = []key.Ref{{ID: "k2", Public: keyB}}
		}, want: credential.ErrKeyBinding},
		{name: "key binding required, credential not key-bound", change: func(f *fixture) { f.fields.KeyBinding = nil }, want: credential.ErrKeyBinding},
		{name: "bound keys asked for, credential not key-bound", change: func(f *fixture) {
			f.p.RequireKeyBinding = false
			f.fields.KeyBinding = nil
		}, want: credential.ErrKeyBinding},
		{name: "bearer with no keys asked for", change: func(f *fixture) {
			f.p.RequireKeyBinding = false
			f.e.BoundKeys = nil
			f.fields.KeyBinding = nil
		}, check: func(t *testing.T, c credential.Credential) {
			if c.BoundKey() != "" {
				t.Errorf("BoundKey = %q, want empty", c.BoundKey())
			}
		}},

		{name: "check ListRefused", change: func(f *fixture) { f.checks[0].Meaning = credential.MeaningListRefused }, want: credential.ErrListRefused},
		{name: "check Revoked", change: func(f *fixture) { f.checks[0].Meaning = credential.MeaningRevoked }, want: credential.ErrRevoked},
		{name: "check Suspended", change: func(f *fixture) { f.checks[0].Meaning = credential.MeaningSuspended }, want: credential.ErrSuspended},
		{name: "unchecked reference under RefuseUnchecked", change: func(f *fixture) {
			f.checks = nil
			f.p.Status.RefuseUnchecked = true
		}, want: credential.ErrUnchecked},
		{name: "stale check under RefuseUnchecked", change: func(f *fixture) {
			f.checks[0].ValidUntil = now.Add(-time.Second)
			f.p.Status.RefuseUnchecked = true
		}, want: credential.ErrUnchecked},
		{name: "unchecked reference under the default policy", change: func(f *fixture) { f.checks = nil }},
		{name: "RequireReference and no reference", change: func(f *fixture) {
			f.fields.StatusReferences = nil
			f.checks = nil
			f.p.Status.RequireReference = true
		}, want: credential.ErrNoReference},
		{name: "check for a reference the credential does not carry", change: func(f *fixture) {
			f.checks[0].Reference.Index = 8
		}, want: errArgument},
		{name: "verification for other bytes", change: func(f *fixture) {
			other := "x"
			f.digest = &other
		}, want: credential.ErrRawDigest},
		{name: "no Dataset", change: func(f *fixture) { f.e.Dataset = "" }, want: errArgument},
		{name: "ParsedCredential changed after NewParsedCredential: no key locator", change: func(f *fixture) {
			f.tamper = func(r *credential.ParsedCredential) { r.KeyLocators = nil }
		}, want: errArgument},
		{name: "ParsedCredential changed after NewParsedCredential: Requires an undisclosable path", change: func(f *fixture) {
			f.tamper = func(r *credential.ParsedCredential) {
				r.Disclosure.Items = append(r.Disclosure.Items, credential.DisclosableClaim{Path: credential.ClaimPath{"a", "b"}, Requires: []credential.ClaimPath{{"a"}}})
			}
		}, want: errArgument},
		{name: "issuer kind unknown", change: func(f *fixture) { f.v.Issuer.Kind = 0 }, want: errArgument},
		{name: "claim display path not a DCQL path", change: func(f *fixture) {
			f.v.ClaimDisplay = []credential.ClaimDisplay{{Path: credential.ClaimPath{"a", 0.5}}}
		}, want: credential.ErrMalformed},
		{name: "invalid policy", change: func(f *fixture) {
			f.p.Issuers = append(f.p.Issuers, credential.IssuerRule{KeyResolution: credential.KeyResolutionDID})
		}, want: wallet.ErrConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture()
			tt.change(f)
			c, err := f.accept(t)
			if tt.want == nil {
				if err != nil {
					t.Fatalf("Accept refused: %v", err)
				}
				if tt.check != nil {
					tt.check(t, c)
				}
				return
			}
			assertError(t, err, tt.want)
			if !errors.Is(tt.want, errArgument) && !errors.Is(tt.want, wallet.ErrConfig) && !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("missing ErrRefused: %v", err)
			}
		})
	}
}

func TestAcceptRefusesZeroReceived(t *testing.T) {
	f := newFixture()
	_, err := credential.Accept(credential.ParsedCredential{}, f.v, nil, f.p, f.e, now)
	assertError(t, err, errArgument)
}

func TestAcceptKeepsUnthumbprintableBoundKeyCause(t *testing.T) {
	f := newFixture()
	var bad key.PublicKey
	_, cause := bad.Thumbprint()
	if cause == nil {
		t.Fatal("test key unexpectedly thumbprints")
	}
	for _, reverse := range []bool{false, true} {
		f.e.BoundKeys = []key.Ref{{ID: "bad", Public: bad}, {ID: "k1", Public: keyA}}
		if reverse {
			slices.Reverse(f.e.BoundKeys)
		}
		_, err := f.accept(t)
		assertError(t, err, errArgument)
		if !errors.Is(err, cause) || !strings.Contains(err.Error(), `"bad"`) || !strings.Contains(err.Error(), cause.Error()) {
			t.Fatalf("Accept error = %v, want argument fault naming key \"bad\" and %v", err, cause)
		}
	}
}

func TestBindingKeepsURLCause(t *testing.T) {
	f := newFixture()
	invalid := "https://issuer.example/%xx"
	f.rule(issuer).CredentialIssuer = invalid
	f.e.Issuance.CredentialIssuer = invalid
	_, err := f.accept(t)
	var cause *url.Error
	if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, credential.ErrBinding) || !errors.As(err, &cause) {
		t.Fatalf("binding lost URL cause: %v", err)
	}
}
