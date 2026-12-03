package static_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

func TestRootsByPurpose(t *testing.T) {
	configured := map[credential.TrustPurpose][]credential.RootOfTrust{
		credential.TrustPurposeIssuerKeys:  {{Certificate: []byte{1}, Lists: []string{"issuer-list"}}},
		credential.TrustPurposeStatusLists: {{Certificate: []byte{2}}},
		credential.TrustPurposeVerifiers:   {{Federation: &credential.FederationTrustAnchor{EntityID: "https://anchor.example", JWKS: []byte(`{"keys":[]}`)}}},
	}
	provider, err := static.New(configured)
	if err != nil {
		t.Fatal(err)
	}
	var source wallet.RootsOfTrust = provider
	for purpose, want := range configured {
		got, err := source.Roots(t.Context(), purpose)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("Roots(%d) = %+v, %v, want %+v", purpose, got, err, want)
		}
	}
	configured[credential.TrustPurposeIssuerKeys][0].Certificate[0] = 9
	configured[credential.TrustPurposeIssuerKeys][0].Lists[0] = "other"
	configured[credential.TrustPurposeVerifiers][0].Federation.JWKS[0] = '!'
	got, err := source.Roots(t.Context(), credential.TrustPurposeIssuerKeys)
	if err != nil || got[0].Certificate[0] != 1 || got[0].Lists[0] != "issuer-list" {
		t.Fatalf("input mutation changed roots: %+v, %v", got, err)
	}
	got[0].Certificate[0] = 9
	got[0].Lists[0] = "other"
	got, err = source.Roots(t.Context(), credential.TrustPurposeIssuerKeys)
	if err != nil || got[0].Certificate[0] != 1 || got[0].Lists[0] != "issuer-list" {
		t.Fatalf("output mutation changed roots: %+v, %v", got, err)
	}
	got, err = source.Roots(t.Context(), credential.TrustPurposeVerifiers)
	if err != nil || got[0].Federation.JWKS[0] != '{' {
		t.Fatalf("input mutation changed federation roots: %+v, %v", got, err)
	}
	got[0].Federation.JWKS[0] = '!'
	got, err = source.Roots(t.Context(), credential.TrustPurposeVerifiers)
	if err != nil || got[0].Federation.JWKS[0] != '{' {
		t.Fatalf("output mutation changed federation roots: %+v, %v", got, err)
	}
	if roots, err := source.Roots(t.Context(), 99); err != nil || len(roots) != 0 {
		t.Fatalf("unconfigured purpose = %v, %v", roots, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Roots(ctx, credential.TrustPurposeIssuerKeys); !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Roots = %v, want ErrUnavailable with Canceled", err)
	}
}

func TestNewRejectsInvalidRoots(t *testing.T) {
	attester := &credential.VerifierAttester{Issuer: "https://attester.example", JWKS: []byte(`{"keys":[]}`)}
	federation := &credential.FederationTrustAnchor{EntityID: "https://anchor.example", JWKS: []byte(`{"keys":[]}`)}
	for _, tt := range []struct {
		name    string
		purpose credential.TrustPurpose
		root    credential.RootOfTrust
	}{
		{"no kind", credential.TrustPurposeVerifiers, credential.RootOfTrust{}},
		{"certificate and federation", credential.TrustPurposeVerifiers, credential.RootOfTrust{Certificate: []byte{1}, Federation: federation}},
		{"certificate and attester", credential.TrustPurposeVerifiers, credential.RootOfTrust{Certificate: []byte{1}, Attester: attester}},
		{"federation and attester", credential.TrustPurposeVerifiers, credential.RootOfTrust{Federation: federation, Attester: attester}},
		{"attester for issuer keys", credential.TrustPurposeIssuerKeys, credential.RootOfTrust{Attester: attester}},
		{"attester for status lists", credential.TrustPurposeStatusLists, credential.RootOfTrust{Attester: attester}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			provider, err := static.New(map[credential.TrustPurpose][]credential.RootOfTrust{tt.purpose: {tt.root}})
			if !errors.Is(err, wallet.ErrConfig) || provider != nil {
				t.Fatalf("New = %v, %v, want nil with ErrConfig", provider, err)
			}
		})
	}
	t.Run("valid then invalid", func(t *testing.T) {
		provider, err := static.New(map[credential.TrustPurpose][]credential.RootOfTrust{credential.TrustPurposeVerifiers: {{Certificate: []byte{1}}, {}}})
		if !errors.Is(err, wallet.ErrConfig) || provider != nil {
			t.Fatalf("New = %v, %v, want nil with ErrConfig", provider, err)
		}
		if !strings.Contains(err.Error(), "root 1") || !strings.Contains(err.Error(), "root of trust must carry exactly one root kind") {
			t.Fatalf("New error = %v, want root index and validation cause", err)
		}
	})
}

func TestAttesterRootsAreCopied(t *testing.T) {
	for _, target := range []string{"input", "output"} {
		t.Run(target, func(t *testing.T) {
			attester := &credential.VerifierAttester{Issuer: "https://attester.example", JWKS: []byte(`{"keys":[]}`)}
			source, err := static.New(map[credential.TrustPurpose][]credential.RootOfTrust{credential.TrustPurposeVerifiers: {{Attester: attester}}})
			if err != nil {
				t.Fatal(err)
			}
			if target == "output" {
				roots, err := source.Roots(t.Context(), credential.TrustPurposeVerifiers)
				if err != nil || len(roots) != 1 || roots[0].Attester == nil {
					t.Fatalf("Roots = %+v, %v, want one attester root", roots, err)
				}
				attester = roots[0].Attester
			}
			attester.Issuer = "https://other.example"
			attester.JWKS[0] = '!'
			got, err := source.Roots(t.Context(), credential.TrustPurposeVerifiers)
			want := []credential.RootOfTrust{{Attester: &credential.VerifierAttester{Issuer: "https://attester.example", JWKS: []byte(`{"keys":[]}`)}}}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("%s mutation changed attester roots: %+v, %v, want %+v", target, got, err, want)
			}
		})
	}
}
