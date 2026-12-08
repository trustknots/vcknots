package trust_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/trust"
)

func TestRootOfTrustValidate(t *testing.T) {
	federation := &trust.FederationAnchor{EntityID: "https://federation.example", JWKS: []byte(`{"keys":[]}`)}
	attester := &trust.VerifierAttester{Issuer: "https://attester.example", JWKS: []byte(`{"keys":[]}`)}
	for _, purpose := range []struct {
		name  string
		value trust.Purpose
	}{
		{"issuer keys", trust.PurposeIssuerKeys},
		{"status lists", trust.PurposeStatusLists},
		{"verifiers", trust.PurposeVerifiers},
	} {
		for _, tt := range []struct {
			name string
			root trust.Root
			want error
		}{
			{"no root", trust.Root{}, errconfig.ErrConfig},
			{"certificate", trust.Root{Certificate: []byte{1}}, nil},
			{"empty certificate material", trust.Root{Certificate: []byte{}}, errconfig.ErrConfig},
			{"federation", trust.Root{Federation: federation}, nil},
			{"attester", trust.Root{Attester: attester}, nil},
			{"certificate and federation", trust.Root{Certificate: []byte{1}, Federation: federation}, errconfig.ErrConfig},
		} {
			t.Run(purpose.name+"/"+tt.name, func(t *testing.T) {
				want := tt.want
				if tt.root.Attester != nil && purpose.value != trust.PurposeVerifiers {
					want = errconfig.ErrConfig
				}
				if err := tt.root.Validate(purpose.value); !errors.Is(err, want) {
					t.Fatalf("Validate(%d) = %v, want %v", purpose.value, err, want)
				}
			})
		}
	}
	for _, tt := range []struct {
		name string
		root trust.Root
	}{
		{"certificate and attester", trust.Root{Certificate: []byte{1}, Attester: attester}},
		{"federation and attester", trust.Root{Federation: federation, Attester: attester}},
		{"all root kinds", trust.Root{Certificate: []byte{1}, Federation: federation, Attester: attester}},
		{"empty attester issuer", trust.Root{Attester: &trust.VerifierAttester{JWKS: attester.JWKS}}},
		{"empty attester JWKS", trust.Root{Attester: &trust.VerifierAttester{Issuer: attester.Issuer}}},
		{"whitespace attester JWKS", trust.Root{Attester: &trust.VerifierAttester{Issuer: attester.Issuer, JWKS: []byte(" \t\r\n")}}},
	} {
		t.Run("verifiers/"+tt.name, func(t *testing.T) {
			if err := tt.root.Validate(trust.PurposeVerifiers); !errors.Is(err, errconfig.ErrConfig) {
				t.Fatalf("Validate(PurposeVerifiers) = %v, want ErrConfig", err)
			}
		})
	}
}

func TestPurposeString(t *testing.T) {
	for _, tc := range []struct {
		purpose trust.Purpose
		want    string
	}{
		{trust.PurposeIssuerKeys, "issuer keys"},
		{trust.PurposeStatusLists, "status lists"},
		{trust.PurposeVerifiers, "verifiers"},
		{trust.Purpose(99), "Purpose(99)"},
	} {
		if got := tc.purpose.String(); got != tc.want {
			t.Errorf("purpose %d = %q, want %q", tc.purpose, got, tc.want)
		}
	}
}

func TestPurposeWireNames(t *testing.T) {
	for _, test := range []struct {
		purpose trust.Purpose
		wire    string
	}{
		{trust.PurposeIssuerKeys, `"issuer_keys"`},
		{trust.PurposeStatusLists, `"status_lists"`},
		{trust.PurposeVerifiers, `"verifiers"`},
	} {
		data, err := json.Marshal(test.purpose)
		if err != nil || string(data) != test.wire {
			t.Fatalf("Marshal(%v) = %s, %v; want %s", test.purpose, data, err, test.wire)
		}
		var got trust.Purpose
		if err := json.Unmarshal(data, &got); err != nil || got != test.purpose {
			t.Fatalf("Unmarshal(%s) = %v, %v; want %v", data, got, err, test.purpose)
		}
	}
	for _, invalid := range []string{`"bogus"`, `1`} {
		got := trust.PurposeVerifiers
		if err := json.Unmarshal([]byte(invalid), &got); err == nil || got != trust.PurposeVerifiers {
			t.Errorf("Unmarshal(%s) = %v, %v; want refusal without changing the purpose", invalid, got, err)
		}
	}
	if _, err := json.Marshal(trust.Purpose(99)); err == nil {
		t.Fatal("Marshal accepted an undefined purpose")
	}
}

func FuzzPurposeText(f *testing.F) {
	for _, wire := range []string{"issuer_keys", "status_lists", "verifiers", ""} {
		f.Add([]byte(wire))
	}
	f.Fuzz(func(t *testing.T, wire []byte) {
		var purpose trust.Purpose
		if err := purpose.UnmarshalText(wire); err != nil {
			return
		}
		encoded, err := purpose.MarshalText()
		if err != nil || !bytes.Equal(encoded, wire) {
			t.Fatalf("purpose round trip = %q, %v; want %q", encoded, err, wire)
		}
	})
}
