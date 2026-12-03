package credential_test

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
)

func TestRootOfTrustValidate(t *testing.T) {
	federation := &credential.FederationTrustAnchor{EntityID: "https://federation.example", JWKS: []byte(`{"keys":[]}`)}
	attester := &credential.VerifierAttester{Issuer: "https://attester.example", JWKS: []byte(`{"keys":[]}`)}
	for _, purpose := range []struct {
		name  string
		value credential.TrustPurpose
	}{
		{"issuer keys", credential.TrustPurposeIssuerKeys},
		{"status lists", credential.TrustPurposeStatusLists},
		{"verifiers", credential.TrustPurposeVerifiers},
	} {
		for _, tt := range []struct {
			name string
			root credential.RootOfTrust
			want error
		}{
			{"no root", credential.RootOfTrust{}, wallet.ErrConfig},
			{"certificate", credential.RootOfTrust{Certificate: []byte{1}}, nil},
			{"empty certificate material", credential.RootOfTrust{Certificate: []byte{}}, wallet.ErrConfig},
			{"federation", credential.RootOfTrust{Federation: federation}, nil},
			{"attester", credential.RootOfTrust{Attester: attester}, nil},
			{"certificate and federation", credential.RootOfTrust{Certificate: []byte{1}, Federation: federation}, wallet.ErrConfig},
		} {
			t.Run(purpose.name+"/"+tt.name, func(t *testing.T) {
				want := tt.want
				if tt.root.Attester != nil && purpose.value != credential.TrustPurposeVerifiers {
					want = wallet.ErrConfig
				}
				if err := tt.root.Validate(purpose.value); !errors.Is(err, want) {
					t.Fatalf("Validate(%d) = %v, want %v", purpose.value, err, want)
				}
			})
		}
	}
	for _, tt := range []struct {
		name string
		root credential.RootOfTrust
	}{
		{"certificate and attester", credential.RootOfTrust{Certificate: []byte{1}, Attester: attester}},
		{"federation and attester", credential.RootOfTrust{Federation: federation, Attester: attester}},
		{"all root kinds", credential.RootOfTrust{Certificate: []byte{1}, Federation: federation, Attester: attester}},
		{"empty attester issuer", credential.RootOfTrust{Attester: &credential.VerifierAttester{JWKS: attester.JWKS}}},
		{"empty attester JWKS", credential.RootOfTrust{Attester: &credential.VerifierAttester{Issuer: attester.Issuer}}},
		{"whitespace attester JWKS", credential.RootOfTrust{Attester: &credential.VerifierAttester{Issuer: attester.Issuer, JWKS: []byte(" \t\r\n")}}},
	} {
		t.Run("verifiers/"+tt.name, func(t *testing.T) {
			if err := tt.root.Validate(credential.TrustPurposeVerifiers); !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("Validate(TrustPurposeVerifiers) = %v, want ErrConfig", err)
			}
		})
	}
}

func TestTrustPurposeString(t *testing.T) {
	for _, tc := range []struct {
		purpose credential.TrustPurpose
		want    string
	}{
		{credential.TrustPurposeIssuerKeys, "issuer keys"},
		{credential.TrustPurposeStatusLists, "status lists"},
		{credential.TrustPurposeVerifiers, "verifiers"},
		{credential.TrustPurpose(99), "TrustPurpose(99)"},
	} {
		if got := tc.purpose.String(); got != tc.want {
			t.Errorf("purpose %d = %q, want %q", tc.purpose, got, tc.want)
		}
	}
}

func TestPolicyNegativeClockSkew(t *testing.T) {
	if err := (credential.Policy{ClockSkew: -time.Nanosecond}).Validate(); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("Validate = %v, want ErrConfig", err)
	}
}

func TestValidateClockSkew(t *testing.T) {
	for _, tc := range []struct {
		skew time.Duration
		want error
	}{
		{math.MinInt64, wallet.ErrConfig},
		{-time.Nanosecond, wallet.ErrConfig},
		{0, nil},
		{time.Nanosecond, nil},
		{math.MaxInt64, nil},
	} {
		if err := credential.ValidateClockSkew(tc.skew); !errors.Is(err, tc.want) {
			t.Fatalf("ValidateClockSkew(%s) = %v; want %v", tc.skew, err, tc.want)
		}
	}
}

func TestVerificationTimeValidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		time credential.VerificationTime
		want error
	}{
		{"zero", credential.VerificationTime{}, wallet.ErrConfig},
		{"negative skew", credential.VerificationTime{Now: time.Unix(1, 0), ClockSkew: -time.Nanosecond}, wallet.ErrConfig},
		{"zero skew", credential.VerificationTime{Now: time.Unix(1, 0)}, nil},
		{"positive skew", credential.VerificationTime{Now: time.Unix(1, 0), ClockSkew: time.Second}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.time.Validate(); tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("Validate = %v, want %v", err, tc.want)
			}
		})
	}
	err := (credential.VerificationTime{ClockSkew: -time.Nanosecond}).Validate()
	if !errors.Is(err, wallet.ErrConfig) || !strings.Contains(err.Error(), "verification time is required") {
		t.Fatalf("missing instant must precede negative skew: %v", err)
	}
}
