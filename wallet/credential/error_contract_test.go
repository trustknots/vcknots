package credential_test

import (
	"errors"
	"testing"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
)

var errArgument = errors.New("test: argument fault")

func assertError(t *testing.T, err, want error) {
	t.Helper()
	if errors.Is(want, errArgument) {
		if err == nil {
			t.Fatal("argument fault succeeded")
		}
		for _, s := range []error{wallet.ErrConfig, credential.ErrRefused, credential.ErrMalformed, credential.ErrNoRule, credential.ErrFormat, credential.ErrAlgorithm, credential.ErrKeyResolution, credential.ErrBinding, credential.ErrTypes, credential.ErrNotYetValid, credential.ErrExpired, credential.ErrKeyBinding, credential.ErrRevoked, credential.ErrSuspended, credential.ErrUnchecked, credential.ErrNoReference, credential.ErrRawDigest, credential.ErrSchema, credential.ErrListRefused} {
			if errors.Is(err, s) {
				t.Fatalf("argument fault %v matches %v", err, s)
			}
		}
		return
	}
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
	if errors.Is(want, wallet.ErrConfig) {
		for _, expected := range []error{credential.ErrRefused, credential.ErrMalformed, credential.ErrNoRule, credential.ErrFormat, credential.ErrAlgorithm, credential.ErrKeyResolution, credential.ErrBinding, credential.ErrTypes, credential.ErrNotYetValid, credential.ErrExpired, credential.ErrKeyBinding, credential.ErrRevoked, credential.ErrSuspended, credential.ErrUnchecked, credential.ErrNoReference, credential.ErrRawDigest, credential.ErrSchema, credential.ErrListRefused} {
			if errors.Is(err, expected) {
				t.Fatalf("configuration matches expected sentinel %v: %v", expected, err)
			}
		}
	}
	if !errors.Is(want, wallet.ErrConfig) && errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("refusal matches ErrConfig: %v", err)
	}
}

func TestListRefusedIsNotStored(t *testing.T) {
	c := newFixture().mustAccept(t)
	refused, err := c.WithStatusCheck(credential.StatusCheck{Reference: ref, Meaning: credential.MeaningListRefused})
	assertError(t, err, credential.ErrListRefused)
	for _, check := range refused.StatusChecks() {
		if check.Meaning == credential.MeaningListRefused {
			t.Fatal("refused result carries MeaningListRefused as stored status")
		}
	}
}

func TestConfigurationBeforeReceived(t *testing.T) {
	f := newFixture()
	f.p.Issuers = append(f.p.Issuers, f.p.Issuers[0])
	_, err := credential.Accept(credential.ParsedCredential{}, f.v, nil, f.p, f.e, now)
	assertError(t, err, wallet.ErrConfig)
}
