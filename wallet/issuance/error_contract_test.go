package issuance_test

import (
	"errors"
	"testing"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
)

var errArgument = errors.New("test: argument fault")

func assertError(t *testing.T, err, want error) {
	t.Helper()
	if errors.Is(want, errArgument) {
		if err == nil {
			t.Fatal("argument fault succeeded")
		}
		for _, s := range []error{wallet.ErrConfig, issuance.ErrMalformed, issuance.ErrTransition, issuance.ErrTooEarly, issuance.ErrBoundKey, issuance.ErrBatch, credential.ErrRefused, credential.ErrSchema} {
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
		for _, expected := range []error{issuance.ErrMalformed, issuance.ErrTransition, issuance.ErrTooEarly, issuance.ErrBoundKey, issuance.ErrBatch, credential.ErrRefused, credential.ErrSchema} {
			if errors.Is(err, expected) {
				t.Fatalf("configuration matches expected sentinel %v: %v", expected, err)
			}
		}
	}
	if !errors.Is(want, wallet.ErrConfig) && errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("refusal matches ErrConfig: %v", err)
	}
}
