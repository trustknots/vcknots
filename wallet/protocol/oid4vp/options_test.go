package oid4vp_test

import (
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/redirecturi"
)

func TestResponseModes(t *testing.T) {
	f := newExchangeFixture(t)
	modes := []string{"direct_post.jwt"}
	o := oid4vp.Options{HTTPClient: f.http, ResponseModes: modes, Authenticators: []oid4vp.VerifierAuthenticator{redirecturi.Authenticator{}}}
	c, err := oid4vp.New(f.wallet, o)
	if err != nil {
		t.Fatal(err)
	}
	modes[0] = "direct_post"
	if _, err := c.ReceiveRequest(t.Context(), "openid4vp://?"+f.values(t, "direct_post").Encode()); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("caller mutation weakened response policy: %v", err)
	}
	for _, mode := range []string{"", "fragment", "direct_post.unknown"} {
		o.ResponseModes = []string{mode}
		if _, err := oid4vp.New(f.wallet, o); !errors.Is(err, wallet.ErrConfig) {
			t.Errorf("unsupported mode %q: %v", mode, err)
		}
	}
}
