package redirecturi_test

import (
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/redirecturi"
)

var _ oid4vp.VerifierAuthenticator = redirecturi.Authenticator{}

func TestRedirectURIClientIDMustEqualResponseURI(t *testing.T) {
	endpoint := "https://verifier.example/cb"
	for _, response := range []string{endpoint, "https://other.example/collect", "https://verifier.example/other", ""} {
		t.Run(response, func(t *testing.T) {
			s := oid4vp.SignedRequest{ClientID: "redirect_uri:" + endpoint, ResponseURI: response}
			a, err := (redirecturi.Authenticator{}).Authenticate(t.Context(), s, credential.VerificationTime{})
			if response == endpoint {
				if err != nil || a.ClientID != s.ClientID || a.Prefix != presentation.PrefixRedirectURI || len(a.Identity) != 0 {
					t.Fatalf("authentication = %+v %v", a, err)
				}
			} else if !errors.Is(err, presentation.ErrUnauthenticated) {
				t.Fatalf("unbound response endpoint accepted: %v", err)
			}
		})
	}
}

func TestRedirectURIRefusesSignedAndOtherPrefixes(t *testing.T) {
	for _, s := range []oid4vp.SignedRequest{{ClientID: "x509_hash:verifier", ResponseURI: "https://verifier.example/cb"}, {ClientID: "redirect_uri:", ResponseURI: ""}, {ClientID: "redirect_uri:https://verifier.example/cb", ResponseURI: "https://verifier.example/cb", SigningInput: []byte("e30.e30")}, {ClientID: "redirect_uri:https://verifier.example/cb", ResponseURI: "https://verifier.example/cb", SigningInput: []byte("input")}, {ClientID: "redirect_uri:https://verifier.example/cb", ResponseURI: "https://verifier.example/cb", Signature: []byte("signature")}} {
		if _, err := (redirecturi.Authenticator{}).Authenticate(t.Context(), s, credential.VerificationTime{}); !errors.Is(err, presentation.ErrUnauthenticated) {
			t.Fatalf("request %+v accepted: %v", s, err)
		}
	}
}
