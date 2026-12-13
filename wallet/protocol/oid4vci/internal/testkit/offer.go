// Package testkit provides the issuer fixtures used by OID4VCI tests.
package testkit

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

// OfferIssuer serves a credential offer and its two discovery documents over TLS.
type OfferIssuer struct {
	HTTPClient    *http.Client
	Issuer        string
	Offer         string
	Metadata      string
	Authorization string
	ContentType   string
	Status        int
	Requests      []string
}

// NewOfferIssuer starts a TLS server for a pre-authorized offer.
func NewOfferIssuer(t testing.TB) *OfferIssuer {
	t.Helper()
	x := &OfferIssuer{ContentType: "application/json", Status: http.StatusOK}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		x.Requests = append(x.Requests, r.URL.EscapedPath())
		w.Header().Set("Content-Type", x.ContentType)
		w.WriteHeader(x.Status)
		var body string
		switch r.URL.EscapedPath() {
		case "/offer":
			body = x.Offer
		case "/.well-known/openid-credential-issuer/tenant":
			body = x.Metadata
		case "/.well-known/oauth-authorization-server/tenant":
			body = x.Authorization
		default:
			t.Errorf("unexpected endpoint %s", r.URL)
		}
		if _, err := fmt.Fprint(w, body); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	t.Cleanup(s.Close)
	x.Issuer = s.URL + "/tenant"
	x.Offer = fmt.Sprintf(`{"credential_issuer":%q,"credential_configuration_ids":["degree"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"one-use","tx_code":{"input_mode":"text","length":6,"description":"Read your letter"}}}}`, x.Issuer)
	x.Metadata = fmt.Sprintf(`{"credential_issuer":%q,"credential_endpoint":%q,"display":[{"name":"University","locale":"ja","logo":{"uri":"data:image/png;base64,AA","alt_text":"seal"}}],"credential_configurations_supported":{"degree":{"format":"dc+sd-jwt","scope":"degree","vct":"urn:degree","credential_metadata":{"display":[{"name":"Degree","locale":"en","description":"Graduation","background_color":"#000","text_color":"#fff"}],"claims":[{"path":["degrees",0,"name"],"display":[{"name":"Degree name","locale":"en"}]}]}}}}`, x.Issuer, s.URL+"/credential")
	x.Authorization = fmt.Sprintf(`{"issuer":%q,"token_endpoint":%q,"authorization_endpoint":%q,"grant_types_supported":["authorization_code","urn:ietf:params:oauth:grant-type:pre-authorized_code"]}`, x.Issuer, s.URL+"/token", s.URL+"/authorize")
	x.HTTPClient = s.Client()
	x.HTTPClient.Timeout = time.Second
	return x
}

// NewSDJWTWallet constructs a wallet that can receive SD-JWT VC offers.
func NewSDJWTWallet(t testing.TB, hc *http.Client) *wallet.Wallet {
	t.Helper()
	metadata, err := sdjwtvc.NewHTTPTypeMetadata(hc)
	if err != nil {
		t.Fatal(err)
	}
	format, err := sdjwtvc.New(sdjwtvc.Options{TypeMetadata: metadata})
	if err != nil {
		t.Fatal(err)
	}
	w, err := wallet.New(wallet.Options{
		Repository: mem.New(), Formats: []wallet.Format{format},
		CredentialPolicy:   credential.Policy{Formats: []string{format.ID()}},
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash, presentation.PrefixRedirectURI}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// OfferURL returns the inline offer link with the issuer's current payload.
func (x *OfferIssuer) OfferURL() string {
	return "haip-vci://?credential_offer=" + url.QueryEscape(x.Offer)
}
