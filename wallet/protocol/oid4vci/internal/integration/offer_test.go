package integration_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/mdoc"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/testkit"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

const (
	authorizationCode = "authorization_code"
	preAuthorizedCode = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
)

type offerFixture struct {
	*testkit.OfferIssuer
	client *oid4vci.Client
}

func newOfferFixture(t *testing.T) *offerFixture {
	t.Helper()
	x := testkit.NewOfferIssuer(t)
	w := testkit.NewSDJWTWallet(t, x.HTTPClient)
	c, err := oid4vci.New(w, oid4vci.Options{HTTPClient: x.HTTPClient})
	if err != nil {
		t.Fatal(err)
	}
	return &offerFixture{OfferIssuer: x, client: c}
}

func TestReceiveOfferSchemeAgnostic(t *testing.T) {
	for _, scheme := range []string{"openid-credential-offer://", "haip-vci://", "https://wallet.example/offer"} {
		for _, byReference := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reference=%t", scheme, byReference), func(t *testing.T) {
				x := newOfferFixture(t)
				query := url.Values{"credential_offer": {x.Offer}}
				if byReference {
					query = url.Values{"credential_offer_uri": {strings.TrimSuffix(x.Issuer, "/tenant") + "/offer"}}
				}
				f, err := x.client.ReceiveOffer(context.Background(), scheme+"?"+query.Encode())
				if err != nil {
					t.Fatal(err)
				}
				if f.Offer().CredentialIssuer != x.Issuer {
					t.Fatalf("wrong issuer: %+v", f.Offer())
				}
				want := []string{"/.well-known/openid-credential-issuer/tenant", "/.well-known/oauth-authorization-server/tenant"}
				if byReference {
					want = append([]string{"/offer"}, want...)
				}
				if !reflect.DeepEqual(x.Requests, want) {
					t.Fatalf("requests %v, want %v", x.Requests, want)
				}
			})
		}
	}
}

func TestUnavailableOfferFormatStopsBeforeAuthorizationDiscovery(t *testing.T) {
	for _, flow := range []string{"Wallet initiated", "Issuer initiated"} {
		t.Run(flow, func(t *testing.T) {
			x := newOfferFixture(t)
			x.Metadata = strings.Replace(x.Metadata, "dc+sd-jwt", "mso_mdoc", 1)
			var err error
			if flow == "Wallet initiated" {
				_, err = x.client.BeginIssuance(t.Context(), oid4vci.IssuanceRequest{CredentialIssuer: x.Issuer, ConfigurationIDs: []string{"degree"}})
			} else {
				_, err = x.client.ReceiveOffer(t.Context(), x.OfferURL())
			}
			if !errors.Is(err, credential.ErrFormat) {
				t.Fatalf("issuance of unavailable format returned %v", err)
			}
			if want := []string{"/.well-known/openid-credential-issuer/tenant"}; !reflect.DeepEqual(x.Requests, want) {
				t.Fatalf("requests %v, want %v", x.Requests, want)
			}
		})
	}
}

func TestMdocOfferRequiresDocumentTypeBeforeAuthorizationDiscovery(t *testing.T) {
	x := testkit.NewOfferIssuer(t)
	x.Metadata = strings.Replace(x.Metadata, "dc+sd-jwt", "mso_mdoc", 1)
	w, err := wallet.New(wallet.Options{
		Repository: mem.New(), Formats: []wallet.Format{mdoc.Format{}},
		CredentialPolicy:   credential.Policy{Formats: []string{"mso_mdoc"}},
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := oid4vci.New(w, oid4vci.Options{HTTPClient: x.HTTPClient})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReceiveOffer(t.Context(), x.OfferURL()); !errors.Is(err, oid4vci.ErrMalformed) {
		t.Fatalf("mdoc offer with missing doctype returned %v", err)
	}
	if want := []string{"/.well-known/openid-credential-issuer/tenant"}; !reflect.DeepEqual(x.Requests, want) {
		t.Fatalf("requests %v, want %v", x.Requests, want)
	}
}

func TestRestoredOfferCannotExchangeCodeForUnavailableFormat(t *testing.T) {
	x := newOfferFixture(t)
	f, err := x.client.ReceiveOffer(t.Context(), x.OfferURL())
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	w, err := wallet.New(wallet.Options{Repository: mem.New(), PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := oid4vci.New(w, oid4vci.Options{HTTPClient: x.HTTPClient})
	if err != nil {
		t.Fatal(err)
	}
	x.Requests = nil
	restored, err := c.Restore(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.RequestToken(t.Context(), "abcdef"); !errors.Is(err, credential.ErrFormat) {
		t.Fatalf("restored offer requested a token for an unavailable format: %v", err)
	}
	if len(x.Requests) != 0 {
		t.Fatalf("restored offer made a request: %v", x.Requests)
	}
}

func TestOfferRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, old, replacement string
		network                bool
	}{
		{"issuer query", `/tenant`, `/tenant?x=1`, false},
		{"issuer empty query", `/tenant`, `/tenant?`, false},
		{"issuer fragment", `/tenant`, `/tenant#part`, false},
		{"issuer empty fragment", `/tenant`, `/tenant#`, false},
		{"duplicate configuration", `["degree"]`, `["degree","degree"]`, false},
		{"unknown configuration", `["degree"]`, `["other"]`, true},
		{"empty configuration", `["degree"]`, `[]`, false},
		{"wrong tx mode", `"text"`, `"password"`, false},
		{"negative length", `"length":6`, `"length":-1`, false},
		{"missing pre-code", `"one-use"`, `""`, false},
		{"null tx_code", `{"input_mode":"text","length":6,"description":"Read your letter"}`, `null`, false},
		{"wrong field type", `["degree"]`, `"degree"`, false},
		{"duplicate JSON", `"credential_issuer":`, `"credential_issuer":"other","credential_issuer":`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newOfferFixture(t)
			x.Offer = strings.Replace(x.Offer, tc.old, tc.replacement, 1)
			_, err := x.client.ReceiveOffer(t.Context(), x.OfferURL())
			if !errors.Is(err, oid4vci.ErrMalformed) || errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("want malformed, got %v", err)
			}
			if !tc.network && len(x.Requests) != 0 {
				t.Fatalf("invalid offer fetched %v", x.Requests)
			}
		})
	}
}

func TestOfferURLRefusals(t *testing.T) {
	x := newOfferFixture(t)
	for _, raw := range []string{"", "haip-vci://", "haip-vci://?credential_offer=", "haip-vci://?credential_offer_uri=", "haip-vci://?credential_offer=x&credential_offer_uri=y", "haip-vci://?credential_offer=x&credential_offer=y", "haip-vci://?credential_offer_uri=x&credential_offer_uri=y", "haip-vci://?credential_offer=%zz", "haip-vci://?credential_offer=x;bad=y", "haip-vci://?credential_offer=x#part", "haip-vci://?credential_offer=null", "haip-vci://?credential_offer=[]"} {
		if _, err := x.client.ReceiveOffer(context.Background(), raw); !errors.Is(err, oid4vci.ErrMalformed) {
			t.Errorf("%q: want malformed, got %v", raw, err)
		}
	}
	if len(x.Requests) != 0 {
		t.Fatalf("invalid URL caused requests: %v", x.Requests)
	}
}

func TestNewRefusals(t *testing.T) {
	for _, tc := range []struct {
		w *wallet.Wallet
		c *http.Client
	}{{nil, &http.Client{}}, {&wallet.Wallet{}, &http.Client{}}, {&wallet.Wallet{}, nil}} {
		if _, err := oid4vci.New(tc.w, oid4vci.Options{HTTPClient: tc.c}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("want config: %v", err)
		}
	}
}

func TestOfferGrantChoice(t *testing.T) {
	for _, both := range []bool{false, true} {
		t.Run(fmt.Sprintf("both=%t", both), func(t *testing.T) {
			x := newOfferFixture(t)
			if both {
				x.Offer = strings.Replace(x.Offer, `"grants":{`, `"grants":{"authorization_code":{},`, 1)
			}
			x.Authorization = fmt.Sprintf(`{"issuer":%q,"token_endpoint":%q,"grant_types_supported":[%q]}`, x.Issuer, strings.TrimSuffix(x.Issuer, "/tenant")+"/token", preAuthorizedCode)
			f, err := x.client.ReceiveOffer(t.Context(), x.OfferURL())
			if err != nil {
				t.Fatal(err)
			}
			if f.Offer().Grant != preAuthorizedCode {
				t.Fatalf("chosen grant: %q", f.Offer().Grant)
			}
			if _, err := f.BeginAuthorization(context.Background()); !errors.Is(err, oid4vci.ErrState) {
				t.Fatalf("authorization_code admitted after choosing pre-authorized_code: %v", err)
			}
			if err := f.RequestToken(context.Background(), "123456"); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("chosen grant refused: %v", err)
			}
		})
	}
}

func TestDraftWireRefused(t *testing.T) {
	for _, tc := range []struct {
		name, field             string
		metadata, config, grant bool
	}{
		{"offer credentials", `"credentials":[],`, false, false, false},
		{"old PIN", `"user_pin_required":false,`, false, false, true},
		{"supported credentials", `"credentials_supported":[],`, true, false, false},
		{"embedded signed metadata", `"signed_metadata":"jwt",`, true, false, false},
		{"batch endpoint", `"batch_credential_endpoint":"https://issuer.example/batch",`, true, false, false},
		{"configuration display", `"display":[],`, true, true, false},
		{"configuration claims", `"claims":{},`, true, true, false},
		{"configuration order", `"order":[],`, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newOfferFixture(t)
			switch {
			case tc.config:
				x.Metadata = strings.Replace(x.Metadata, `"degree":{`, `"degree":{`+tc.field, 1)
			case tc.metadata:
				x.Metadata = "{" + tc.field + x.Metadata[1:]
			case tc.grant:
				x.Offer = strings.Replace(x.Offer, `"pre-authorized_code":`, tc.field+`"pre-authorized_code":`, 1)
			default:
				x.Offer = "{" + tc.field + x.Offer[1:]
			}
			if _, err := x.client.ReceiveOffer(t.Context(), x.OfferURL()); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("draft wire accepted: %v", err)
			}
		})
	}
}
