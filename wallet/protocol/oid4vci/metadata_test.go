package oid4vci

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/testkit"
)

type offerFixture struct {
	*testkit.OfferIssuer
	client *Client
}

func newOfferFixture(t *testing.T) *offerFixture {
	t.Helper()
	x := testkit.NewOfferIssuer(t)
	w := testkit.NewSDJWTWallet(t, x.HTTPClient)
	c, err := New(w, Options{HTTPClient: x.HTTPClient})
	if err != nil {
		t.Fatal(err)
	}
	return &offerFixture{OfferIssuer: x, client: c}
}

func (x *offerFixture) receive(t *testing.T) (*Flow, error) {
	t.Helper()
	return x.client.ReceiveOffer(context.Background(), x.OfferURL())
}

func TestOfferView(t *testing.T) {
	x := newOfferFixture(t)
	f, err := x.receive(t)
	if err != nil {
		t.Fatal(err)
	}
	v := f.Offer()
	if v.Grant != preAuthorizedCode || len(v.IssuerDisplay) != 1 || v.IssuerDisplay[0].Name != "University" || v.IssuerDisplay[0].LogoAltText != "seal" || len(v.Configurations) != 1 || v.Configurations[0].ID != "degree" || v.Configurations[0].Format != "dc+sd-jwt" || v.Configurations[0].Display[0].Name != "Degree" || v.TxCode == nil || *v.TxCode != (TxCodeView{InputMode: "text", Length: 6, Description: "Read your letter"}) {
		t.Fatalf("incorrect consent view: %+v", v)
	}
	s := f.snapshots["degree"]
	if s.ConfigurationID != "degree" || s.CredentialIssuer != x.Issuer || len(s.ClaimDisplay) != 1 || !reflect.DeepEqual(s.ClaimDisplay[0].Path, credential.ClaimPath{"degrees", 0, "name"}) || s.ClaimDisplay[0].Label != "Degree name" {
		t.Fatalf("incorrect issuance snapshot: %+v", s)
	}
	v.TxCode.Length = 99
	v.IssuerDisplay[0].Name = "changed"
	v.Configurations[0].Display[0].Name = "changed"
	v.Configurations[0].ID = "changed"
	if got := f.Offer(); got.TxCode.Length != 6 || got.IssuerDisplay[0].Name != "University" || got.Configurations[0].ID != "degree" || got.Configurations[0].Display[0].Name != "Degree" {
		t.Fatalf("view aliases Flow: %+v", got)
	}
	x.Offer = strings.Replace(x.Offer, `"input_mode":"text","length":6,"description":"Read your letter"`, "", 1)
	f, err = x.receive(t)
	if err != nil {
		t.Fatal(err)
	}
	if f.Offer().TxCode.InputMode != "numeric" || f.Offer().TxCode.Length != 0 {
		t.Fatalf("tx_code defaults: %+v", f.Offer().TxCode)
	}
}

func TestClaimDisplayWithoutName(t *testing.T) {
	x := newOfferFixture(t)
	x.Metadata = strings.Replace(x.Metadata, `"name":"Degree name",`, "", 1)
	f, err := x.receive(t)
	if err != nil {
		t.Fatal(err)
	}
	claims := f.snapshots["degree"].ClaimDisplay
	if len(claims) != 1 || claims[0].Label != "" || claims[0].Locale != "en" {
		t.Fatalf("unnamed claim display lost its metadata: %+v", claims)
	}
}

func TestMetadataURL(t *testing.T) {
	const host = "https://issuer.example"
	for _, tc := range []struct{ path, asPath string }{
		{"", ""},
		{"/", ""},
		{"/a/b", "/a/b"},
		{"/a/b/", "/a/b"},
		{"/a%2Fb", "/a%2Fb"},
		{"/a%2F", "/a%2F"},
		{"/a%2F/", "/a%2F"},
	} {
		for _, endpoint := range []struct{ name, path string }{
			{"openid-credential-issuer", tc.path},
			{"oauth-authorization-server", tc.asPath},
		} {
			want := host + "/.well-known/" + endpoint.name + endpoint.path
			got, err := metadataURL(metadataLocation{Issuer: host + tc.path, Name: endpoint.name})
			if err != nil || got != want {
				t.Errorf("%s for issuer %q = %q, %v; want %q", endpoint.name, host+tc.path, got, err, want)
			}
		}
	}
	_, err := metadataURL(metadataLocation{Issuer: "https://issuer.example/%zz", Name: "openid-credential-issuer"})
	var cause *url.Error
	if !errors.Is(err, ErrMalformed) || !errors.As(err, &cause) {
		t.Errorf("malformed metadata URL: got %v, want ErrMalformed wrapping *url.Error", err)
	}
}

func TestAuthorizationCodeMetadata(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		for _, support := range []bool{false, true} {
			t.Run(fmt.Sprintf("explicit=%t/support=%t", explicit, support), func(t *testing.T) {
				x := newOfferFixture(t)
				x.Offer = fmt.Sprintf(`{"credential_issuer":%q,"credential_configuration_ids":["degree"]}`, x.Issuer)
				if explicit {
					x.Offer = strings.TrimSuffix(x.Offer, "}") + `,"grants":{"authorization_code":{}}}`
				}
				x.Authorization = fmt.Sprintf(`{"issuer":%q,"token_endpoint":%q,"authorization_endpoint":%q,"authorization_response_iss_parameter_supported":%t}`, x.Issuer, strings.TrimSuffix(x.Issuer, "/tenant")+"/token", strings.TrimSuffix(x.Issuer, "/tenant")+"/authorize", support)
				f, err := x.receive(t)
				if err != nil {
					t.Fatal(err)
				}
				if f.authorization.IssuerParameterSupported != support {
					t.Fatalf("issuer parameter support: %t", f.authorization.IssuerParameterSupported)
				}
				original := x.Authorization
				x.Authorization = strings.Replace(original, `"authorization_endpoint":`, `"authorization_endpoint":"","ignored":`, 1)
				if _, err := x.receive(t); !errors.Is(err, ErrMalformed) {
					t.Fatalf("missing authorization_endpoint: %v", err)
				}
				x.Authorization = strings.Replace(original, `"token_endpoint":`, `"grant_types_supported":["client_credentials"],"token_endpoint":`, 1)
				if _, err := x.receive(t); !errors.Is(err, errors.ErrUnsupported) {
					t.Fatalf("authorization_code unsupported: %v", err)
				}
			})
		}
	}
}
