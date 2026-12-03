package oid4vci

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

type offerFixture struct {
	client        *Client
	issuer        string
	offer         string
	metadata      string
	authorization string
	contentType   string
	status        int
	requests      []string
}

func newOfferFixture(t *testing.T) *offerFixture {
	t.Helper()
	x := &offerFixture{contentType: "application/json", status: http.StatusOK}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		x.requests = append(x.requests, r.URL.EscapedPath())
		w.Header().Set("Content-Type", x.contentType)
		w.WriteHeader(x.status)
		var body string
		switch r.URL.EscapedPath() {
		case "/offer":
			body = x.offer
		case "/.well-known/openid-credential-issuer/tenant":
			body = x.metadata
		case "/.well-known/oauth-authorization-server/tenant":
			body = x.authorization
		default:
			t.Errorf("unexpected endpoint %s", r.URL)
		}
		if _, err := fmt.Fprint(w, body); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	t.Cleanup(s.Close)
	x.issuer = s.URL + "/tenant"
	x.offer = fmt.Sprintf(`{"credential_issuer":%q,"credential_configuration_ids":["degree"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"one-use","tx_code":{"input_mode":"text","length":6,"description":"Read your letter"}}}}`, x.issuer)
	x.metadata = fmt.Sprintf(`{"credential_issuer":%q,"credential_endpoint":%q,"display":[{"name":"University","locale":"ja","logo":{"uri":"data:image/png;base64,AA","alt_text":"seal"}}],"credential_configurations_supported":{"degree":{"format":"dc+sd-jwt","scope":"degree","vct":"urn:degree","credential_metadata":{"display":[{"name":"Degree","locale":"en","description":"Graduation","background_color":"#000","text_color":"#fff"}],"claims":[{"path":["degrees",0,"name"],"display":[{"name":"Degree name","locale":"en"}]}]}}}}`, x.issuer, s.URL+"/credential")
	x.authorization = fmt.Sprintf(`{"issuer":%q,"token_endpoint":%q,"authorization_endpoint":%q,"grant_types_supported":["authorization_code","urn:ietf:params:oauth:grant-type:pre-authorized_code"]}`, x.issuer, s.URL+"/token", s.URL+"/authorize")
	hc := s.Client()
	hc.Timeout = time.Second
	var err error
	w, err := wallet.New(wallet.Options{Repository: mem.New(), PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}})
	if err != nil {
		t.Fatal(err)
	}
	x.client, err = New(w, hc, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func (x *offerFixture) receive(t *testing.T) (*Flow, error) {
	t.Helper()
	return x.client.ReceiveOffer(context.Background(), "haip-vci://?credential_offer="+url.QueryEscape(x.offer))
}

func TestReceiveOfferSchemeAgnostic(t *testing.T) {
	for _, scheme := range []string{"openid-credential-offer://", "haip-vci://", "https://wallet.example/offer"} {
		for _, byReference := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reference=%t", scheme, byReference), func(t *testing.T) {
				x := newOfferFixture(t)
				query := url.Values{"credential_offer": {x.offer}}
				if byReference {
					query = url.Values{"credential_offer_uri": {strings.TrimSuffix(x.issuer, "/tenant") + "/offer"}}
				}
				f, err := x.client.ReceiveOffer(context.Background(), scheme+"?"+query.Encode())
				if err != nil {
					t.Fatal(err)
				}
				if f.Offer().CredentialIssuer != x.issuer {
					t.Fatalf("wrong issuer: %+v", f.Offer())
				}
				want := []string{"/.well-known/openid-credential-issuer/tenant", "/.well-known/oauth-authorization-server/tenant"}
				if byReference {
					want = append([]string{"/offer"}, want...)
				}
				if !reflect.DeepEqual(x.requests, want) {
					t.Fatalf("requests %v, want %v", x.requests, want)
				}
			})
		}
	}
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
	if s.ConfigurationID != "degree" || s.CredentialIssuer != x.issuer || len(s.ClaimDisplay) != 1 || !reflect.DeepEqual(s.ClaimDisplay[0].Path, credential.ClaimPath{"degrees", 0, "name"}) || s.ClaimDisplay[0].Label != "Degree name" {
		t.Fatalf("incorrect issuance snapshot: %+v", s)
	}
	v.TxCode.Length = 99
	v.IssuerDisplay[0].Name = "changed"
	v.Configurations[0].Display[0].Name = "changed"
	v.Configurations[0].ID = "changed"
	if got := f.Offer(); got.TxCode.Length != 6 || got.IssuerDisplay[0].Name != "University" || got.Configurations[0].ID != "degree" || got.Configurations[0].Display[0].Name != "Degree" {
		t.Fatalf("view aliases Flow: %+v", got)
	}
	x.offer = strings.Replace(x.offer, `"input_mode":"text","length":6,"description":"Read your letter"`, "", 1)
	f, err = x.receive(t)
	if err != nil {
		t.Fatal(err)
	}
	if f.Offer().TxCode.InputMode != "numeric" || f.Offer().TxCode.Length != 0 {
		t.Fatalf("tx_code defaults: %+v", f.Offer().TxCode)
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
			x.offer = strings.Replace(x.offer, tc.old, tc.replacement, 1)
			_, err := x.receive(t)
			if !errors.Is(err, ErrMalformed) || errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("want malformed, got %v", err)
			}
			if !tc.network && len(x.requests) != 0 {
				t.Fatalf("invalid offer fetched %v", x.requests)
			}
		})
	}
}

func TestOfferURLRefusals(t *testing.T) {
	x := newOfferFixture(t)
	for _, raw := range []string{"", "haip-vci://", "haip-vci://?credential_offer=", "haip-vci://?credential_offer_uri=", "haip-vci://?credential_offer=x&credential_offer_uri=y", "haip-vci://?credential_offer=x&credential_offer=y", "haip-vci://?credential_offer_uri=x&credential_offer_uri=y", "haip-vci://?credential_offer=%zz", "haip-vci://?credential_offer=x;bad=y", "haip-vci://?credential_offer=x#part", "haip-vci://?credential_offer=null", "haip-vci://?credential_offer=[]"} {
		if _, err := x.client.ReceiveOffer(context.Background(), raw); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: want malformed, got %v", raw, err)
		}
	}
	if len(x.requests) != 0 {
		t.Fatalf("invalid URL caused requests: %v", x.requests)
	}
}

func TestNewRefusals(t *testing.T) {
	for _, tc := range []struct {
		w *wallet.Wallet
		c *http.Client
	}{{nil, &http.Client{}}, {&wallet.Wallet{}, &http.Client{}}, {&wallet.Wallet{}, nil}} {
		if _, err := New(tc.w, tc.c, Options{}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("want config: %v", err)
		}
	}
}

func TestOfferGrantChoice(t *testing.T) {
	for _, both := range []bool{false, true} {
		t.Run(fmt.Sprintf("both=%t", both), func(t *testing.T) {
			x := newOfferFixture(t)
			if both {
				x.offer = strings.Replace(x.offer, `"grants":{`, `"grants":{"authorization_code":{},`, 1)
			}
			x.authorization = fmt.Sprintf(`{"issuer":%q,"token_endpoint":%q,"grant_types_supported":[%q]}`, x.issuer, strings.TrimSuffix(x.issuer, "/tenant")+"/token", preAuthorizedCode)
			f, err := x.receive(t)
			if err != nil {
				t.Fatal(err)
			}
			if f.Offer().Grant != preAuthorizedCode {
				t.Fatalf("chosen grant: %q", f.Offer().Grant)
			}
			if _, err := f.BeginAuthorization(context.Background()); !errors.Is(err, ErrState) {
				t.Fatalf("authorization_code admitted after choosing pre-authorized_code: %v", err)
			}
			if err := f.RequestToken(context.Background(), "123456"); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("chosen grant refused: %v", err)
			}
		})
	}
}

func TestConstructorNilPorts(t *testing.T) {
	x := newOfferFixture(t)
	if _, err := NewWithIssuances(x.client.issuances, x.client.http, Options{}); err != nil {
		t.Fatalf("absent optional ports: %v", err)
	}
	for name, o := range map[string]Options{
		"keys":            {Keys: (*generationStore)(nil)},
		"wallet attester": {WalletAttester: walletAttestFunc(nil)},
		"key attester":    {KeyAttester: keyAttestFunc(nil)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewWithIssuances(x.client.issuances, x.client.http, o); !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("typed nil: %v, want ErrConfig", err)
			}
		})
	}
}
