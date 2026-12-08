package integration_test

import (
	json "encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/testkit"
)

func newAuthorizationClient(t *testing.T, x *testkit.OfferIssuer) *oid4vci.Client {
	t.Helper()
	x.Authorization = strings.NewReplacer(
		`"grant_types_supported":["authorization_code","urn:ietf:params:oauth:grant-type:pre-authorized_code"]`,
		`"grant_types_supported":["authorization_code"]`,
		`"token_endpoint":`,
		`"token_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256"],"token_endpoint":`,
	).Replace(x.Authorization)
	w := testkit.NewSDJWTWallet(t, x.HTTPClient)
	c, err := oid4vci.New(w, oid4vci.Options{
		HTTPClient: x.HTTPClient, ClientID: "wallet-client", RedirectURI: "wallet://callback/credential?tenant=one",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWalletInitiatedAuthorization(t *testing.T) {
	type authorizationDetail struct {
		Type            string   `json:"type"`
		ConfigurationID string   `json:"credential_configuration_id"`
		Locations       []string `json:"locations"`
	}
	for _, scope := range []string{"degree_scope", ""} {
		t.Run(fmt.Sprintf("scope=%q", scope), func(t *testing.T) {
			x := testkit.NewOfferIssuer(t)
			x.Metadata = strings.Replace(x.Metadata, `"scope":"degree"`, fmt.Sprintf(`"scope":%q`, scope), 1)
			x.Metadata = strings.Replace(x.Metadata, `"display":`, fmt.Sprintf(`"authorization_servers":[%q],"display":`, x.Issuer), 1)
			c := newAuthorizationClient(t, x)
			f, err := c.BeginIssuance(t.Context(), oid4vci.IssuanceRequest{CredentialIssuer: x.Issuer, ConfigurationIDs: []string{"degree"}})
			if err != nil {
				t.Fatal(err)
			}
			location, err := f.BeginAuthorization(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(location)
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			if scope != "" {
				if q.Get("scope") != scope || q.Has("authorization_details") {
					t.Fatalf("scope request: %v", q)
				}
			} else {
				var details []authorizationDetail
				if err := json.Unmarshal([]byte(q.Get("authorization_details")), &details); err != nil {
					t.Fatal(err)
				}
				expected := []authorizationDetail{{Type: "openid_credential", ConfigurationID: "degree", Locations: []string{x.Issuer}}}
				if !reflect.DeepEqual(details, expected) || q.Has("scope") {
					t.Fatalf("details request: %v %v", details, q)
				}
			}
		})
	}
}

func TestPARNoRedirect(t *testing.T) {
	x := testkit.NewOfferIssuer(t)
	var redirects int
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirects++
		http.Redirect(w, r, strings.TrimSuffix(x.Issuer, "/tenant")+"/token", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirect.Close)
	x.Authorization = strings.Replace(x.Authorization, `"token_endpoint":`, fmt.Sprintf(`"pushed_authorization_request_endpoint":%q,"token_endpoint":`, redirect.URL+"/par"), 1)
	x.Offer = fmt.Sprintf(`{"credential_issuer":%q,"credential_configuration_ids":["degree"]}`, x.Issuer)
	c := newAuthorizationClient(t, x)
	f, err := c.ReceiveOffer(t.Context(), x.OfferURL())
	if err != nil {
		t.Fatal(err)
	}
	location, err := f.BeginAuthorization(t.Context())
	if err == nil || location != "" || redirects != 1 || slices.Contains(x.Requests, "/token") {
		t.Fatalf("redirect followed or fallback: location=%s err=%v redirects=%d", location, err, redirects)
	}
}
