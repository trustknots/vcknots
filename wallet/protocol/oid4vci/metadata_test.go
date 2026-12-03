package oid4vci

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
)

func TestMetadataRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, old, replacement string
		as                     bool
	}{
		{"issuer mismatch", `"credential_issuer":`, `"credential_issuer":"https://other.example","ignored":`, false},
		{"empty configurations", `"degree":{"format"`, `"degree":{"ignored"`, false},
		{"wrong credential scheme", `"credential_endpoint":"https:`, `"credential_endpoint":"http:`, false},
		{"credential fragment", `/credential"`, `/credential#x"`, false},
		{"empty servers", `"display":`, `"authorization_servers":[],"display":`, false},
		{"null servers", `"display":`, `"authorization_servers":null,"display":`, false},
		{"invalid batch", `"display":`, `"batch_credential_issuance":{"batch_size":1},"display":`, false},
		{"duplicate locale", `"locale":"en","description"`, `"locale":"en","locale":"ja","description"`, false},
		{"missing credential name", `"name":"Degree"`, `"name":""`, false},
		{"invalid claim path", `["degrees",0,"name"]`, `["degrees",-1,"name"]`, false},
		{"empty claim path", `["degrees",0,"name"]`, `[]`, false},
		{"AS mismatch", `"issuer":`, `"issuer":"https://other.example","ignored":`, true},
		{"missing token endpoint", `"token_endpoint":`, `"token_endpoint":"","ignored":`, true},
		{"AS endpoint scheme", `"token_endpoint":"https:`, `"token_endpoint":"http:`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newOfferFixture(t)
			if tc.as {
				x.authorization = strings.Replace(x.authorization, tc.old, tc.replacement, 1)
			} else {
				x.metadata = strings.Replace(x.metadata, tc.old, tc.replacement, 1)
			}
			if _, err := x.receive(t); !errors.Is(err, ErrMalformed) || errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("want malformed, got %v", err)
			}
		})
	}
}

func TestMetadataExtensionsAndGrantDefaults(t *testing.T) {
	x := newOfferFixture(t)
	x.offer = fmt.Sprintf(`{"credential_issuer":%q,"credential_configuration_ids":["degree"],"future_offer":{"flag":true}}`, x.issuer)
	x.metadata = strings.Replace(x.metadata, `"display":`, `"future_metadata":null,"display":`, 1)
	x.authorization = fmt.Sprintf(`{"issuer":%q,"token_endpoint":%q,"authorization_endpoint":%q,"future_as":true}`, x.issuer, strings.TrimSuffix(x.issuer, "/tenant")+"/token", strings.TrimSuffix(x.issuer, "/tenant")+"/authorize")
	f, err := x.receive(t)
	if err != nil {
		t.Fatal(err)
	}
	if f.Offer().Grant != authorizationCode {
		t.Fatalf("grant default: %q", f.Offer().Grant)
	}
	x.authorization = strings.Replace(x.authorization, `"future_as":true`, `"grant_types_supported":["client_credentials"]`, 1)
	if _, err := x.receive(t); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("unsupported AS grant: %v", err)
	}
}

func TestMetadataTransportRefusals(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		contentType string
		want        error
	}{
		{"redirect", http.StatusFound, "application/json", wallet.ErrUnavailable},
		{"unavailable", http.StatusServiceUnavailable, "application/json", wallet.ErrUnavailable},
		{"signed metadata unsupported", http.StatusOK, "application/jwt", errors.ErrUnsupported},
		{"invalid media type", http.StatusOK, "not a media type", ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newOfferFixture(t)
			x.status, x.contentType = tc.status, tc.contentType
			if _, err := x.receive(t); !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			if len(x.requests) != 1 {
				t.Fatalf("request repeated: %v", x.requests)
			}
		})
	}
	x := newOfferFixture(t)
	x.client.http.Timeout = 0
	if _, err := x.receive(t); !errors.Is(err, wallet.ErrConfig) || errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("unbounded HTTP: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := x.client.ReceiveOffer(ctx, "haip-vci://?credential_offer_uri="+strings.TrimSuffix(x.issuer, "/tenant")+"/offer"); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("unbounded fetch classification: %v", err)
	}
	x.client.http.Timeout = time.Second
	_, err := x.client.ReceiveOffer(ctx, "haip-vci://?credential_offer_uri="+strings.TrimSuffix(x.issuer, "/tenant")+"/offer")
	if !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cause not preserved: %v", err)
	}
}

func TestMetadataBodyLimit(t *testing.T) {
	x := newOfferFixture(t)
	x.metadata += strings.Repeat(" ", int(httpfetch.DefaultLimit))
	_, err := x.receive(t)
	if !errors.Is(err, ErrMalformed) || !errors.Is(err, httpfetch.ErrBodyTooLarge) || errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("oversized metadata lost its refusal or cause: %v", err)
	}
}

func TestMetadataClaimPathIndexRange(t *testing.T) {
	x := newOfferFixture(t)
	tooLarge := strconv.FormatUint(uint64(math.MaxInt)+1, 10)
	x.metadata = strings.Replace(x.metadata, `["degrees",0,"name"]`, `["degrees",`+tooLarge+`,"name"]`, 1)
	if _, err := x.receive(t); !errors.Is(err, ErrMalformed) {
		t.Fatalf("claim path index beyond native int range was accepted: %v", err)
	}
}

func TestAuthorizationServerHint(t *testing.T) {
	for _, count := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("servers=%d", count), func(t *testing.T) {
			x := newOfferFixture(t)
			if count == 1 {
				x.metadata = strings.Replace(x.metadata, `"display":`, fmt.Sprintf(`"authorization_servers":[%q],"display":`, x.issuer), 1)
			} else if count == 2 {
				x.metadata = strings.Replace(x.metadata, `"display":`, fmt.Sprintf(`"authorization_servers":[%q,%q],"display":`, x.issuer+"/other", x.issuer), 1)
			}
			x.offer = strings.Replace(x.offer, `"pre-authorized_code":`, fmt.Sprintf(`"authorization_server":%q,"pre-authorized_code":`, x.issuer), 1)
			if _, err := x.receive(t); err != nil {
				t.Fatal(err)
			}
			x.offer = strings.Replace(x.offer, `"authorization_server":`+fmt.Sprintf("%q", x.issuer), `"authorization_server":"https://unadvertised.example"`, 1)
			x.requests = nil
			if _, err := x.receive(t); !errors.Is(err, ErrMalformed) {
				t.Fatalf("unadvertised AS hint: %v", err)
			}
			if len(x.requests) != 1 {
				t.Fatalf("unadvertised hint fetched AS metadata: %v", x.requests)
			}
		})
	}
}

func TestClaimDisplayWithoutName(t *testing.T) {
	x := newOfferFixture(t)
	x.metadata = strings.Replace(x.metadata, `"name":"Degree name",`, "", 1)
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
	for _, tc := range []struct{ issuer, want string }{
		{"https://issuer.example", "https://issuer.example/.well-known/openid-credential-issuer"},
		{"https://issuer.example/a/b/", "https://issuer.example/.well-known/openid-credential-issuer/a/b"},
		{"https://issuer.example/a%2Fb", "https://issuer.example/.well-known/openid-credential-issuer/a%2Fb"},
		{"https://issuer.example/a%2F", "https://issuer.example/.well-known/openid-credential-issuer/a%2F"},
	} {
		if got, err := metadataURL(metadataLocation{Issuer: tc.issuer, Name: "openid-credential-issuer"}); err != nil || got != tc.want {
			t.Errorf("%s: got %q, %v; want %q", tc.issuer, got, err, tc.want)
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
				x.offer = fmt.Sprintf(`{"credential_issuer":%q,"credential_configuration_ids":["degree"]}`, x.issuer)
				if explicit {
					x.offer = strings.TrimSuffix(x.offer, "}") + `,"grants":{"authorization_code":{}}}`
				}
				x.authorization = fmt.Sprintf(`{"issuer":%q,"token_endpoint":%q,"authorization_endpoint":%q,"authorization_response_iss_parameter_supported":%t}`, x.issuer, strings.TrimSuffix(x.issuer, "/tenant")+"/token", strings.TrimSuffix(x.issuer, "/tenant")+"/authorize", support)
				f, err := x.receive(t)
				if err != nil {
					t.Fatal(err)
				}
				if f.authorization.IssuerParameterSupported != support {
					t.Fatalf("issuer parameter support: %t", f.authorization.IssuerParameterSupported)
				}
				original := x.authorization
				x.authorization = strings.Replace(original, `"authorization_endpoint":`, `"authorization_endpoint":"","ignored":`, 1)
				if _, err := x.receive(t); !errors.Is(err, ErrMalformed) {
					t.Fatalf("missing authorization_endpoint: %v", err)
				}
				x.authorization = strings.Replace(original, `"token_endpoint":`, `"grant_types_supported":["client_credentials"],"token_endpoint":`, 1)
				if _, err := x.receive(t); !errors.Is(err, errors.ErrUnsupported) {
					t.Fatalf("authorization_code unsupported: %v", err)
				}
			})
		}
	}
}
