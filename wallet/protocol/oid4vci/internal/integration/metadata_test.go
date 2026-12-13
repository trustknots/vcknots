package integration_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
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
				x.Authorization = strings.Replace(x.Authorization, tc.old, tc.replacement, 1)
			} else {
				x.Metadata = strings.Replace(x.Metadata, tc.old, tc.replacement, 1)
			}
			if _, err := x.client.ReceiveOffer(t.Context(), x.OfferURL()); !errors.Is(err, oid4vci.ErrMalformed) || errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("want malformed, got %v", err)
			}
		})
	}
}

func TestMetadataExtensionsAndGrantDefaults(t *testing.T) {
	x := newOfferFixture(t)
	x.Offer = fmt.Sprintf(`{"credential_issuer":%q,"credential_configuration_ids":["degree"],"future_offer":{"flag":true}}`, x.Issuer)
	x.Metadata = strings.Replace(x.Metadata, `"display":`, `"future_metadata":null,"display":`, 1)
	x.Authorization = fmt.Sprintf(`{"issuer":%q,"token_endpoint":%q,"authorization_endpoint":%q,"future_as":true}`, x.Issuer, strings.TrimSuffix(x.Issuer, "/tenant")+"/token", strings.TrimSuffix(x.Issuer, "/tenant")+"/authorize")
	f, err := x.client.ReceiveOffer(t.Context(), x.OfferURL())
	if err != nil {
		t.Fatal(err)
	}
	if f.Offer().Grant != authorizationCode {
		t.Fatalf("grant default: %q", f.Offer().Grant)
	}
	x.Authorization = strings.Replace(x.Authorization, `"future_as":true`, `"grant_types_supported":["client_credentials"]`, 1)
	if _, err := x.client.ReceiveOffer(t.Context(), x.OfferURL()); !errors.Is(err, errors.ErrUnsupported) {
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
		{"invalid media type", http.StatusOK, "not a media type", oid4vci.ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newOfferFixture(t)
			x.Status, x.ContentType = tc.status, tc.contentType
			if _, err := x.client.ReceiveOffer(t.Context(), x.OfferURL()); !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			if len(x.Requests) != 1 {
				t.Fatalf("request repeated: %v", x.Requests)
			}
		})
	}
	x := newOfferFixture(t)
	x.HTTPClient.Timeout = 0
	if _, err := x.client.ReceiveOffer(t.Context(), x.OfferURL()); !errors.Is(err, wallet.ErrConfig) || errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("unbounded HTTP: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := x.client.ReceiveOffer(ctx, "haip-vci://?credential_offer_uri="+strings.TrimSuffix(x.Issuer, "/tenant")+"/offer"); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("unbounded fetch classification: %v", err)
	}
	x.HTTPClient.Timeout = time.Second
	_, err := x.client.ReceiveOffer(ctx, "haip-vci://?credential_offer_uri="+strings.TrimSuffix(x.Issuer, "/tenant")+"/offer")
	if !errors.Is(err, wallet.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cause not preserved: %v", err)
	}
}

func TestMetadataBodyLimit(t *testing.T) {
	x := newOfferFixture(t)
	x.Metadata += strings.Repeat(" ", int(httpfetch.DefaultLimit))
	_, err := x.client.ReceiveOffer(t.Context(), x.OfferURL())
	if !errors.Is(err, oid4vci.ErrMalformed) || !errors.Is(err, httpfetch.ErrBodyTooLarge) || errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("oversized metadata lost its refusal or cause: %v", err)
	}
}

func TestMetadataClaimPathIndexRange(t *testing.T) {
	x := newOfferFixture(t)
	tooLarge := strconv.FormatUint(uint64(math.MaxInt)+1, 10)
	x.Metadata = strings.Replace(x.Metadata, `["degrees",0,"name"]`, `["degrees",`+tooLarge+`,"name"]`, 1)
	if _, err := x.client.ReceiveOffer(t.Context(), x.OfferURL()); !errors.Is(err, oid4vci.ErrMalformed) {
		t.Fatalf("claim path index beyond native int range was accepted: %v", err)
	}
}

func TestAuthorizationServerHint(t *testing.T) {
	for _, count := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("servers=%d", count), func(t *testing.T) {
			x := newOfferFixture(t)
			if count == 1 {
				x.Metadata = strings.Replace(x.Metadata, `"display":`, fmt.Sprintf(`"authorization_servers":[%q],"display":`, x.Issuer), 1)
			} else if count == 2 {
				x.Metadata = strings.Replace(x.Metadata, `"display":`, fmt.Sprintf(`"authorization_servers":[%q,%q],"display":`, x.Issuer+"/other", x.Issuer), 1)
			}
			x.Offer = strings.Replace(x.Offer, `"pre-authorized_code":`, fmt.Sprintf(`"authorization_server":%q,"pre-authorized_code":`, x.Issuer), 1)
			if _, err := x.client.ReceiveOffer(t.Context(), x.OfferURL()); err != nil {
				t.Fatal(err)
			}
			x.Offer = strings.Replace(x.Offer, `"authorization_server":`+fmt.Sprintf("%q", x.Issuer), `"authorization_server":"https://unadvertised.example"`, 1)
			x.Requests = nil
			if _, err := x.client.ReceiveOffer(t.Context(), x.OfferURL()); !errors.Is(err, oid4vci.ErrMalformed) {
				t.Fatalf("unadvertised AS hint: %v", err)
			}
			if len(x.Requests) != 1 {
				t.Fatalf("unadvertised hint fetched AS metadata: %v", x.Requests)
			}
		})
	}
}
