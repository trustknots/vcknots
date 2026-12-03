package oid4vci

import (
	"errors"
	"strings"
	"testing"
)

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
				x.metadata = strings.Replace(x.metadata, `"degree":{`, `"degree":{`+tc.field, 1)
			case tc.metadata:
				x.metadata = "{" + tc.field + x.metadata[1:]
			case tc.grant:
				x.offer = strings.Replace(x.offer, `"pre-authorized_code":`, tc.field+`"pre-authorized_code":`, 1)
			default:
				x.offer = "{" + tc.field + x.offer[1:]
			}
			if _, err := x.receive(t); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("draft wire accepted: %v", err)
			}
		})
	}
}
