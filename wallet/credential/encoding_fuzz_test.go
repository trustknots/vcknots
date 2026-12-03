package credential_test

import (
	"bytes"
	"encoding"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
)

func FuzzStoredEnums(f *testing.F) {
	for _, raw := range []string{"unknown", "valid", "revoked", "suspended", "refresh", "message", "application-specific", "list-refused", "url", "did", "x509-subject", "none", "san", "mapping", "jwk", "credential_issuer", "status_issuer", "issuer_keys", "status_lists", "verifiers", "credential_binding", "dpop", "client_instance", "offered", "started", "completed", "failed", "redirect", "dc_api", "open", "approved", "delivered", "invalid_transaction", ""} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		type enum interface {
			encoding.TextMarshaler
			encoding.TextUnmarshaler
		}
		for _, row := range []struct {
			value enum
			class error // nil: key documents no decode error class
		}{
			{new(credential.Meaning), credential.ErrMalformed},
			{new(credential.IssuerKind), credential.ErrMalformed},
			{new(credential.Binding), credential.ErrMalformed},
			{new(credential.KeyBindingMethod), credential.ErrMalformed},
			{new(credential.KeySubject), credential.ErrMalformed},
			{new(credential.TrustPurpose), credential.ErrMalformed},
			{new(issuance.State), issuance.ErrMalformed},
			{new(key.Use), nil},
			{new(presentation.Channel), presentation.ErrMalformed},
			{new(presentation.State), presentation.ErrMalformed},
			{new(presentation.Outcome), presentation.ErrMalformed},
			{new(presentation.DeclineReason), presentation.ErrMalformed},
		} {
			value := row.value
			if err := value.UnmarshalText(raw); err != nil {
				if row.class != nil && !errors.Is(err, row.class) {
					t.Fatalf("unclassified %T refusal: %v", value, err)
				}
				continue
			}
			encoded, err := value.MarshalText()
			if err != nil || !bytes.Equal(encoded, raw) {
				t.Fatalf("%T enum round trip differs: %v", value, err)
			}
		}
	})
}
