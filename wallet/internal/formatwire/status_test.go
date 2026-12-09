package formatwire_test

import (
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/formatwire"
)

func TestHostStatusReferenceStructure(t *testing.T) {
	for _, row := range []struct {
		name      string
		mechanism credential.StatusMechanism
		uri       string
		index     int
		valid     bool
	}{
		{"custom", "example-list", "https://status.example", 3, true},
		{"missing mechanism", "", "https://status.example", 3, false},
		{"missing URI", "example-list", "", 3, false},
		{"relative URI", "example-list", "status", 3, false},
		{"malformed URI", "example-list", "https://[", 3, false},
		{"missing HTTP host", "example-list", "https:///list", 3, false},
		{"negative index", "example-list", "https://status.example", -1, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			ref := credential.StatusReference{Mechanism: row.mechanism, URI: row.uri, Index: row.index}
			fields := credential.ParsedCredential{
				KeyLocators:      []credential.KeyLocator{{KeyID: "issuer"}},
				StatusReferences: []credential.StatusReference{ref},
			}
			parsed, err := formatwire.NewParsedCredential([]byte("credential"), fields, func(credential.StatusReference) error { return nil })
			if row.valid {
				if err != nil || len(parsed.StatusReferences) != 1 || !parsed.StatusReferences[0].Equal(ref) {
					t.Fatalf("status = %+v, %v; want %+v", parsed.StatusReferences, err, ref)
				}
			} else if !errors.Is(err, credential.ErrMalformed) || !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("status = %v; want malformed refusal", err)
			}
		})
	}
}
