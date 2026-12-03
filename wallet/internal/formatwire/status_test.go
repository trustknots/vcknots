package formatwire_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/formatwire"
)

func TestHostStatusReferenceMalformed(t *testing.T) {
	for _, row := range []struct {
		name   string
		change func(*credential.StatusReference)
	}{
		{"mechanism", func(r *credential.StatusReference) { r.Mechanism = "unknown" }},
		{"relative URI", func(r *credential.StatusReference) { r.URI = "status" }},
		{"malformed URI", func(r *credential.StatusReference) { r.URI = "https://[" }},
		{"missing HTTP host", func(r *credential.StatusReference) { r.URI = "https:///list" }},
		{"index", func(r *credential.StatusReference) { r.Index = -1 }},
		{"size", func(r *credential.StatusReference) { r.Size = 0 }},
		{"size overflow", func(r *credential.StatusReference) { r.Size = 64 }},
		{"purpose", func(r *credential.StatusReference) { r.Purpose = "" }},
		{"short messages", func(r *credential.StatusReference) { r.Messages = r.Messages[:1] }},
		{"extra messages", func(r *credential.StatusReference) {
			r.Messages = append(r.Messages, credential.StatusMessage{Value: 4})
		}},
		{"message order", func(r *credential.StatusReference) { r.Messages[1].Value = 0 }},
	} {
		t.Run(row.name, func(t *testing.T) {
			fields := credential.ParsedCredential{KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}}}
			reference := credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://status.example", Purpose: "message", Size: 2, Messages: []credential.StatusMessage{{Value: 0}, {Value: 1}, {Value: 2}, {Value: 3}}}
			row.change(&reference)
			fields.Status = []credential.StatusReference{reference}
			if _, err := formatwire.NewParsedCredential([]byte("credential"), fields); !errors.Is(err, credential.ErrMalformed) || !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("host reference = %v; want malformed refusal", err)
			}
		})
	}
}

func TestStatusReferenceNoMapping(t *testing.T) {
	for _, mapping := range []struct {
		name     string
		messages []credential.StatusMessage
	}{{"nil", nil}, {"empty", []credential.StatusMessage{}}} {
		for _, size := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s/%d", mapping.name, size), func(t *testing.T) {
				fields := credential.ParsedCredential{KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}}}
				fields.Status = []credential.StatusReference{{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://status.example", Purpose: "message", Size: size, Messages: mapping.messages}}
				_, err := formatwire.NewParsedCredential([]byte("credential"), fields)
				if size == 1 && err != nil {
					t.Fatalf("single-bit absent mapping = %v", err)
				}
				if size == 2 && (!errors.Is(err, credential.ErrMalformed) || !errors.Is(err, credential.ErrRefused)) {
					t.Fatalf("multibit absent mapping = %v", err)
				}
			})
		}
	}
}
