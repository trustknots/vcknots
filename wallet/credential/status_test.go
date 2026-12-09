package credential_test

import (
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
)

func TestStatusReferenceEqual(t *testing.T) {
	original := credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://issuer.example/status", Index: 1, Purpose: "message", Size: 1, Messages: []credential.StatusMessage{{Value: 0, Message: "unset"}, {Value: 1, Message: "set"}}}
	for _, row := range []struct {
		name   string
		change func(*credential.StatusReference)
	}{
		{"mechanism", func(r *credential.StatusReference) { r.Mechanism = credential.StatusMechanismTokenStatusList }},
		{"uri", func(r *credential.StatusReference) { r.URI += "/other" }},
		{"index", func(r *credential.StatusReference) { r.Index++ }},
		{"purpose", func(r *credential.StatusReference) { r.Purpose = "other" }},
		{"size", func(r *credential.StatusReference) { r.Size++ }},
		{"message value", func(r *credential.StatusReference) { r.Messages[0].Value = 2 }},
		{"message text", func(r *credential.StatusReference) { r.Messages[0].Message = "other" }},
		{"absent messages", func(r *credential.StatusReference) { r.Messages = nil }},
	} {
		t.Run(row.name, func(t *testing.T) {
			other := original
			other.Messages = slices.Clone(original.Messages)
			if !original.Equal(other) {
				t.Fatal("independent equal values differ")
			}
			row.change(&other)
			if original.Equal(other) || other.Equal(original) {
				t.Fatal("different reference compares equal")
			}
		})
	}
}

func TestStatusMessagesOwnedByCredential(t *testing.T) {
	f := newFixture()
	reference := ref
	reference.Messages = []credential.StatusMessage{{Value: 0, Message: "valid"}, {Value: 1, Message: "contact issuer"}}
	f.fields.StatusReferences = []credential.StatusReference{reference}
	f.checks = []credential.StatusCheck{{Reference: reference, Meaning: credential.MeaningValid, CheckedAt: now}}
	c := f.mustAccept(t)
	reference.Messages[0].Message = "input mutation"
	for _, row := range []struct {
		name       string
		references func() []credential.StatusReference
	}{
		{"parsed", func() []credential.StatusReference { return c.ParsedCredential().StatusReferences }},
		{"status", func() []credential.StatusReference {
			return []credential.StatusReference{c.StatusChecks()[0].Reference}
		}},
		{"record", func() []credential.StatusReference {
			return []credential.StatusReference{c.Record().StatusChecks[0].Reference}
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := row.references()
			if got[0].Messages[0].Message != "valid" {
				t.Fatal("credential retained input alias")
			}
			got[0].Messages[0].Message = "output mutation"
			if c.ParsedCredential().StatusReferences[0].Messages[0].Message != "valid" || c.StatusChecks()[0].Reference.Messages[0].Message != "valid" {
				t.Fatal("credential exposes mutable messages")
			}
		})
	}
	other := c.ParsedCredential().StatusReferences[0]
	other.Messages[0].Message = "different mapping"
	if _, err := c.WithStatusCheck(credential.StatusCheck{Reference: other, Meaning: credential.MeaningValid}); err == nil {
		t.Fatal("accepted status for different messages")
	}
}

func TestStatusReferenceMutationRefused(t *testing.T) {
	f := newFixture()
	parsed := f.received(t)
	verified := f.v
	verified.RawDigest = parsed.Digest()
	stored := f.mustAccept(t).Record()
	parsed.StatusReferences[0].URI = "relative"
	checks := slices.Clone(f.checks)
	checks[0].Reference = parsed.StatusReferences[0]
	t.Run("Accept", func(t *testing.T) {
		if _, err := credential.Accept(parsed, verified, checks, f.p, f.e, now); err == nil {
			t.Fatal("Accept accepted a mutated reference")
		}
	})
	stored.StatusChecks[0].Reference = parsed.StatusReferences[0]
	t.Run("Restore", func(t *testing.T) {
		if _, err := credential.Restore(stored, parsed); err == nil {
			t.Fatal("Restore accepted a mutated reference")
		}
	})
}
