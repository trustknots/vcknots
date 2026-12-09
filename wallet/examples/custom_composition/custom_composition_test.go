package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

func newExample(t *testing.T) (*wallet.Wallet, *mem.Repository, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := (jose.JSONWebKey{Key: public}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := key.ParsePublicKey(jwk)
	if err != nil {
		t.Fatal(err)
	}
	repository := mem.New()
	w, err := newWallet(repository, directoryResolver{public: candidate})
	if err != nil {
		t.Fatal(err)
	}
	return w, repository, private
}

func TestImportThenList(t *testing.T) {
	w, repository, private := newExample(t)
	raw, err := signedCredential(private, credentialIdentity{Issuer: issuer, KeyID: issuerKeyID})
	if err != nil {
		t.Fatal(err)
	}
	event, err := w.Credentials().Import(t.Context(), raw, (jwtvc.Format{}).ID())
	if err != nil {
		t.Fatal(err)
	}
	stored, err := w.Credentials().List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].ID() != event.ID || !bytes.Equal(stored[0].ParsedCredential().Raw(), raw) ||
		//nolint:errcheck // The signed fixture contains a credentialSubject object.
		stored[0].ParsedCredential().Claims["credentialSubject"].(map[string]any)["name"] != "Alice" ||
		stored[0].Verification().KeyResolution != "host:employee-directory" || stored[0].Verification().Root != "employee-directory" {
		t.Fatalf("import/list = %+v, event %+v", stored, event)
	}
	if _, err := w.Credentials().Import(t.Context(), raw, (jwtvc.Format{}).ID()); !errors.Is(err, wallet.ErrConflict) {
		t.Fatalf("duplicate import = %v", err)
	}
	record, err := repository.Get(t.Context(), event.ID)
	if err != nil || record.Version == 0 || record.AddedVersion == 0 {
		t.Fatalf("stored versions = %+v, %v", record, err)
	}
}

func TestImportRefusesUnknownIssuerKey(t *testing.T) {
	for _, field := range []string{"kid", "issuer"} {
		t.Run(field, func(t *testing.T) {
			w, repository, private := newExample(t)
			identity := credentialIdentity{Issuer: issuer, KeyID: issuerKeyID}
			if field == "kid" {
				identity.KeyID = "unknown-key"
			} else {
				identity.Issuer = "https://unknown.example"
			}
			raw, err := signedCredential(private, identity)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Credentials().Import(t.Context(), raw, (jwtvc.Format{}).ID()); !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("unknown %s = %v", field, err)
			}
			records, err := repository.List(t.Context())
			if err != nil || len(records) != 0 {
				t.Fatalf("refused import wrote data: %+v, %v", records, err)
			}
		})
	}
}

func TestResolverRefusesWrongPurpose(t *testing.T) {
	_, err := (directoryResolver{}).Resolve(t.Context(), credential.ResolveRequest{
		Subject: credential.KeySubjectStatusIssuer, Locator: credential.KeyLocator{KeyID: issuerKeyID}, ClaimedIssuer: issuer,
	})
	if !errors.Is(err, credential.ErrRefused) {
		t.Fatalf("status key request = %v", err)
	}
}

func TestMaintenanceVolatileTerminalBoundary(t *testing.T) {
	is, err := issuance.Begin("volatile-terminal", "https://issuer.example", nil, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	original := mem.New()
	if _, err := original.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: is.Record(), Mode: issuance.EndModeFail, HasCause: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := original.Add(t.Context(), nil, wallet.GrantWrite{}, is.ID()); !errors.Is(err, issuance.ErrTransition) {
		t.Fatal(err)
	}
	// A new sample instance loses its volatile fence; it cannot claim durable maintenance recovery.
	fresh := mem.New()
	if _, err := fresh.Add(t.Context(), nil, wallet.GrantWrite{}, is.ID()); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := fresh.LookupIssuanceEnd(t.Context(), is.ID()); err != nil || ok {
		t.Fatal(ok, err)
	}
}
