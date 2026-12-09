package oid4vp_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/redirecturi"
)

func transactionArray(objects ...string) string {
	entries := make([]string, len(objects))
	for i, object := range objects {
		entries[i] = base64.RawURLEncoding.EncodeToString([]byte(object))
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func TestTransactionDataRefusals(t *testing.T) {
	valid := `{"type":"payment","credential_ids":["identity"]}`
	validatorErr := errors.New("private validator diagnostic")
	for _, row := range []struct {
		name, entries string
		waiveBinding  bool
		otherFormat   bool
		validatorErr  error
		wantCalls     int
	}{
		{name: "case variant type", entries: transactionArray(`{"TYPE":"payment","credential_ids":["identity"]}`)},
		{name: "extra case variant type", entries: transactionArray(`{"type":"payment","TYPE":"payment","credential_ids":["identity"]}`)},
		{name: "duplicate type", entries: transactionArray(`{"type":"other","type":"payment","credential_ids":["identity"]}`)},
		{name: "escaped duplicate type", entries: transactionArray(`{"type":"other","\u0074ype":"payment","credential_ids":["identity"]}`)},
		{name: "case variant ids", entries: transactionArray(`{"type":"payment","Credential_IDs":["identity"]}`)},
		{name: "extra case variant ids", entries: transactionArray(`{"type":"payment","credential_ids":["identity"],"CREDENTIAL_IDS":["identity"]}`)},
		{name: "duplicate ids", entries: transactionArray(`{"type":"payment","credential_ids":["other"],"credential_ids":["identity"]}`)},
		{name: "unknown type", entries: transactionArray(`{"type":"other","credential_ids":["identity"]}`)},
		{name: "empty type", entries: transactionArray(`{"type":"","credential_ids":["identity"]}`)},
		{name: "null type", entries: transactionArray(`{"type":null,"credential_ids":["identity"]}`)},
		{name: "wrong type", entries: transactionArray(`{"type":1,"credential_ids":["identity"]}`)},
		{name: "missing ids", entries: transactionArray(`{"type":"payment"}`)},
		{name: "empty ids", entries: transactionArray(`{"type":"payment","credential_ids":[]}`)},
		{name: "null ids", entries: transactionArray(`{"type":"payment","credential_ids":null}`)},
		{name: "wrong ids", entries: transactionArray(`{"type":"payment","credential_ids":"identity"}`)},
		{name: "null id", entries: transactionArray(`{"type":"payment","credential_ids":[null]}`), wantCalls: 1},
		{name: "unknown query", entries: transactionArray(`{"type":"payment","credential_ids":["other"]}`), wantCalls: 1},
		{name: "one unknown query", entries: transactionArray(`{"type":"payment","credential_ids":["identity","other"]}`), wantCalls: 1},
		{name: "binding waived", entries: transactionArray(valid), waiveBinding: true, wantCalls: 1},
		{name: "format without profile", entries: transactionArray(valid), otherFormat: true, wantCalls: 1},
		{name: "empty algorithms", entries: transactionArray(`{"type":"payment","credential_ids":["identity"],"transaction_data_hashes_alg":[]}`)},
		{name: "unsupported algorithms", entries: transactionArray(`{"type":"payment","credential_ids":["identity"],"transaction_data_hashes_alg":["sha-1"]}`), wantCalls: 1},
		{name: "null algorithms", entries: transactionArray(`{"type":"payment","credential_ids":["identity"],"transaction_data_hashes_alg":null}`)},
		{name: "wrong algorithms", entries: transactionArray(`{"type":"payment","credential_ids":["identity"],"transaction_data_hashes_alg":"sha-256"}`)},
		{name: "null algorithm", entries: transactionArray(`{"type":"payment","credential_ids":["identity"],"transaction_data_hashes_alg":[null]}`)},
		{name: "case variant algorithms", entries: transactionArray(`{"type":"payment","credential_ids":["identity"],"TRANSACTION_DATA_HASHES_ALG":["sha-256"]}`)},
		{name: "trailing JSON", entries: transactionArray(valid + `{}`)},
		{name: "non object", entries: transactionArray(`[]`)},
		{name: "null object", entries: transactionArray(`null`)},
		{name: "duplicate type member extension", entries: transactionArray(`{"type":"payment","credential_ids":["identity"],"amount":1,"amount":2}`)},
		{name: "bad base64url", entries: `["+"]`},
		{name: "base64url line break", entries: strings.Replace(transactionArray(valid), `"]`, `\n"]`, 1)},
		{name: "empty entry", entries: `[""]`},
		{name: "non string entry", entries: `[{}]`},
		{name: "empty array", entries: `[]`},
		{name: "null array", entries: `null`},
		{name: "wrong array", entries: `{}`},
		{name: "validator rejection", entries: transactionArray(valid), validatorErr: validatorErr, wantCalls: 1},
		{name: "later unsupported entry", entries: transactionArray(valid, `{"type":"other","credential_ids":["identity"]}`), wantCalls: 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newExchangeFixture(t)
			f.wallet = newTransactionWallet(t, f)
			calls := 0
			client, err := oid4vp.New(f.wallet, oid4vp.Options{
				HTTPClient:     f.http,
				Authenticators: []oid4vp.VerifierAuthenticator{redirecturi.Authenticator{}},
				TransactionDataTypes: []oid4vp.TransactionDataType{{Type: "payment", Validate: func(json.RawMessage) error {
					calls++
					return row.validatorErr
				}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			values := f.values(t, "direct_post")
			format := "dc+sd-jwt"
			if row.otherFormat {
				format = "test"
			}
			values.Set("dcql_query", fmt.Sprintf(`{"credentials":[{"id":"identity","format":%q,"require_cryptographic_holder_binding":%t}]}`, format, !row.waiveBinding))
			values.Set("transaction_data", row.entries)
			e, err := client.ReceiveRequest(t.Context(), invocationURL(values))
			var refusal *oid4vp.AuthorizationError
			if e == nil || !errors.As(err, &refusal) || refusal.Code() != "invalid_transaction_data" || !errors.Is(err, presentation.ErrInvalidTransaction) || !errors.Is(err, presentation.ErrRefused) {
				t.Fatalf("exchange returned=%t err=%v", e != nil, err)
			}
			if row.validatorErr != nil && !errors.Is(err, row.validatorErr) {
				t.Fatalf("validator cause lost: %v", err)
			}
			if calls != row.wantCalls || f.repo.reads != 0 || f.posts.Load() != 0 {
				t.Fatalf("calls=%d reads=%d posts=%d", calls, f.repo.reads, f.posts.Load())
			}
			s, err := e.Session()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.Send(t.Context()); !errors.Is(err, presentation.ErrState) || f.posts.Load() != 0 {
				t.Fatalf("sent before host decline: %v", err)
			}
			if _, err := s.Decline(0); err != nil {
				t.Fatal(err)
			}
			if _, err := e.Send(t.Context()); err != nil {
				t.Fatal(err)
			}
			form := <-f.forms
			if len(form) != 2 || form.Get("error") != "invalid_transaction_data" || form.Get("state") != "state" || form.Has("error_description") || strings.Contains(form.Encode(), validatorErr.Error()) {
				t.Fatalf("error response=%v", form)
			}
		})
	}
}

type transactionFormat struct{ exchangeFormat }

func (*transactionFormat) ID() string { return "dc+sd-jwt" }

func (*transactionFormat) TransactionDataHashAlgorithms() []string {
	return []string{"sha-256", "sha-384", "sha-512"}
}

func newTransactionWallet(t *testing.T, f *exchangeFixture) *wallet.Wallet {
	t.Helper()
	policy := credential.Policy{Formats: []string{"test", "dc+sd-jwt"}, SigningAlgorithms: []string{"ES256"}}
	w, err := wallet.New(wallet.Options{
		Repository: f.repo, Formats: []wallet.Format{f.format, &transactionFormat{}}, CredentialPolicy: policy,
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixRedirectURI, presentation.PrefixX509Hash}, AllowUnsignedDCAPI: true},
		Now:                func() time.Time { return fixture.Now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestTransactionDataRegisteredValidators(t *testing.T) {
	f := newExchangeFixture(t)
	w := newTransactionWallet(t, f)
	objects := []string{
		`{ "type":"payment", "credential_ids":["identity"], "amount":42 }`,
		`{"type":"signature","credential_ids":["identity"],"transaction_data_hashes_alg":["sha-256"],"document":"contract"}`,
	}
	var validated []string
	registrations := []oid4vp.TransactionDataType{}
	for i, typ := range []string{"payment", "signature"} {
		registrations = append(registrations, oid4vp.TransactionDataType{Type: typ, Validate: func(raw json.RawMessage) error {
			if string(raw) != objects[i] {
				return fmt.Errorf("validator received %s, want %s", raw, objects[i])
			}
			validated = append(validated, typ)
			return nil
		}})
	}
	client, err := oid4vp.New(w, oid4vp.Options{
		HTTPClient:           f.http,
		Authenticators:       []oid4vp.VerifierAuthenticator{redirecturi.Authenticator{}},
		TransactionDataTypes: registrations,
	})
	if err != nil {
		t.Fatal(err)
	}
	registrations[0] = oid4vp.TransactionDataType{Type: "replaced"}
	values := f.values(t, "direct_post")
	values.Set("dcql_query", `{"credentials":[{"id":"identity","format":"dc+sd-jwt"}]}`)
	values.Set("transaction_data", transactionArray(objects...))
	e, err := client.ReceiveRequest(t.Context(), invocationURL(values))
	if err != nil {
		t.Fatal(err)
	}
	s, err := e.Session()
	if err != nil {
		t.Fatal(err)
	}
	var want []presentation.TransactionData
	for i, typ := range []string{"payment", "signature"} {
		want = append(want, presentation.TransactionData{Type: typ, CredentialIDs: []string{"identity"}, Encoded: base64.RawURLEncoding.EncodeToString([]byte(objects[i])), HashAlgorithms: []string{"sha-256"}})
	}
	if got := s.Request().TransactionData; !reflect.DeepEqual(got, want) || !reflect.DeepEqual(validated, []string{"payment", "signature"}) {
		t.Fatalf("entries=%+v validators=%v", got, validated)
	}
}

func TestTransactionDataTypeConfiguration(t *testing.T) {
	f := newExchangeFixture(t)
	valid := oid4vp.TransactionDataType{Type: "payment", Validate: func(json.RawMessage) error { return nil }}
	for _, types := range [][]oid4vp.TransactionDataType{
		{{Type: "", Validate: valid.Validate}}, {{Type: "payment"}}, {valid, valid},
	} {
		if _, err := oid4vp.New(f.wallet, oid4vp.Options{HTTPClient: f.http, TransactionDataTypes: types}); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("configuration=%+v err=%v", types, err)
		}
	}
}
