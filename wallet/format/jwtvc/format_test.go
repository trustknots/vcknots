package jwtvc_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/formattest"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/vcdmstatus"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
)

func vc() map[string]any {
	return map[string]any{
		"@context": []any{"https://www.w3.org/ns/credentials/v2"},
		"type":     []any{"VerifiableCredential", "https://example.test/EmployeeCredential"},
		"issuer":   "https://issuer.example", "credentialSubject": map[string]any{"id": "did:example:alice", "name": "Alice"},
		"validFrom": "2026-01-01T00:00:00Z", "validUntil": "2027-01-01T00:00:00Z",
	}
}

func signed(t *testing.T, payload any) []byte {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return signedBytes(t, raw, map[string]any{"kid": "did:example:issuer#key-1"})
}

func signedBytes(t *testing.T, payload []byte, header map[string]any) []byte {
	t.Helper()
	private, ok := fixture.Key(t, jose.EdDSA).(ed25519.PrivateKey)
	if !ok {
		t.Fatal("EdDSA fixture did not supply an ed25519.PrivateKey")
	}
	compact, err := jws.Sign(jose.EdDSA, header, payload, func(message []byte) ([]byte, error) { return ed25519.Sign(private, message), nil })
	if err != nil {
		t.Fatal(err)
	}
	return []byte(compact)
}

func publicKey(t *testing.T, alg jose.SignatureAlgorithm) key.PublicKey {
	t.Helper()
	raw, err := (jose.JSONWebKey{Key: fixture.Key(t, alg).Public()}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return public
}

type countingStore struct {
	key.Store
	calls atomic.Int64
}

func (s *countingStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	s.calls.Add(1)
	return s.Store.Sign(ctx, id, alg, message)
}

func newFixture(t *testing.T) formattest.Fixture {
	t.Helper()
	store := &countingStore{Store: &soft.Store{}}
	refs, err := store.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	raw := signed(t, map[string]any{"vc": vc(), "iss": "https://untrusted.example", "sub": "did:example:alice"})
	right, wrong := publicKey(t, jose.EdDSA), publicKey(t, jose.ES256)
	return formattest.Fixture{
		VerificationTime: credential.VerificationTime{Now: fixture.Now},
		Raw:              raw, InvalidProofRaw: invalidSignature(raw), Keys: []credential.ResolvedKeys{{
			KeyResolution: credential.KeyResolutionDID,
			Identity:      credential.KeyIdentity{Kind: credential.KeyIdentityKindDID, Value: "did:example:issuer"}, Root: "configured-root",
			Authorities: map[string][]string{"did": {"did:example:issuer"}}, Candidates: []key.PublicKey{wrong, right},
		}},
		WrongKeys: []credential.ResolvedKeys{{Candidates: []key.PublicKey{wrong}}}, Store: store,
		PortCalls: func() int { return int(store.calls.Load()) },
		TokenInput: presentation.TokenInput{
			Raw: raw, Holder: &refs[0], HolderMethod: "did:example:alice#key-1",
			Audience: "https://verifier.example", Nonce: "nonce-from-verifier", Disclose: []credential.ClaimPath{{"credentialSubject", "name"}},
		},
		Disclosed: tokenPaths,
	}
}

func TestFormat(t *testing.T) {
	format := jwtvc.Format{}
	if format.ID() != "jwt_vc_json" {
		t.Fatalf("format ID = %q", format.ID())
	}
	formattest.TestFormat(t, format, newFixture(t))
}

func TestClaimsRootIsVC(t *testing.T) {
	fields := vc()
	fields["credentialSubject"] = []any{map[string]any{"name": "Alice"}, map[string]any{"name": "Bob"}}
	raw := signed(t, map[string]any{"vc": fields, "iss": "outside", "sub": "outside"})
	parsed, err := (jwtvc.Format{}).Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(map[string]any(parsed.Claims), fields) {
		t.Fatalf("claims = %#v, want the vc object %#v", parsed.Claims, fields)
	}
	if parsed.ClaimedIssuer != "https://issuer.example" || !bytes.Equal(parsed.Raw(), raw) || parsed.Disclosure.Selectable {
		t.Fatalf("Parse = %+v", parsed)
	}
	if parsed.Validity.NotBefore != time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) || parsed.Validity.NotAfter != time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("validity = %+v", parsed.Validity)
	}
	if !reflect.DeepEqual(parsed.KeyLocators, []credential.KeyLocator{{KeyID: "did:example:issuer#key-1"}}) {
		t.Fatalf("locators = %+v", parsed.KeyLocators)
	}
}

func TestParseTypeExpansionIgnoresUnrelatedClaims(t *testing.T) {
	fields := vc()
	fields["credentialSubject"] = map[string]any{"": jsonv1.Number("0")}
	raw := signed(t, map[string]any{"vc": fields})
	parsed, err := (jwtvc.Format{}).Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	wantTypes := []string{"VerifiableCredential", "https://example.test/EmployeeCredential", "https://www.w3.org/2018/credentials#VerifiableCredential"}
	wantMeta := map[string][][]string{"type_values": {{"https://example.test/EmployeeCredential", "https://www.w3.org/2018/credentials#VerifiableCredential"}}}
	if !reflect.DeepEqual(parsed.Types, wantTypes) || !reflect.DeepEqual(parsed.Meta, wantMeta) || !reflect.DeepEqual(map[string]any(parsed.Claims), fields) || !bytes.Equal(parsed.Raw(), raw) {
		t.Fatalf("Parse = %+v; want compact and expanded types %v, type metadata and unchanged claims/raw", parsed, wantTypes)
	}
}

func TestValidityIntersection(t *testing.T) {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	until := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name        string
		nbf, exp    any
		vcBounds    bool
		before, end time.Time
	}{
		{"VC only", nil, nil, true, from, until},
		{"JWT tightens", from.Add(time.Hour).Unix(), until.Add(-time.Hour).Unix(), true, from.Add(time.Hour), until.Add(-time.Hour)},
		{"VC tightens", from.Add(-time.Hour).Unix(), until.Add(time.Hour).Unix(), true, from, until},
		{"JWT only", from.Unix(), until.Unix(), false, from, until},
		{"nbf only", from.Unix(), nil, false, from, time.Time{}},
		{"exp zero", nil, 0, false, time.Time{}, time.Unix(0, 0).UTC()},
		{"negative fractional", -0.5, 1.75, false, time.Unix(-1, 500000000).UTC(), time.Unix(1, 750000000).UTC()},
		{"nanosecond", jsonv1.Number("1735689600.000000001"), jsonv1.Number("1735689600.123456789"), false, time.Unix(1735689600, 1).UTC(), time.Unix(1735689600, 123456789).UTC()},
		{"large exact integer", jsonv1.Number("9007199254740993"), nil, false, time.Unix(9007199254740993, 0).UTC(), time.Time{}},
		{"unbounded", nil, nil, false, time.Time{}, time.Time{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fields := vc()
			if !test.vcBounds {
				delete(fields, "validFrom")
				delete(fields, "validUntil")
			}
			payload := map[string]any{"vc": fields}
			if test.nbf != nil {
				payload["nbf"] = test.nbf
			}
			if test.exp != nil {
				payload["exp"] = test.exp
			}
			parsed, err := (jwtvc.Format{}).Parse(t.Context(), signed(t, payload))
			if err != nil {
				t.Fatal(err)
			}
			if !parsed.Validity.NotBefore.Equal(test.before) || !parsed.Validity.NotAfter.Equal(test.end) {
				t.Fatalf("validity = %+v, want [%s, %s]", parsed.Validity, test.before, test.end)
			}
		})
	}
	for _, claim := range []string{"nbf", "exp"} {
		for _, value := range []any{nil, "1735689600", false, []any{1}, map[string]any{}, 1e30, -1e30, -62135596800, jsonv1.Number("1735689600.0000000001")} {
			t.Run(fmt.Sprintf("%s=%v", claim, value), func(t *testing.T) {
				fields := vc()
				delete(fields, "validFrom")
				delete(fields, "validUntil")
				assertMalformed(t, signed(t, map[string]any{"vc": fields, claim: value}))
			})
		}
	}
	assertMalformed(t, signed(t, map[string]any{"vc": vc(), "exp": 0}))
	assertMalformed(t, signed(t, map[string]any{"vc": vc(), "nbf": until.Add(time.Hour).Unix()}))
}

func TestTypeExpansion(t *testing.T) {
	for _, test := range []struct {
		name     string
		context  any
		expanded bool
	}{
		{"pinned", []any{"https://www.w3.org/ns/credentials/v2"}, true},
		{"unpinned", []any{"https://untrusted.example/context"}, false},
		{"invalid JSON-LD", 42, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			fields := vc()
			fields["@context"] = test.context
			parsed, err := (jwtvc.Format{}).Parse(t.Context(), signed(t, map[string]any{"vc": fields}))
			if err != nil {
				t.Fatal(err)
			}
			compact := []string{"VerifiableCredential", "https://example.test/EmployeeCredential"}
			if !test.expanded {
				if !reflect.DeepEqual(parsed.Types, compact) || len(parsed.Meta["type_values"]) != 0 {
					t.Fatalf("unexpanded Types = %v, Meta = %v", parsed.Types, parsed.Meta)
				}
				return
			}
			iri := "https://www.w3.org/2018/credentials#VerifiableCredential"
			if !slices.Contains(parsed.Types, iri) || !slices.Contains(parsed.Types, compact[0]) || !slices.Contains(parsed.Types, compact[1]) {
				t.Fatalf("Types = %v", parsed.Types)
			}
			sets := parsed.Meta["type_values"]
			if len(sets) != 1 || len(sets[0]) != 2 || !slices.Contains(sets[0], iri) || !slices.Contains(sets[0], compact[1]) {
				t.Fatalf("expanded-only type_values = %v", sets)
			}
		})
	}
}

func statusEntry() map[string]any {
	return map[string]any{"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "94567", "statusListCredential": "https://issuer.example/status"}
}

func messages() []any {
	return []any{
		map[string]any{"status": "0x0", "message": "unset"},
		map[string]any{"status": "0x1", "message": "one"},
		map[string]any{"status": "0x2", "message": "two"},
		map[string]any{"status": "0x3", "message": "three"},
	}
}

func TestStatusReferences(t *testing.T) {
	var entries []any
	var want []credential.StatusReference
	for _, purpose := range []string{"revocation", "suspension", "refresh", "message", "custom-purpose"} {
		entry := statusEntry()
		entry["statusPurpose"] = purpose
		size := 1
		if purpose == "message" {
			size = 2
			entry["statusSize"] = size
			entry["statusMessage"] = messages()
		}
		entries = append(entries, entry)
		var mapping []credential.StatusMessage
		if purpose == "message" {
			for i, text := range []string{"unset", "one", "two", "three"} {
				mapping = append(mapping, credential.StatusMessage{Value: i, Message: text})
			}
		}
		want = append(want, credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://issuer.example/status", Index: 94567, Purpose: purpose, Size: size, Messages: mapping})
	}
	fields := vc()
	fields["credentialStatus"] = entries
	parsed, err := (jwtvc.Format{}).Parse(t.Context(), signed(t, map[string]any{"vc": fields, "status": map[string]any{"status_list": map[string]any{"idx": 9, "uri": "https://issuer.example/token-status"}}}))
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, credential.StatusReference{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://issuer.example/token-status", Index: 9})
	if !reflect.DeepEqual(parsed.StatusReferences, want) {
		t.Fatalf("references = %+v, want %+v", parsed.StatusReferences, want)
	}
	for _, typeValue := range []any{"BitstringStatusListEntry", []any{"BitstringStatusListEntry"}, "https://www.w3.org/ns/credentials/status#BitstringStatusListEntry"} {
		entry := statusEntry()
		entry["type"] = typeValue
		fields["credentialStatus"] = entry
		parsed, err = (jwtvc.Format{}).Parse(t.Context(), signed(t, map[string]any{"vc": fields}))
		if err != nil || !reflect.DeepEqual(parsed.StatusReferences, want[:1]) {
			t.Fatalf("single entry = %+v, %v", parsed.StatusReferences, err)
		}
	}
}

func TestOtherStatusMechanism(t *testing.T) {
	fields := vc()
	fields["credentialStatus"] = statusEntry()
	for _, bsl := range []bool{true, false} {
		if !bsl {
			delete(fields, "credentialStatus")
		}
		raw := signed(t, map[string]any{"vc": fields, "status": map[string]any{"another_mechanism": map[string]any{"uri": "https://issuer.example/status"}}})
		parsed, err := (jwtvc.Format{}).Parse(t.Context(), raw)
		if err != nil {
			t.Fatal(err)
		}
		var want []credential.StatusReference
		if bsl {
			want = []credential.StatusReference{{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://issuer.example/status", Index: 94567, Purpose: "revocation", Size: 1}}
		}
		if !reflect.DeepEqual(parsed.StatusReferences, want) {
			t.Fatalf("references = %+v, want %+v", parsed.StatusReferences, want)
		}
	}
}

func TestRegisteredStatusEntries(t *testing.T) {
	const ns = "https://status.example/ns#"
	registry, err := vcdmstatus.NewRegistry(vcdmstatus.Bitstring(), vcdmstatus.Codec{Types: []string{ns + "ExampleStatusEntry"}, Decode: func(entry map[string]any) (credential.StatusReference, error) {
		list, ok := entry[ns+"list"].(string)
		if !ok {
			return credential.StatusReference{}, errors.New("list must be a string")
		}
		return credential.StatusReference{Mechanism: "example-list", URI: list, Index: 7}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	custom := map[string]any{"type": ns + "ExampleStatusEntry", ns + "list": "https://status.example/list"}
	fields := vc()
	fields["credentialStatus"] = []any{custom, statusEntry()}
	raw := signed(t, map[string]any{"vc": fields})
	parsed, err := (jwtvc.Format{Status: registry}).Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	want := []credential.StatusReference{
		{Mechanism: "example-list", URI: "https://status.example/list", Index: 7},
		{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://issuer.example/status", Index: 94567, Purpose: "revocation", Size: 1},
	}
	if !reflect.DeepEqual(parsed.StatusReferences, want) {
		t.Fatalf("references = %+v, want %+v", parsed.StatusReferences, want)
	}
	if _, err := (jwtvc.Format{}).Parse(t.Context(), raw); !errors.Is(err, credential.ErrMalformed) || !errors.Is(err, credential.ErrRefused) {
		t.Fatalf("zero Format Parse = %v; want the unregistered entry refused", err)
	}
	fields["credentialStatus"] = []any{statusEntry(), map[string]any{"type": ns + "OtherStatusEntry", ns + "list": "https://status.example/list"}}
	if parsed, err := (jwtvc.Format{Status: registry}).Parse(t.Context(), signed(t, map[string]any{"vc": fields})); !errors.Is(err, credential.ErrMalformed) || !errors.Is(err, credential.ErrRefused) {
		t.Fatalf("unknown entry Parse = %+v, %v; want malformed refusal", parsed.StatusReferences, err)
	}
}

func TestParseRefusals(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"type missing", func(v map[string]any) { delete(v, "type") }},
		{"type number", func(v map[string]any) { v["type"] = []any{12} }},
		{"issuer missing", func(v map[string]any) { delete(v, "issuer") }},
		{"issuer object without id", func(v map[string]any) { v["issuer"] = map[string]any{"name": "Issuer"} }},
		{"subject missing", func(v map[string]any) { delete(v, "credentialSubject") }},
		{"subject array empty", func(v map[string]any) { v["credentialSubject"] = []any{} }},
		{"subject array scalar", func(v map[string]any) { v["credentialSubject"] = []any{"Alice"} }},
		{"invalid date", func(v map[string]any) { v["validFrom"] = "yesterday" }},
		{"date number", func(v map[string]any) { v["validUntil"] = 1 }},
		{"zero date", func(v map[string]any) { v["validUntil"] = "0001-01-01T00:00:00Z" }},
		{"inverted validity", func(v map[string]any) { v["validFrom"] = "2028-01-01T00:00:00Z" }},
		{"status null", func(v map[string]any) { v["credentialStatus"] = nil }},
		{"status empty", func(v map[string]any) { v["credentialStatus"] = []any{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fields := vc()
			test.mutate(fields)
			assertMalformed(t, signed(t, map[string]any{"vc": fields}))
		})
	}
	for _, test := range []struct {
		field string
		value any
	}{
		{"type", "unknown"},
		{"type", []any{1}},
		{"statusPurpose", nil},
		{"statusPurpose", ""},
		{"id", "https://issuer.example/status"},
		{"id", 1},
		{"statusReference", []any{"relative"}},
		{"statusListCredential", "relative"},
		{"statusListCredential", "https://"},
		{"statusListIndex", -1},
		{"statusListIndex", "-1"},
		{"statusListIndex", "1.5"},
		{"statusListIndex", "9999999999999999999999999999999999999"},
		{"statusListIndex", "+1"},
		{"statusSize", 0},
		{"statusSize", 1.5},
		{"statusSize", nil},
		{"statusSize", "2"},
		{"statusSize", 2},
		{"statusMessage", []any{}},
		{"statusMessage", []any{nil, nil}},
	} {
		t.Run(fmt.Sprintf("%s=%v", test.field, test.value), func(t *testing.T) {
			entry := statusEntry()
			entry[test.field] = test.value
			fields := vc()
			fields["credentialStatus"] = entry
			assertMalformed(t, signed(t, map[string]any{"vc": fields}))
		})
	}
	for _, list := range []any{
		nil,
		map[string]any{"uri": "https://issuer.example/status"},
		map[string]any{"idx": -1, "uri": "https://issuer.example/status"},
		map[string]any{"idx": 1.5, "uri": "https://issuer.example/status"},
		map[string]any{"idx": 0, "uri": "relative"},
	} {
		assertMalformed(t, signed(t, map[string]any{"vc": vc(), "status": map[string]any{"status_list": list}}))
	}
	for _, status := range []any{nil, false, []any{}, "status"} {
		assertMalformed(t, signed(t, map[string]any{"vc": vc(), "status": status}))
	}
	for _, payload := range []string{`null`, `{}`, `{"vc":null}`, `{"vc":[]}`, `{"vc":{},"vc":{}}`} {
		assertMalformed(t, signedBytes(t, []byte(payload), nil))
	}
	assertMalformed(t, []byte("eyJhbGciOiJub25lIn0.e30."))
}

func assertMalformed(t *testing.T, raw []byte) {
	t.Helper()
	_, err := (jwtvc.Format{}).Parse(t.Context(), raw)
	if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, credential.ErrMalformed) {
		t.Fatalf("Parse = %v, want refused malformed credential", err)
	}
}

func TestVerifyProof(t *testing.T) {
	f := newFixture(t)
	verified, err := (jwtvc.Format{}).VerifyProof(t.Context(), f.Raw, f.Keys, credential.VerificationTime{Now: fixture.Now})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(verified.Candidates, []int{1}) || verified.Algorithm != "EdDSA" {
		t.Fatalf("proof verification = %+v", verified)
	}
	for _, keys := range [][]credential.ResolvedKeys{nil, {f.Keys[0], f.Keys[0]}, {{}}} {
		if _, err := (jwtvc.Format{}).VerifyProof(t.Context(), f.Raw, keys, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, credential.ErrRefused) {
			t.Fatalf("VerifyProof = %v", err)
		}
	}
	if _, err := (jwtvc.Format{}).VerifyProof(t.Context(), f.Raw, f.WrongKeys, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, jws.ErrSignature) {
		t.Fatalf("signature cause lost: %v", err)
	}
}

func TestVPJWT(t *testing.T) {
	f := newFixture(t)
	result, err := (jwtvc.Format{}).CreatePresentation(t.Context(), f.TokenInput, f.TokenInput.Holder.Signer(f.Store))
	if err != nil {
		t.Fatal(err)
	}
	var compact string
	if err := json.Unmarshal(result.Token, &compact); err != nil {
		t.Fatal(err)
	}
	message, err := jws.Parse(compact, jws.Algorithms())
	if err != nil {
		t.Fatal(err)
	}
	public, err := f.TokenInput.Holder.Public.CryptoKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := message.Verify(public)
	if err != nil {
		t.Fatalf("holder signature: %v", err)
	}
	var payload struct {
		Audience string `json:"aud"`
		Nonce    string `json:"nonce"`
		Issuer   string `json:"iss"`
		VP       struct {
			Holder      string   `json:"holder"`
			Credentials []string `json:"verifiableCredential"`
			Types       []string `json:"type"`
		} `json:"vp"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Audience != f.TokenInput.Audience || payload.Nonce != f.TokenInput.Nonce || payload.Issuer != "did:example:alice" || payload.VP.Holder != payload.Issuer || message.Header.KeyID != f.TokenInput.HolderMethod || !reflect.DeepEqual(payload.VP.Credentials, []string{string(f.Raw)}) || !reflect.DeepEqual(payload.VP.Types, []string{"VerifiablePresentation"}) {
		t.Fatalf("VP = %+v, kid = %q", payload, message.Header.KeyID)
	}
	in := f.TokenInput
	in.Holder = nil
	result, err = (jwtvc.Format{}).CreatePresentation(t.Context(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(result.Token, &compact); err != nil {
		t.Fatal(err)
	}
	if compact != string(f.Raw) || result.KeyBound {
		t.Fatalf("unbound presentation = %+v", result)
	}
}

type refusedStore struct {
	key.Store
	err error
}

func (s refusedStore) sign(context.Context, []byte) ([]byte, error) {
	return nil, s.err
}

func TestPresentRefusals(t *testing.T) {
	f := newFixture(t)
	for _, mutate := range []func(*presentation.TokenInput){func(in *presentation.TokenInput) { in.Nonce = "" }, func(in *presentation.TokenInput) { in.Audience = "" }, func(in *presentation.TokenInput) { in.HolderMethod = "" }, func(in *presentation.TokenInput) { in.Algorithms = []string{"EdDSA"} }} {
		in := f.TokenInput
		mutate(&in)
		if _, err := (jwtvc.Format{}).CreatePresentation(t.Context(), in, f.TokenInput.Holder.Signer(f.Store)); !errors.Is(err, presentation.ErrRefused) {
			t.Fatalf("Present = %v", err)
		}
	}
	for _, cause := range []error{key.ErrCancelled, key.ErrInvalidated, key.ErrUnsupported} {
		if _, err := (jwtvc.Format{}).CreatePresentation(t.Context(), f.TokenInput, (refusedStore{err: cause}).sign); !errors.Is(err, cause) {
			t.Fatalf("store cause lost: %v", err)
		}
	}
	if _, err := (jwtvc.Format{}).CreatePresentation(t.Context(), f.TokenInput, nil); err == nil || errors.Is(err, credential.ErrRefused) || errors.Is(err, presentation.ErrRefused) {
		t.Fatalf("nil store = %v", err)
	}
}

func tokenPaths(token []byte) ([]credential.ClaimPath, error) {
	var compact string
	if err := json.Unmarshal(token, &compact); err != nil {
		return nil, err
	}
	message, err := jws.Parse(compact, jws.Algorithms())
	if err != nil {
		return nil, err
	}
	var payload map[string]jsontext.Value
	if err := json.Unmarshal(message.UnverifiedPayload(), &payload); err != nil {
		return nil, err
	}
	if raw, ok := payload["vp"]; ok {
		var vp struct {
			Credentials []string `json:"verifiableCredential"`
		}
		if err := json.Unmarshal(raw, &vp); err != nil {
			return nil, err
		}
		if len(vp.Credentials) != 1 {
			return nil, errors.New("VP must carry one credential")
		}
		message, err = jws.Parse(vp.Credentials[0], jws.Algorithms())
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(message.UnverifiedPayload(), &payload); err != nil {
			return nil, err
		}
	}
	var claims any
	if err := json.Unmarshal(payload["vc"], &claims); err != nil {
		return nil, err
	}
	var paths []credential.ClaimPath
	var visit func(any, credential.ClaimPath)
	visit = func(value any, path credential.ClaimPath) {
		switch value := value.(type) {
		case map[string]any:
			for name, child := range value {
				visit(child, append(slices.Clone(path), name))
			}
		case []any:
			for i, child := range value {
				visit(child, append(slices.Clone(path), i))
			}
		default:
			paths = append(paths, path)
		}
	}
	visit(claims, nil)
	return paths, nil
}

func TestIssuerObjectAndTypeString(t *testing.T) {
	fields := vc()
	fields["issuer"] = map[string]any{"id": "https://issuer.example", "name": "Issuer"}
	fields["type"] = "VerifiableCredential"
	parsed, err := (jwtvc.Format{}).Parse(t.Context(), signed(t, map[string]any{"vc": fields}))
	if err != nil || parsed.ClaimedIssuer != "https://issuer.example" || !slices.Contains(parsed.Types, "VerifiableCredential") {
		t.Fatalf("Parse = %+v, %v", parsed, err)
	}
}

func invalidSignature(raw []byte) []byte {
	parts := strings.Split(string(raw), ".")
	parts[2] = strings.Repeat("A", len(parts[2]))
	return []byte(strings.Join(parts, "."))
}

func TestUnverifiedSignature(t *testing.T) {
	raw := signed(t, map[string]any{"vc": vc()})
	if _, err := (jwtvc.Format{}).Parse(t.Context(), invalidSignature(raw)); err != nil {
		t.Fatalf("Parse verified a signature: %v", err)
	}
}

func TestX5CLocator(t *testing.T) {
	private := fixture.Key(t, jose.EdDSA)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: fixture.Now, NotAfter: fixture.Now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"vc": vc()})
	if err != nil {
		t.Fatal(err)
	}
	raw := signedBytes(t, payload, map[string]any{"kid": "issuer-key", "x5c": []string{base64.StdEncoding.EncodeToString(der)}})
	parsed, err := (jwtvc.Format{}).Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed.KeyLocators, []credential.KeyLocator{{KeyID: "issuer-key", X5C: [][]byte{der}}}) {
		t.Fatalf("locator = %+v", parsed.KeyLocators)
	}
	assertMalformed(t, signedBytes(t, payload, map[string]any{"x5c": []string{"not-base64"}}))
	assertMalformed(t, signedBytes(t, payload, map[string]any{"kid": 42}))
}

func TestClaimsPreserveNumbers(t *testing.T) {
	fields := vc()
	fixtureSubject, ok := fields["credentialSubject"].(map[string]any)
	if !ok {
		t.Fatal("fixture credentialSubject must be an object")
	}
	fixtureSubject["account"] = int64(9007199254740993)
	parsed, err := (jwtvc.Format{}).Parse(t.Context(), signed(t, map[string]any{"vc": fields}))
	if err != nil {
		t.Fatal(err)
	}
	subject, ok := parsed.Claims["credentialSubject"].(map[string]any)
	if !ok {
		t.Fatalf("credentialSubject = %T, want object", parsed.Claims["credentialSubject"])
	}
	got := subject["account"]
	if got != jsonv1.Number("9007199254740993") {
		t.Fatalf("account = %#v, want the exact JSON number", got)
	}
}

func TestParseJWSCompactSerialization(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`))
	payload, err := json.Marshal(map[string]any{"vc": vc()})
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	input := header + "." + encoded
	for _, test := range []struct {
		name, raw string
		valid     bool
	}{
		{"compact", input + ".-_8", true},
		{"JSON serialization", `{"payload":"` + encoded + `","protected":"` + header + `","header":{"kid":"issuer-key"},"signature":"-_8"}`, false},
		{"space", input + ".-_8 ", false},
		{"padding", input + ".-_8=", false},
		{"standard base64", input + ".+/8", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.valid {
				if _, err := (jwtvc.Format{}).Parse(t.Context(), []byte(test.raw)); err != nil {
					t.Fatal(err)
				}
				return
			}
			assertMalformed(t, []byte(test.raw))
		})
	}
}

func TestParseRefusesNonCanonicalCompact(t *testing.T) {
	f := newFixture(t)
	if _, err := (jwtvc.Format{}).VerifyProof(t.Context(), f.Raw, f.Keys, credential.VerificationTime{Now: fixture.Now}); err != nil {
		t.Fatalf("valid control: VerifyProof: %v", err)
	}
	parsed, err := (jwtvc.Format{}).Parse(t.Context(), f.Raw)
	if err != nil || !bytes.Equal(parsed.Raw(), f.Raw) {
		t.Fatalf("valid control: raw = %q, error = %v", parsed.Raw(), err)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	paddingBits := string(f.Raw[:len(f.Raw)-1]) + string(alphabet[strings.IndexByte(alphabet, f.Raw[len(f.Raw)-1])|1])
	for _, test := range []struct{ name, raw string }{
		{"CR", "\r" + string(f.Raw)},
		{"LF", string(f.Raw) + "\n"},
		{"CRLF", strings.Replace(string(f.Raw), ".", ".\r\n", 1)},
		{"nonzero padding bits", paddingBits},
	} {
		t.Run(test.name, func(t *testing.T) { assertMalformed(t, []byte(test.raw)) })
	}
}

func TestSignedSubjectBinding(t *testing.T) {
	const holder = "did:key:zholder#zholder"
	for _, row := range []struct {
		name    string
		subject any
		sub     map[string]any
		want    string
		bad     bool
	}{
		{"same", map[string]any{"id": holder}, map[string]any{"sub": holder}, holder, false},
		{"subject only", map[string]any{"id": holder}, nil, holder, false},
		{"sub only", map[string]any{"name": "Alice"}, map[string]any{"sub": holder}, holder, false},
		{"singleton", []any{map[string]any{"id": holder}}, map[string]any{"sub": holder}, holder, false},
		{"absent", map[string]any{"name": "Alice"}, nil, "", false},
		{"non DID", map[string]any{"id": "https://example.test/alice"}, map[string]any{"sub": "https://example.test/alice"}, "", false},
		{"conflict", map[string]any{"id": holder}, map[string]any{"sub": "did:key:zother#zother"}, "", true},
		{"non DID conflict", map[string]any{"id": "https://example.test/alice"}, map[string]any{"sub": holder}, "", true},
		{"numeric id", map[string]any{"id": 42}, map[string]any{"sub": holder}, "", true},
		{"null id", map[string]any{"id": nil}, nil, "", true},
		{"null sub", map[string]any{"id": holder}, map[string]any{"sub": nil}, "", true},
		{"numeric sub", map[string]any{"id": holder}, map[string]any{"sub": 42}, "", true},
		{"multiple", []any{map[string]any{"id": holder}, map[string]any{"id": "did:key:zother"}}, nil, "", false},
		{"multiple with sub", []any{map[string]any{"name": "Alice"}, map[string]any{"name": "Bob"}}, map[string]any{"sub": holder}, "", false},
		{"multiple conflict", []any{map[string]any{"id": holder}, map[string]any{"id": "did:key:zother"}}, map[string]any{"sub": holder}, "", true},
	} {
		t.Run(row.name, func(t *testing.T) {
			fields := vc()
			fields["credentialSubject"] = row.subject
			payload := map[string]any{"vc": fields}
			for name, value := range row.sub {
				payload[name] = value
			}
			raw := signed(t, payload)
			parsed, err := (jwtvc.Format{}).Parse(t.Context(), raw)
			if row.bad {
				if !errors.Is(err, credential.ErrMalformed) {
					t.Fatalf("error = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(parsed.Raw(), raw) {
				t.Fatal("raw changed")
			}
			if row.want == "" {
				if parsed.KeyBinding != nil {
					t.Fatalf("unexpected binding: %+v", parsed.KeyBinding)
				}
				return
			}
			kb := parsed.KeyBinding
			if kb == nil || kb.Method != credential.KeyBindingMethodDID || kb.ID != row.want || len(kb.Public.JWK()) != 0 {
				t.Fatalf("declared binding = %+v", kb)
			}
		})
	}
}

func TestTypeExpansionPublishesDefinedTermsOnly(t *testing.T) {
	fields := vc()
	fields["@context"] = []any{"https://www.w3.org/2018/credentials/v1", map[string]any{"Degree": "urn:example:Degree"}}
	fields["type"] = []any{"VerifiableCredential", "Degree", "Degree"}
	raw := signed(t, map[string]any{"vc": fields})
	parsed, err := (jwtvc.Format{}).Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][][]string{"type_values": {{"https://www.w3.org/2018/credentials#VerifiableCredential", "urn:example:Degree"}}}
	if !reflect.DeepEqual(parsed.Meta, want) || !slices.Contains(parsed.Types, "Degree") || !slices.Contains(parsed.Types, "urn:example:Degree") || !reflect.DeepEqual(map[string]any(parsed.Claims), fields) || !bytes.Equal(parsed.Raw(), raw) {
		t.Fatalf("Parse = %+v; want expanded-only metadata %v and unchanged claims/raw", parsed, want)
	}
}
