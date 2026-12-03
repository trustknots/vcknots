package ldpvc_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/formattest"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
)

var _ wallet.Format = (*ldpvc.Format)(nil)

const (
	issuer       = "did:example:issuer"
	issuerMethod = issuer + "#key-1"
	holderMethod = "did:example:holder#key-1"
)

func newFormat(t *testing.T) *ldpvc.Format {
	t.Helper()
	f, err := ldpvc.New(ldpvc.Options{Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestNewDefaultClock(t *testing.T) {
	before := time.Now()
	f, err := ldpvc.New(ldpvc.Options{})
	if err != nil {
		t.Fatal(err)
	}
	proof := assertionOptions()
	proof.Created = before.Add(-time.Minute)
	v, err := f.VerifyProof(t.Context(), signed(t, document(), proof), []credential.IssuerKey{issuerKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	if v.At.Before(before) || v.At.After(time.Now()) {
		t.Fatalf("verification time = %v; want the default clock", v.At)
	}
}

func TestParseRefusesExpansionTypeAssertion(t *testing.T) {
	raw := []byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"issuer":"https://issuer.example","credentialSubject":{"":0}}`)
	parsed, err := newFormat(t).Parse(t.Context(), raw)
	var cause *runtime.TypeAssertionError
	if len(parsed.Raw()) != 0 || !errors.Is(err, credential.ErrRefused) || !errors.Is(err, dataintegrity.ErrInvalidDocument) || !errors.As(err, &cause) {
		t.Fatalf("parsed = %+v, error = %v; want empty, ErrRefused, ErrInvalidDocument and type assertion cause", parsed, err)
	}
}

func document() map[string]any {
	return map[string]any{
		"@context": []any{"https://www.w3.org/ns/credentials/v2", "https://w3id.org/security/data-integrity/v2", map[string]any{
			"EmployeeCredential": "https://example.org/EmployeeCredential", "role": "https://example.org/role",
		}},
		"type":              []any{"VerifiableCredential", "EmployeeCredential"},
		"issuer":            issuer,
		"validFrom":         fixture.Now.Add(-time.Hour).Format(time.RFC3339),
		"validUntil":        fixture.Now.Add(time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]any{"id": "did:example:holder", "role": "Engineer"},
	}
}

func encoded(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func decoded(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func signed(t *testing.T, doc map[string]any, options dataintegrity.ProofOptions) []byte {
	t.Helper()
	private, ok := fixture.Key(t, jose.EdDSA).(ed25519.PrivateKey)
	if !ok {
		t.Fatal("EdDSA fixture did not supply an ed25519.PrivateKey")
	}
	raw, err := dataintegrity.SignEdDSARDFC2022(encoded(t, doc), options, dataintegrity.Contexts(), func(message []byte) ([]byte, error) {
		return ed25519.Sign(private, message), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func assertionOptions() dataintegrity.ProofOptions {
	return dataintegrity.ProofOptions{VerificationMethod: issuerMethod, ProofPurpose: dataintegrity.ProofPurposeAssertionMethod, Created: fixture.Now.Add(-time.Minute)}
}

func issuerKey(t *testing.T) credential.IssuerKey {
	t.Helper()
	public, err := key.ParsePublicKey(encoded(t, jose.JSONWebKey{Key: fixture.Key(t, jose.EdDSA).Public()}))
	if err != nil {
		t.Fatal(err)
	}
	return credential.IssuerKey{KeyResolution: credential.KeyResolutionDID, Issuer: credential.IssuerID{Kind: credential.IssuerKindDID, Value: issuer}, Candidates: []key.PublicKey{public}}
}

func wrongKey(t *testing.T) credential.IssuerKey {
	t.Helper()
	seed := sha256.Sum256([]byte("wrong issuer"))
	public, err := key.ParsePublicKey(encoded(t, jose.JSONWebKey{Key: ed25519.NewKeyFromSeed(seed[:]).Public()}))
	if err != nil {
		t.Fatal(err)
	}
	k := issuerKey(t)
	k.Candidates = []key.PublicKey{public}
	return k
}

type countingStore struct {
	key.Store
	calls atomic.Int64
}

func (s *countingStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	s.calls.Add(1)
	return s.Store.Sign(ctx, id, alg, message)
}

func presentFixture(t *testing.T, raw []byte) (presentation.PresentInput, *countingStore) {
	t.Helper()
	store := &soft.Store{}
	refs, err := store.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	return presentation.PresentInput{
		Raw: raw, Holder: &refs[0], HolderMethod: holderMethod, Audience: "https://verifier.example", Nonce: "nonce-123",
		Disclose: []credential.ClaimPath{{"credentialSubject", "role"}}, Algorithms: []string{dataintegrity.CryptosuiteEdDSARDFC2022},
	}, &countingStore{Store: store}
}

func presentationKey(t *testing.T, in presentation.PresentInput) ed25519.PublicKey {
	t.Helper()
	public, err := in.Holder.Public.CryptoKey()
	if err != nil {
		t.Fatal(err)
	}
	ed, ok := public.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("presentation key = %T, want Ed25519", public)
	}
	return ed
}

func documentField[T any](t *testing.T, field string, value any) T {
	t.Helper()
	result, ok := value.(T)
	if !ok {
		t.Fatalf("%s = %T, want %T", field, value, result)
	}
	return result
}

func tokenClaims(t *testing.T, token []byte) map[string]any {
	t.Helper()
	doc := decoded(t, token)
	if credentials, ok := doc["verifiableCredential"].([]any); ok {
		if len(credentials) == 0 {
			t.Fatal("presentation has no embedded credential")
		}
		claims, ok := credentials[0].(map[string]any)
		if !ok {
			t.Fatalf("embedded credential = %T, want object", credentials[0])
		}
		return claims
	}
	return doc
}

func leaves(value any, path credential.ClaimPath) []credential.ClaimPath {
	var paths []credential.ClaimPath
	switch value := value.(type) {
	case map[string]any:
		for name, child := range value {
			paths = append(paths, leaves(child, append(slices.Clone(path), name))...)
		}
	case []any:
		for i, child := range value {
			paths = append(paths, leaves(child, append(slices.Clone(path), i))...)
		}
	default:
		paths = append(paths, path)
	}
	return paths
}

func TestFormat(t *testing.T) {
	raw := signed(t, document(), assertionOptions())
	in, store := presentFixture(t, raw)
	formattest.TestFormat(t, newFormat(t), formattest.Fixture{
		Raw: raw, Keys: []credential.IssuerKey{issuerKey(t)}, WrongKeys: []credential.IssuerKey{wrongKey(t)},
		PresentInput: in, Store: store, PortCalls: func() int { return int(store.calls.Load()) },
		Disclosed: func(token []byte) ([]credential.ClaimPath, error) { return leaves(tokenClaims(t, token), nil), nil },
	})
}

func TestLDPRoundTrip(t *testing.T) {
	raw := signed(t, document(), assertionOptions())
	format := newFormat(t)
	parsed, err := format.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.Raw(), raw) || parsed.Format != "ldp_vc" || parsed.ClaimedIssuer != issuer || parsed.Disclosure.Selectable {
		t.Fatalf("parsed fields = %+v", parsed)
	}
	for _, typ := range []string{"VerifiableCredential", "EmployeeCredential", "https://www.w3.org/2018/credentials#VerifiableCredential", "https://example.org/EmployeeCredential"} {
		if !slices.Contains(parsed.Types, typ) {
			t.Errorf("missing type %q: %v", typ, parsed.Types)
		}
	}
	if got := parsed.Meta["type_values"]; !reflect.DeepEqual(got, [][]string{{"https://www.w3.org/2018/credentials#VerifiableCredential", "https://example.org/EmployeeCredential"}}) {
		t.Fatalf("expanded type_values = %v", got)
	}
	subject, ok := parsed.Claims["credentialSubject"].(map[string]any)
	if !ok {
		t.Fatalf("credentialSubject = %T, want object", parsed.Claims["credentialSubject"])
	}
	if got := subject["role"]; got != "Engineer" {
		t.Fatalf("claim = %v", got)
	}
	if parsed.KeyBinding == nil || parsed.KeyBinding.ID != "did:example:holder" || !parsed.Validity.NotBefore.Equal(fixture.Now.Add(-time.Hour)) || !parsed.Validity.NotAfter.Equal(fixture.Now.Add(time.Hour)) {
		t.Fatalf("binding/validity = %+v / %+v", parsed.KeyBinding, parsed.Validity)
	}
	verified, err := format.VerifyProof(t.Context(), raw, []credential.IssuerKey{issuerKey(t)})
	if err != nil || verified.RawDigest != parsed.Digest() || !reflect.DeepEqual(verified.Candidates, []int{0}) || !verified.At.Equal(fixture.Now) {
		t.Fatalf("VerifyProof = %+v, %v", verified, err)
	}
	in, store := presentFixture(t, raw)
	shown, err := format.Present(t.Context(), in, store)
	if err != nil {
		t.Fatal(err)
	}
	rawProof := decoded(t, shown.Token)["proof"]
	proof, ok := rawProof.(map[string]any)
	if !ok {
		t.Fatalf("presentation proof = %T, want object", rawProof)
	}
	if proof["verificationMethod"] != holderMethod || proof["proofPurpose"] != "authentication" || proof["created"] != fixture.Now.Format(time.RFC3339) {
		t.Fatalf("holder proof = %+v", proof)
	}
	public := presentationKey(t, in)
	err = dataintegrity.VerifyEdDSARDFC2022(shown.Token, dataintegrity.Contexts(), []ed25519.PublicKey{public}, dataintegrity.VerifyOptions{
		ProofPurpose: "authentication", VerificationMethod: holderMethod, Challenge: in.Nonce, Domain: in.Audience, Now: fixture.Now,
	})
	if err != nil {
		t.Fatalf("VP proof: %v", err)
	}
	if !reflect.DeepEqual(tokenClaims(t, shown.Token), decoded(t, raw)) || !shown.KeyBound || store.calls.Load() != 1 {
		t.Fatal("VP did not disclose the entire original VC through one holder signature")
	}
}

func TestLDPProofBindsNonceAndDomain(t *testing.T) {
	in, store := presentFixture(t, signed(t, document(), assertionOptions()))
	shown, err := newFormat(t).Present(t.Context(), in, store)
	if err != nil {
		t.Fatal(err)
	}
	public := presentationKey(t, in)
	options := dataintegrity.VerifyOptions{ProofPurpose: "authentication", Challenge: in.Nonce, Domain: in.Audience, Now: fixture.Now}
	if err := dataintegrity.VerifyEdDSARDFC2022(shown.Token, dataintegrity.Contexts(), []ed25519.PublicKey{public}, options); err != nil {
		t.Fatalf("nonce and domain binding: %v", err)
	}
	for _, field := range []string{"challenge", "domain"} {
		t.Run(field, func(t *testing.T) {
			options := options
			if field == "challenge" {
				options.Challenge = "another-nonce"
			} else {
				options.Domain = "another-verifier"
			}
			if err := dataintegrity.VerifyEdDSARDFC2022(shown.Token, dataintegrity.Contexts(), []ed25519.PublicKey{public}, options); !errors.Is(err, dataintegrity.ErrInvalidProof) {
				t.Fatalf("wrong %s expectation = %v", field, err)
			}
		})
	}
}

func TestUnpinnedContextRefused(t *testing.T) {
	var fetches atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/ld+json")
		_, err := w.Write([]byte(`{"@context":{"extra":"https://example.org/extra"}}`))
		if err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	doc := decoded(t, signed(t, document(), assertionOptions()))
	doc["@context"] = append(documentField[[]any](t, "@context", doc["@context"]), server.URL)
	raw := encoded(t, doc)
	_, err := newFormat(t).Parse(t.Context(), raw)
	if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, dataintegrity.ErrContextNotPinned) {
		t.Fatalf("unpinned Parse = %v; want ErrRefused and ErrContextNotPinned", err)
	}
	if _, err := newFormat(t).VerifyProof(t.Context(), raw, []credential.IssuerKey{issuerKey(t)}); !errors.Is(err, dataintegrity.ErrContextNotPinned) {
		t.Fatalf("unpinned VerifyProof = %v", err)
	}
	if n := fetches.Load(); n != 0 {
		t.Fatalf("fetched unpinned context %d times", n)
	}
}

func TestIndexKeysCannotChangeClaims(t *testing.T) {
	doc := document()
	contexts := documentField[[]any](t, "@context", doc["@context"])
	documentField[map[string]any](t, "@context[2]", contexts[2])["roles"] = map[string]any{"@id": "https://example.org/roles", "@container": "@index"}
	documentField[map[string]any](t, "credentialSubject", doc["credentialSubject"])["roles"] = map[string]any{"trusted": map[string]any{"role": "Engineer"}}
	raw := signed(t, doc, assertionOptions())
	changed := decoded(t, raw)
	roles := documentField[map[string]any](t, "roles", documentField[map[string]any](t, "credentialSubject", changed["credentialSubject"])["roles"])
	roles["attacker"] = roles["trusted"]
	delete(roles, "trusted")
	public, ok := fixture.Key(t, jose.EdDSA).Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("EdDSA fixture did not supply an ed25519.PublicKey")
	}
	if err := dataintegrity.VerifyEdDSARDFC2022(encoded(t, changed), dataintegrity.Contexts(), []ed25519.PublicKey{public}, dataintegrity.VerifyOptions{ProofPurpose: "assertionMethod", Now: fixture.Now}); err != nil {
		t.Fatalf("fixture must preserve the RDF signature: %v", err)
	}
	for _, raw := range [][]byte{raw, encoded(t, changed)} {
		if _, err := newFormat(t).Parse(t.Context(), raw); !errors.Is(err, credential.ErrRefused) || !strings.Contains(err.Error(), "@index") {
			t.Fatalf("index Parse = %v", err)
		}
	}
}

func TestLDPProofPurposeAndClock(t *testing.T) {
	for _, row := range []struct {
		name    string
		options dataintegrity.ProofOptions
		clock   time.Time
		refused bool
	}{
		{"assertion", assertionOptions(), fixture.Now, false},
		{"authentication cannot assert", dataintegrity.ProofOptions{VerificationMethod: issuerMethod, ProofPurpose: "authentication", Created: fixture.Now.Add(-time.Minute)}, fixture.Now, true},
		{"future at clock", assertionOptions(), fixture.Now.Add(-time.Hour), true},
	} {
		t.Run(row.name, func(t *testing.T) {
			format, err := ldpvc.New(ldpvc.Options{Now: func() time.Time { return row.clock }})
			if err != nil {
				t.Fatal(err)
			}
			_, err = format.VerifyProof(t.Context(), signed(t, document(), row.options), []credential.IssuerKey{issuerKey(t)})
			if row.refused {
				if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, dataintegrity.ErrInvalidProof) {
					t.Fatalf("VerifyProof = %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLDPProofBindsCredentialClaims(t *testing.T) {
	doc := decoded(t, signed(t, document(), assertionOptions()))
	documentField[map[string]any](t, "credentialSubject", doc["credentialSubject"])["role"] = "Administrator"
	if _, err := newFormat(t).VerifyProof(t.Context(), encoded(t, doc), []credential.IssuerKey{issuerKey(t)}); !errors.Is(err, credential.ErrRefused) || !errors.Is(err, dataintegrity.ErrInvalidProof) {
		t.Fatalf("changed claim VerifyProof = %v", err)
	}
}

func TestLDPProofSet(t *testing.T) {
	first := decoded(t, signed(t, document(), assertionOptions()))
	secondOptions := assertionOptions()
	secondOptions.VerificationMethod = issuer + "#key-2"
	second := decoded(t, signed(t, document(), secondOptions))
	first["proof"] = []any{first["proof"], second["proof"]}
	raw := encoded(t, first)
	format := newFormat(t)
	parsed, err := format.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	want := []credential.KeyLocator{{VerificationMethod: issuerMethod, ProofPurpose: "assertionMethod"}, {VerificationMethod: secondOptions.VerificationMethod, ProofPurpose: "assertionMethod"}}
	if !reflect.DeepEqual(parsed.KeyLocators, want) {
		t.Fatalf("locators = %+v", parsed.KeyLocators)
	}
	keys := []credential.IssuerKey{issuerKey(t), issuerKey(t)}
	if _, err := format.VerifyProof(t.Context(), raw, keys); err != nil {
		t.Fatal(err)
	}
	for _, row := range []string{"wrong second key", "no second candidates", "missing resolver", "bad second proof"} {
		t.Run(row, func(t *testing.T) {
			keys := slices.Clone(keys)
			doc := decoded(t, raw)
			switch row {
			case "wrong second key":
				keys[1] = wrongKey(t)
			case "no second candidates":
				keys[1].Candidates = nil
			case "missing resolver":
				keys = keys[:1]
			case "bad second proof":
				documentField[map[string]any](t, "proof[1]", documentField[[]any](t, "proof", doc["proof"])[1])["proofValue"] = "z1111"
			}
			if _, err := format.VerifyProof(t.Context(), encoded(t, doc), keys); !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("VerifyProof = %v", err)
			}
		})
	}
}

func TestLDPProofSetSharedMethod(t *testing.T) {
	first := decoded(t, signed(t, document(), assertionOptions()))
	options := assertionOptions()
	options.Created = options.Created.Add(-time.Second)
	second := decoded(t, signed(t, document(), options))
	first["proof"] = []any{first["proof"], second["proof"]}
	keys := []credential.IssuerKey{issuerKey(t), issuerKey(t)}
	if _, err := newFormat(t).VerifyProof(t.Context(), encoded(t, first), keys); err != nil {
		t.Fatalf("proofs naming one method: %v", err)
	}
}

func TestLDPRefusals(t *testing.T) {
	raw := signed(t, document(), assertionOptions())
	for _, row := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"missing proof", func(d map[string]any) { delete(d, "proof") }},
		{"empty proof set", func(d map[string]any) { d["proof"] = []any{} }},
		{"unsupported suite", func(d map[string]any) {
			documentField[map[string]any](t, "proof", d["proof"])["cryptosuite"] = "bbs-2023"
		}},
		{"missing method", func(d map[string]any) {
			delete(documentField[map[string]any](t, "proof", d["proof"]), "verificationMethod")
		}},
		{"malformed validity", func(d map[string]any) { d["validFrom"] = "yesterday" }},
		{"inverted validity", func(d map[string]any) { d["validUntil"] = fixture.Now.Add(-2 * time.Hour).Format(time.RFC3339) }},
		{"missing issuer", func(d map[string]any) { delete(d, "issuer") }},
		{"missing subject", func(d map[string]any) { delete(d, "credentialSubject") }},
		{"scalar subject", func(d map[string]any) { d["credentialSubject"] = "Engineer" }},
		{"empty subjects", func(d map[string]any) { d["credentialSubject"] = []any{} }},
		{"relative issuer", func(d map[string]any) { d["issuer"] = "issuer" }},
		{"non credential", func(d map[string]any) { d["type"] = "VerifiablePresentation" }},
		{"unsupported status", func(d map[string]any) { d["credentialStatus"] = map[string]any{"type": "UnknownEntry"} }},
		{"multibit status without messages", func(d map[string]any) {
			d["credentialStatus"] = map[string]any{"type": "BitstringStatusListEntry", "statusPurpose": "message", "statusListIndex": "5", "statusListCredential": "https://issuer.example/status/42", "statusSize": 2}
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := decoded(t, raw)
			row.change(d)
			if _, err := newFormat(t).Parse(t.Context(), encoded(t, d)); !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("Parse = %v", err)
			}
		})
	}
	for _, malformed := range [][]byte{nil, []byte(`null`), []byte(`[]`), []byte(`{"type":"a","type":"b"}`), append(bytes.Clone(raw), []byte(` {}`)...)} {
		if _, err := newFormat(t).Parse(t.Context(), malformed); !errors.Is(err, credential.ErrRefused) {
			t.Errorf("malformed Parse = %v", err)
		}
	}
}

func TestLDPStatusAndIssuerObject(t *testing.T) {
	doc := document()
	doc["issuer"] = map[string]any{"id": issuer}
	doc["credentialStatus"] = []any{map[string]any{"id": "https://issuer.example/status/42#5", "type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "5", "statusListCredential": "https://issuer.example/status/42"}}
	raw := signed(t, doc, assertionOptions())
	parsed, err := newFormat(t).Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	want := []credential.StatusReference{{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://issuer.example/status/42", Index: 5, Purpose: "revocation", Size: 1}}
	if !reflect.DeepEqual(parsed.Status, want) || parsed.ClaimedIssuer != issuer {
		t.Fatalf("Parse status/issuer = %+v / %q", parsed.Status, parsed.ClaimedIssuer)
	}
}

func TestLDPStatusIndexRepresentation(t *testing.T) {
	for _, index := range []string{"0", "5", "+5", "007"} {
		t.Run(index, func(t *testing.T) {
			doc := document()
			doc["credentialStatus"] = map[string]any{"id": "https://issuer.example/status/42#" + index, "type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": index, "statusListCredential": "https://issuer.example/status/42"}
			_, err := newFormat(t).Parse(t.Context(), signed(t, doc, assertionOptions()))
			if index == "0" || index == "5" || index == "007" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("statusListIndex %q: %v", index, err)
			}
		})
	}
}

func TestLDPHolderRequiresCredentialBinding(t *testing.T) {
	doc := document()
	delete(documentField[map[string]any](t, "credentialSubject", doc["credentialSubject"]), "id")
	raw := signed(t, doc, assertionOptions())
	in, store := presentFixture(t, raw)
	if _, err := newFormat(t).Present(t.Context(), in, store); !errors.Is(err, credential.ErrRefused) {
		t.Fatalf("unbound holder: %v", err)
	}
	if store.calls.Load() != 0 {
		t.Fatal("signed for an unbound holder")
	}
	in.Holder = nil
	if shown, err := newFormat(t).Present(t.Context(), in, store); err != nil || shown.KeyBound || !bytes.Equal(shown.Token, raw) {
		t.Fatalf("bearer presentation = %+v, %v", shown, err)
	}
}

type refusingStore struct {
	key.Store
	err error
}

func (s *refusingStore) Sign(context.Context, string, key.Algorithm, []byte) ([]byte, error) {
	return nil, s.err
}

func TestLDPPresentRefusals(t *testing.T) {
	in, store := presentFixture(t, signed(t, document(), assertionOptions()))
	for _, row := range []struct {
		name   string
		change func(*presentation.PresentInput)
	}{
		{"nonce", func(in *presentation.PresentInput) { in.Nonce = "" }},
		{"audience", func(in *presentation.PresentInput) { in.Audience = "" }},
		{"method", func(in *presentation.PresentInput) { in.HolderMethod = "" }},
		{"different holder", func(in *presentation.PresentInput) { in.HolderMethod = "did:example:another#key" }},
		{"algorithm", func(in *presentation.PresentInput) { in.Algorithms = []string{"bbs-2023"} }},
		{"transaction data", func(in *presentation.PresentInput) { in.TransactionData = []presentation.TransactionData{{}} }},
	} {
		t.Run(row.name, func(t *testing.T) {
			copy := in
			row.change(&copy)
			before := store.calls.Load()
			if _, err := newFormat(t).Present(t.Context(), copy, store); err == nil {
				t.Fatal("Present accepted invalid input")
			}
			if store.calls.Load() != before {
				t.Fatal("signed refused input")
			}
		})
	}
	for _, refusal := range []error{key.ErrCancelled, key.ErrInvalidated, key.ErrUnsupported, errors.New("device fault")} {
		if _, err := newFormat(t).Present(t.Context(), in, &refusingStore{err: refusal}); !errors.Is(err, refusal) {
			t.Fatalf("signer cause lost: %v", err)
		}
	}
}

func TestLDPCandidateOrder(t *testing.T) {
	k := issuerKey(t)
	k.Candidates = append(slices.Clone(wrongKey(t).Candidates), k.Candidates...)
	verified, err := newFormat(t).VerifyProof(t.Context(), signed(t, document(), assertionOptions()), []credential.IssuerKey{k})
	if err != nil || !reflect.DeepEqual(verified.Candidates, []int{1}) {
		t.Fatalf("candidate selection = %+v, %v", verified, err)
	}
}

func TestLDPContextSemantics(t *testing.T) {
	doc := document()
	documentField[map[string]any](t, "@context[2]", documentField[[]any](t, "@context", doc["@context"])[2])["EmployeeCredential"] = "https://another.example/Employee"
	parsed, err := newFormat(t).Parse(t.Context(), signed(t, doc, assertionOptions()))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(parsed.Meta["type_values"][0], "https://another.example/Employee") || slices.Contains(parsed.Meta["type_values"][0], "https://example.org/EmployeeCredential") {
		t.Fatalf("type did not follow context: %v", parsed.Meta)
	}
}

func TestLDPParseKeepsRawIdentity(t *testing.T) {
	raw := signed(t, document(), assertionOptions())
	spaced := append([]byte(" \n"), raw...)
	first, err := newFormat(t).Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	second, err := newFormat(t).Parse(t.Context(), spaced)
	if err != nil {
		t.Fatal(err)
	}
	if first.Digest() == second.Digest() || !bytes.Equal(second.Raw(), spaced) || !reflect.DeepEqual(first.Meta, second.Meta) {
		t.Fatal("raw identity or semantic fields changed")
	}
}
