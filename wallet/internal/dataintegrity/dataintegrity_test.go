package dataintegrity

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2/base58"
	"github.com/piprate/json-gold/ld"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
)

// The W3C vectors below are quoted from VC Data Integrity EdDSA Cryptosuites v1.0,
// W3C Recommendation 15 May 2025, https://www.w3.org/TR/vc-di-eddsa/ Appendix B.1.
const (
	w3cPublicKeyMultibase = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2" // Example 7
	w3cSecretKeyMultibase = "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq" // Example 7

	// Example 8.
	w3cUnsecured = `{
    "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "https://www.w3.org/ns/credentials/examples/v2"
    ],
    "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
    "type": ["VerifiableCredential", "AlumniCredential"],
    "name": "Alumni Credential",
    "description": "A minimum viable example of an Alumni Credential.",
    "issuer": "https://vc.example/issuers/5678",
    "validFrom": "2023-01-01T00:00:00Z",
    "credentialSubject": {
        "id": "did:example:abcdefgh",
        "alumniOf": "The School of Examples"
    }
}`

	// Example 9.
	w3cCanonicalUnsecured = `<did:example:abcdefgh> <https://www.w3.org/ns/credentials/examples#alumniOf> "The School of Examples" .
<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/2018/credentials#VerifiableCredential> .
<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/ns/credentials/examples#AlumniCredential> .
<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <https://schema.org/description> "A minimum viable example of an Alumni Credential." .
<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <https://schema.org/name> "Alumni Credential" .
<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <https://www.w3.org/2018/credentials#credentialSubject> <did:example:abcdefgh> .
<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <https://www.w3.org/2018/credentials#issuer> <https://vc.example/issuers/5678> .
<urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33> <https://www.w3.org/2018/credentials#validFrom> "2023-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .
`
	w3cUnsecuredHash = "517744132ae165a5349155bef0bb0cf2258fff99dfe1dbd914b938d775a36017" // Example 10

	// Example 11.
	w3cProofOptions = `{
  "type": "DataIntegrityProof",
  "cryptosuite": "eddsa-rdfc-2022",
  "created": "2023-02-24T23:36:38Z",
  "verificationMethod": "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
  "proofPurpose": "assertionMethod",
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://www.w3.org/ns/credentials/examples/v2"
  ]
}`

	// Example 12.
	w3cCanonicalProofOptions = `_:c14n0 <http://purl.org/dc/terms/created> "2023-02-24T23:36:38Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .
_:c14n0 <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://w3id.org/security#DataIntegrityProof> .
_:c14n0 <https://w3id.org/security#cryptosuite> "eddsa-rdfc-2022"^^<https://w3id.org/security#cryptosuiteString> .
_:c14n0 <https://w3id.org/security#proofPurpose> <https://w3id.org/security#assertionMethod> .
_:c14n0 <https://w3id.org/security#verificationMethod> <did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2> .
`
	w3cProofOptionsHash = "bea7b7acfbad0126b135104024a5f1733e705108f42d59668b05c0c50004c6b0"                                                                 // Example 13
	w3cHashData         = "bea7b7acfbad0126b135104024a5f1733e705108f42d59668b05c0c50004c6b0517744132ae165a5349155bef0bb0cf2258fff99dfe1dbd914b938d775a36017" // Example 14
	w3cSignatureHex     = "4d8e53c2d5b3f2a7891753eb16ca993325bdb0d3cfc5be1093d0a18426f5ef8578cadc0fd4b5f4dd0d1ce0aefd15ab120b7a894d0eb094ffda4e6553cd1ed50d" // Example 15
	w3cProofValue       = "z2YwC8z3ap7yx1nZYCg4L3j3ApHsF8kgPdSb5xoS1VR7vPG3F561B52hYnQF9iseabecm3ijx4K1FBTQsCZahKZme"                                        // Example 16
	w3cVerification     = "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
)

// assertionNow verifies an assertionMethod proof created before 2026-11-07.
var assertionNow = VerifyOptions{ProofPurpose: ProofPurposeAssertionMethod, Now: time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)}

// pinned holds the two W3C contexts as served by w3.org on 2026-11-06.
func pinned(t *testing.T) PinnedContexts {
	t.Helper()
	contexts := PinnedContexts{}
	for url, file := range map[string]string{
		"https://www.w3.org/ns/credentials/v2":          "testdata/credentials-v2.jsonld",
		"https://www.w3.org/ns/credentials/examples/v2": "testdata/credentials-examples-v2.jsonld",
	} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		contexts[url] = raw
	}
	return contexts
}

// signObject signs the JSON encoding of document and parses the result back.
func signObject(t *testing.T, document map[string]any, options ProofOptions, contexts PinnedContexts, sign SignFunc) (map[string]any, error) {
	t.Helper()
	secured, err := SignEdDSARDFC2022(encode(t, document), options, contexts, sign)
	if err != nil {
		return nil, err
	}
	return object(t, string(secured)), nil
}

func verifyObject(t *testing.T, document map[string]any, contexts PinnedContexts, keys []ed25519.PublicKey, options VerifyOptions) error {
	t.Helper()
	return VerifyEdDSARDFC2022(encode(t, document), contexts, keys, options)
}

func encode(t *testing.T, document map[string]any) []byte {
	t.Helper()
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func object(t *testing.T, text string) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		t.Fatal(err)
	}
	return value
}

// multikey decodes a base58-btc Multikey and strips its two-byte multicodec header.
func multikey(t *testing.T, encoded string, header [2]byte) []byte {
	t.Helper()
	decoded := base58.Decode(strings.TrimPrefix(encoded, "z"))
	if len(decoded) != 34 || decoded[0] != header[0] || decoded[1] != header[1] {
		t.Fatalf("unexpected multikey %s", encoded)
	}
	return decoded[2:]
}

func w3cKeys(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	private := ed25519.NewKeyFromSeed(multikey(t, w3cSecretKeyMultibase, [2]byte{0x80, 0x26}))
	public := ed25519.PublicKey(multikey(t, w3cPublicKeyMultibase, [2]byte{0xed, 0x01}))
	if !public.Equal(private.Public()) {
		t.Fatal("the W3C key pair does not match")
	}
	return private, public
}

func hexHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func TestEdDSARDFC2022Vectors(t *testing.T) {
	contexts := pinned(t)
	private, public := w3cKeys(t)
	unsecured := object(t, w3cUnsecured)

	canonical, err := canonicalize(unsecured, contexts)
	if err != nil {
		t.Fatal(err)
	}
	if canonical != w3cCanonicalUnsecured {
		t.Fatalf("Example 9 differs:\n%s", canonical)
	}
	if got := hexHash(canonical); got != w3cUnsecuredHash {
		t.Fatalf("Example 10: got %s", got)
	}

	canonicalOptions, err := canonicalize(object(t, w3cProofOptions), contexts)
	if err != nil {
		t.Fatal(err)
	}
	if canonicalOptions != w3cCanonicalProofOptions {
		t.Fatalf("Example 12 differs:\n%s", canonicalOptions)
	}
	if got := hexHash(canonicalOptions); got != w3cProofOptionsHash {
		t.Fatalf("Example 13: got %s", got)
	}

	created := time.Date(2023, 2, 24, 23, 36, 38, 0, time.UTC)
	var signed []byte
	secured, err := signObject(t, unsecured, ProofOptions{
		VerificationMethod: w3cVerification,
		ProofPurpose:       ProofPurposeAssertionMethod,
		Created:            created,
	}, contexts, func(message []byte) ([]byte, error) {
		signed = message
		return ed25519.Sign(private, message), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(signed); got != w3cHashData {
		t.Fatalf("Example 14: got %s", got)
	}
	proof := fixture.As[map[string]any](secured["proof"])
	if got := hex.EncodeToString(base58.Decode(strings.TrimPrefix(fixture.As[string](proof["proofValue"]), "z"))); got != w3cSignatureHex {
		t.Fatalf("Example 15: got %s", got)
	}
	if proof["proofValue"] != w3cProofValue {
		t.Fatalf("Example 16: got %v", proof["proofValue"])
	}

	// Example 17 is Example 8 with the Example 11 proof and Example 16 proofValue.
	example17 := maps.Clone(unsecured)
	example17["proof"] = map[string]any{
		"type":               ProofType,
		"cryptosuite":        CryptosuiteEdDSARDFC2022,
		"created":            "2023-02-24T23:36:38Z",
		"verificationMethod": w3cVerification,
		"proofPurpose":       ProofPurposeAssertionMethod,
		"proofValue":         w3cProofValue,
	}
	if err := verifyObject(t, example17, contexts, []ed25519.PublicKey{public}, assertionNow); err != nil {
		t.Fatalf("Example 17: %v", err)
	}
	withOptionsContext := maps.Clone(example17)
	withOptionsContext["proof"] = maps.Clone(fixture.As[map[string]any](example17["proof"]))
	fixture.As[map[string]any](withOptionsContext["proof"])["@context"] = unsecured["@context"]
	if err := verifyObject(t, withOptionsContext, contexts, []ed25519.PublicKey{public}, assertionNow); err != nil {
		t.Fatalf("Example 17 with the Example 11 @context in its proof: %v", err)
	}

	altered := maps.Clone(example17)
	altered["credentialSubject"] = map[string]any{"id": "did:example:abcdefgh", "alumniOf": "Another School"}
	if err := verifyObject(t, altered, contexts, []ed25519.PublicKey{public}, assertionNow); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("one altered triple: got %v, want ErrInvalidProof", err)
	}
	other := fixture.As[ed25519.PublicKey](ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public())
	if err := verifyObject(t, example17, contexts, []ed25519.PublicKey{other, public}, assertionNow); err != nil {
		t.Fatalf("any given key verifies: %v", err)
	}
	if err := verifyObject(t, example17, contexts, []ed25519.PublicKey{other}, assertionNow); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("wrong key: got %v, want ErrInvalidProof", err)
	}
}

func TestUnpinnedContextIsRefusedWithoutFetching(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/ld+json")
		if _, err := fmt.Fprint(w, `{"@context":{"@vocab":"https://example.test/vocab#"}}`); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()

	contexts := pinned(t)
	_, public := w3cKeys(t)
	document := object(t, w3cUnsecured)
	document["@context"] = []any{"https://www.w3.org/ns/credentials/v2", server.URL + "/context"}
	secured := maps.Clone(document)
	secured["proof"] = map[string]any{
		"type": ProofType, "cryptosuite": CryptosuiteEdDSARDFC2022, "created": "2023-02-24T23:36:38Z",
		"verificationMethod": w3cVerification, "proofPurpose": ProofPurposeAssertionMethod, "proofValue": w3cProofValue,
	}
	sign := func(message []byte) ([]byte, error) { return make([]byte, ed25519.SignatureSize), nil }

	_, canonicalizeErr := canonicalize(document, contexts)
	_, signErr := signObject(t, document, ProofOptions{VerificationMethod: w3cVerification, ProofPurpose: ProofPurposeAssertionMethod, Created: time.Now()}, contexts, sign)
	verifyErr := verifyObject(t, secured, contexts, []ed25519.PublicKey{public}, assertionNow)
	for name, err := range map[string]error{"Canonicalize": canonicalizeErr, "Sign": signErr, "Verify": verifyErr} {
		if !errors.Is(err, ErrContextNotPinned) || !strings.Contains(err.Error(), server.URL) {
			t.Errorf("%s: got %v, want ErrContextNotPinned naming %s", name, err, server.URL)
		}
		if errors.Is(err, ErrInvalidDocument) || errors.Is(err, ErrCanonicalization) {
			t.Errorf("%s: unpinned context also matches another refusal: %v", name, err)
		}
		var cause *ld.JsonLdError
		if !errors.As(err, &cause) {
			t.Errorf("%s: JSON-LD loading cause lost: %v", name, err)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("the context server received %d requests", n)
	}
}

func TestCanonicalizeRefusesATermItWouldDrop(t *testing.T) {
	document := object(t, w3cUnsecured)
	document["@context"] = "https://www.w3.org/ns/credentials/v2"
	if _, err := canonicalize(document, pinned(t)); !errors.Is(err, ErrCanonicalization) {
		t.Fatalf("got %v, want ErrCanonicalization", err)
	}
}

// withTerm adds an inline context defining term after the pinned contexts.
func withTerm(d map[string]any, term string, definition any) {
	d["@context"] = append(fixture.As[[]any](d["@context"]), map[string]any{term: definition})
}

func TestMembersJSONGoldWouldDropAreRefused(t *testing.T) {
	contexts := pinned(t)
	cases := map[string]func(document map[string]any){
		"relative issuer":        func(d map[string]any) { d["issuer"] = "issuers/honest" },
		"relative issuer object": func(d map[string]any) { d["issuer"] = map[string]any{"id": "issuers/honest", "name": "n"} },
		"relative subject id":    func(d map[string]any) { fixture.As[map[string]any](d["credentialSubject"])["id"] = "alice" },
		"relative document id":   func(d map[string]any) { d["id"] = "credential-1" },
		"invalid https IRI":      func(d map[string]any) { d["issuer"] = "https://a.example/x y" },
		"blank node predicate":   func(d map[string]any) { withTerm(d, "role", "_:r"); d["role"] = "admin" },
		"invalid language tag":   func(d map[string]any) { d["nickname"] = map[string]any{"@value": "admin", "@language": "en_US!"} },
		"relative IRI in a list": func(d map[string]any) { d["seeAlso"] = map[string]any{"@list": []any{map[string]any{"@id": "rel"}}} },
	}
	for name, mutate := range cases {
		document := object(t, w3cUnsecured)
		mutate(document)
		if _, err := canonicalize(document, contexts); !errors.Is(err, ErrCanonicalization) {
			t.Errorf("%s: got %v, want ErrCanonicalization", name, err)
		}
	}

	// A member added to an already signed credential must not verify.
	_, public := w3cKeys(t)
	injected := object(t, w3cUnsecured)
	withTerm(injected, "role", "_:r")
	injected["role"] = "admin"
	injected["proof"] = map[string]any{
		"type": ProofType, "cryptosuite": CryptosuiteEdDSARDFC2022, "created": "2023-02-24T23:36:38Z",
		"verificationMethod": w3cVerification, "proofPurpose": ProofPurposeAssertionMethod, "proofValue": w3cProofValue,
	}
	if err := verifyObject(t, injected, contexts, []ed25519.PublicKey{public}, assertionNow); err == nil {
		t.Fatal("Example 17 with an injected blank-node predicate verified")
	}

	list := object(t, w3cUnsecured)
	list["seeAlso"] = map[string]any{"@list": []any{"https://a.example/1", map[string]any{"@list": []any{"https://a.example/2"}}}}
	withTerm(list, "seeAlso", map[string]any{"@id": "https://example.test/seeAlso", "@type": "@id"})
	if _, err := canonicalize(list, contexts); err != nil {
		t.Fatalf("nested list: %v", err)
	}
}

func TestJSONLiteralsAreCanonicalJSON(t *testing.T) {
	// Expected literals are hand-checked against RFC 8785 §3.2 and JSON-LD 1.1 toRdf.
	cases := map[string]struct{ value, literal string }{
		"array of objects":    {`[{"b":2,"a":1},[]]`, `[{\"a\":1,\"b\":2},[]]`},
		"numbers and bools":   {`[true,false,1,1.5,10.0,-0,1e21,1e-7,0.000001]`, `[true,false,1,1.5,10,0,1e+21,1e-7,0.000001]`},
		"doubles from 1e21":   {`[1e23,1e300,-1e300,1.7976931348623157e308,123456789012345678901234]`, `[1e+23,1e+300,-1e+300,1.7976931348623157e+308,1.2345678901234569e+23]`},
		"UTF-16 key order":    {`{"\ufb33":1,"\ud83d\ude00":2}`, `{\"😀\":2,\"דּ\":1}`},
		"string escapes":      {`["\u000f\n\"\\\/é"]`, `[\"\\u000f\\n\\\"\\\\/é\"]`},
		"double scalar":       {`1.23`, `1.23`},
		"string scalar":       {`"x"`, `\"x\"`},
		"null scalar":         {`null`, `null`},
		"object with nesting": {`{"z":{"y":[null]},"a":"@type"}`, `{\"a\":\"@type\",\"z\":{\"y\":[null]}}`},
	}
	for name, c := range cases {
		// Through parseObject, which decodes with UseNumber: json-gold refuses an @version that is not a float64.
		document, _, err := parseObject([]byte(`{"@context": {"@version": 1.1, "e": {"@id": "https://example.test/e", "@type": "@json"}}, "@id": "https://example.test/s", "e": ` + c.value + `}`))
		var got string
		if err == nil {
			got, err = canonicalize(document, nil)
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		want := `<https://example.test/s> <https://example.test/e> "` + c.literal + `"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> .` + "\n"
		if got != want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, want)
		}
	}
}

func TestJSONLiteralArraysAreSigned(t *testing.T) {
	contexts := pinned(t)
	private, public := w3cKeys(t)
	document := object(t, w3cUnsecured)
	withTerm(document, "scores", map[string]any{"@id": "https://example.test/scores", "@type": "@json"})
	document["_sd"] = []any{"digest-1", "digest-2"}
	document["scores"] = []any{1.0, 2.5, true, false}
	options := ProofOptions{VerificationMethod: w3cVerification, ProofPurpose: ProofPurposeAssertionMethod, Created: time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)}
	secured, err := signObject(t, document, options, contexts, func(message []byte) ([]byte, error) {
		return ed25519.Sign(private, message), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	keys := []ed25519.PublicKey{public}
	if err := verifyObject(t, secured, contexts, keys, assertionNow); err != nil {
		t.Fatalf("signed @json arrays: %v", err)
	}

	for member, altered := range map[string][]any{
		"_sd":    {"digest-1", "digest-3"},
		"scores": {1.0, 2.5, true, true},
	} {
		tampered := maps.Clone(secured)
		tampered[member] = altered
		if err := verifyObject(t, tampered, contexts, keys, assertionNow); !errors.Is(err, ErrInvalidProof) {
			t.Errorf("one %s element changed: got %v, want ErrInvalidProof", member, err)
		}
	}
}

func TestRDFJSONOutsideTheJSONKeywordIsRefused(t *testing.T) {
	contexts := pinned(t)
	private, public := w3cKeys(t)
	options := ProofOptions{VerificationMethod: w3cVerification, ProofPurpose: ProofPurposeAssertionMethod, Created: time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)}
	sign := func(message []byte) ([]byte, error) { return ed25519.Sign(private, message), nil }
	const rdfJSON = "http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON"

	cases := map[string]func(d map[string]any){
		"value IRI": func(d map[string]any) {
			withTerm(d, "note", "https://example.test/note")
			d["note"] = map[string]any{"@value": "[1, 2]", "@type": rdfJSON}
		},
		"compact IRI": func(d map[string]any) {
			withTerm(d, "rdf", "http://www.w3.org/1999/02/22-rdf-syntax-ns#")
			withTerm(d, "note", "https://example.test/note")
			d["note"] = map[string]any{"@value": "[1,2]", "@type": "rdf:JSON"}
		},
		"term coercion": func(d map[string]any) {
			withTerm(d, "note", map[string]any{"@id": "https://example.test/note", "@type": rdfJSON})
			d["note"] = "not json"
		},
		"rdf:JSON in an array": func(d map[string]any) {
			withTerm(d, "note", "https://example.test/note")
			d["note"] = map[string]any{"@value": "not json", "@type": []any{rdfJSON}}
		},
		"@json in an array": func(d map[string]any) {
			withTerm(d, "note", "https://example.test/note")
			d["note"] = map[string]any{"@value": 1.5, "@type": []any{"@json"}}
		},
	}
	for name, mutate := range cases {
		document := object(t, w3cUnsecured)
		mutate(document)
		if _, err := signObject(t, document, options, contexts, sign); !errors.Is(err, ErrCanonicalization) {
			t.Errorf("sign with %s: got %v, want ErrCanonicalization", name, err)
		}
	}

	secured, err := signObject(t, object(t, w3cUnsecured), options, contexts, sign)
	if err != nil {
		t.Fatal(err)
	}
	typed := maps.Clone(secured)
	cases["value IRI"](typed)
	if err := verifyObject(t, typed, contexts, []ed25519.PublicKey{public}, assertionNow); !errors.Is(err, ErrCanonicalization) {
		t.Errorf("verify with an rdf:JSON @type: got %v, want ErrCanonicalization", err)
	}
}

func TestInputCannotProduceTheStandInDatatype(t *testing.T) {
	for name, value := range map[string]string{
		"value type":       `{"@context": {"e": "https://example.test/e"}, "e": {"@value": "[1,2]", "@type": "` + jsonLiteralStandIn + `"}}`,
		"term coercion":    `{"@context": {"e": {"@id": "https://example.test/e", "@type": "` + jsonLiteralStandIn + `"}}, "e": "[1,2]"}`,
		"aliased datatype": `{"@context": {"c": "` + jsonLiteralStandIn + `", "e": "https://example.test/e"}, "e": {"@value": "[1,2]", "@type": "c"}}`,
	} {
		document := object(t, value)
		document["@id"] = "https://example.test/s"
		if got, err := canonicalize(document, nil); !errors.Is(err, ErrCanonicalization) {
			t.Errorf("%s: got %q, %v; want ErrCanonicalization", name, got, err)
		}
	}

	vocab := object(t, `{"@context": {"@vocab": "https://example.test/v#"}, "@id": "https://example.test/s", "e": {"@value": "[1,2]", "@type": "`+jsonLiteralStandIn+`"}}`)
	got, err := canonicalize(vocab, nil)
	if want := `"[1,2]"^^<https://example.test/v#` + jsonLiteralStandIn + `>`; err != nil || !strings.Contains(got, want) {
		t.Fatalf("under @vocab: got %q, %v; want the vocabulary IRI %s", got, err, want)
	}
}

// numberDocument is the W3C credential with n set to the JSON text number,
// coerced to datatype unless it is empty.
func numberDocument(t *testing.T, number, datatype string) []byte {
	t.Helper()
	definition := `{"@id": "https://example.test/n"}`
	if datatype != "" {
		definition = `{"@id": "https://example.test/n", "@type": "` + datatype + `"}`
	}
	unsecured := strings.TrimSuffix(strings.TrimSpace(w3cUnsecured), "}")
	unsecured = strings.Replace(unsecured, `"https://www.w3.org/ns/credentials/examples/v2"`, `"https://www.w3.org/ns/credentials/examples/v2", {"n": `+definition+`}`, 1)
	return []byte(unsecured + `, "n": ` + number + "}")
}

func TestNumbersSignTheirExactValue(t *testing.T) {
	contexts := pinned(t)
	private, public := w3cKeys(t)
	options := ProofOptions{VerificationMethod: w3cVerification, ProofPurpose: ProofPurposeAssertionMethod, Created: time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)}
	sign := func(message []byte) ([]byte, error) { return ed25519.Sign(private, message), nil }

	for name, number := range map[string]string{
		"2^53+1":             "9007199254740993",
		"-(2^53+1)":          "-9007199254740993",
		"2^53+1 as .0":       "9007199254740993.0",
		"2^53+1 as exponent": "9.007199254740993e15",
		"2^53+0.5":           "9007199254740992.5",
		"rounds up to 1e21":  "999999999999999999999",
		"rounds to -1e21":    "-999999999999999999999",
		"underflow":          "1e-400",
		"misread exponent":   "0." + strings.Repeat("0", 100000) + "1e100002",
		"misread fraction":   "0." + strings.Repeat("0", 10000) + "5e100003",
		"misread, 1M digits": "0." + strings.Repeat("0", 1000000) + "5e1000003",
	} {
		for _, datatype := range []string{"", "@json"} {
			t.Run(name+datatype, func(t *testing.T) {
				_, err := SignEdDSARDFC2022(numberDocument(t, number, datatype), options, contexts, sign)
				assertUnexpected(t, err)
			})
		}
	}

	const xsd = "http://www.w3.org/2001/XMLSchema#"
	for _, c := range []struct{ number, datatype, want string }{
		{"9007199254740992", "", `"9007199254740992"^^<` + xsd + `integer>`},
		{"9007199254740992.0", "", `"9007199254740992"^^<` + xsd + `integer>`},
		{"1152921504606846976", "", `"1152921504606846976"^^<` + xsd + `integer>`},
		{"-9223372036854775808", "", `"-9223372036854775808"^^<` + xsd + `integer>`},
		{"9223372036854775808", "", `"9223372036854775808"^^<` + xsd + `integer>`},
		{"-9223372036854777856", "", `"-9223372036854777856"^^<` + xsd + `integer>`},
		{"1e20", "", `"100000000000000000000"^^<` + xsd + `integer>`},
		{"-0", "", `"0"^^<` + xsd + `integer>`},
		{"0.1", "", `"1.0E-1"^^<` + xsd + `double>`},
		{"1.5", "", `"1.5E0"^^<` + xsd + `double>`},
		{"1e21", "", `"1.0E21"^^<` + xsd + `double>`},
		{"1000000000000000000001", "", `"1.0E21"^^<` + xsd + `double>`},
		{"1e23", "", `"9.999999999999999E22"^^<` + xsd + `double>`},
		{"1e300", "", `"1.0E300"^^<` + xsd + `double>`},
		{"5", xsd + "double", `"5.0E0"^^<` + xsd + `double>`},
		{"5", "https://example.test/t", `"5"^^<https://example.test/t>`},
		{"0.5", "https://example.test/t", `"5.0E-1"^^<https://example.test/t>`},
	} {
		document, _, err := parseObject(numberDocument(t, c.number, c.datatype))
		if err != nil {
			t.Errorf("parse %s: %v", c.number, err)
			continue
		}
		got, err := canonicalize(document, contexts)
		if want := "<https://example.test/n> " + c.want; err != nil || !strings.Contains(got, want) {
			t.Errorf("%s as %q: got %v, want a quad ending %s in\n%s", c.number, c.datatype, err, want, got)
		}
	}

	for name, number := range map[string]string{
		"17 digits":         "0.30000000000000004",
		"1.5 plus one ulp":  "1.5000000000000002",
		"1e21 plus one ulp": "1000000000000000131072",
		"max double":        "1.7976931348623157e308",
	} {
		if _, err := SignEdDSARDFC2022(numberDocument(t, number, ""), options, contexts, sign); !errors.Is(err, ErrCanonicalization) {
			t.Errorf("sign %s: got %v, want ErrCanonicalization", name, err)
		}
		if _, err := SignEdDSARDFC2022(numberDocument(t, number, "@json"), options, contexts, sign); err != nil {
			t.Errorf("sign %s inside @json: %v", name, err)
		}
	}

	keys := []ed25519.PublicKey{public}
	exact, err := SignEdDSARDFC2022(numberDocument(t, "1152921504606846976", ""), options, contexts, sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEdDSARDFC2022(exact, contexts, keys, assertionNow); err != nil {
		t.Errorf("signed 2^60: %v", err)
	}
	for _, c := range []struct {
		signed, substitute string
		want               error
	}{
		{"9007199254740992", "9007199254740992", nil},
		{"9007199254740992", "9007199254740992.0", nil},
		{"9007199254740992", "9007199254740993", ErrInvalidDocument},
		{"9007199254740992", "9007199254740992.5", ErrInvalidDocument},
		{"0.5", "0." + strings.Repeat("0", 10000) + "5e100003", ErrInvalidDocument},
		{"1.5", "1.5000000000000002", ErrCanonicalization},
		{"1e21", "1000000000000000131072", ErrCanonicalization},
	} {
		secured, err := SignEdDSARDFC2022(numberDocument(t, c.signed, ""), options, contexts, sign)
		if err != nil {
			t.Fatal(err)
		}
		document := strings.Replace(string(secured), `"n":`+c.signed, `"n":`+c.substitute, 1)
		if err := VerifyEdDSARDFC2022([]byte(document), contexts, keys, assertionNow); !errors.Is(err, c.want) {
			t.Errorf("signed %s, verified with %.30s: got %v, want %v", c.signed, c.substitute, err, c.want)
		}
	}
}

func TestDocumentsMustBeIJSON(t *testing.T) {
	contexts := pinned(t)
	_, public := w3cKeys(t)
	options := ProofOptions{VerificationMethod: w3cVerification, ProofPurpose: ProofPurposeAssertionMethod, Created: time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)}
	sign := func([]byte) ([]byte, error) { return make([]byte, ed25519.SignatureSize), nil }
	for name, document := range map[string]string{
		"invalid UTF-8":  strings.Replace(w3cUnsecured, "Alumni Credential\"", "Alumni Credential\xff\"", 1),
		"lone surrogate": strings.Replace(w3cUnsecured, "Alumni Credential\"", "Alumni Credential\\ud800\"", 1),
		"duplicate name": strings.Replace(w3cUnsecured, `"name": "Alumni Credential",`, `"name": "Alumni Credential", "name": "Admin",`, 1),
		"trailing value": w3cUnsecured + " {}",
		"not an object":  `["https://www.w3.org/ns/credentials/v2"]`,
	} {
		t.Run("sign "+name, func(t *testing.T) {
			_, err := SignEdDSARDFC2022([]byte(document), options, contexts, sign)
			assertUnexpected(t, err)
		})
		if err := VerifyEdDSARDFC2022([]byte(document), contexts, []ed25519.PublicKey{public}, assertionNow); !errors.Is(err, ErrInvalidDocument) {
			t.Errorf("verify with %s: got %v, want ErrInvalidDocument", name, err)
		}
	}
}

func TestBaseDirectionIsRefused(t *testing.T) {
	contexts := pinned(t)
	private, public := w3cKeys(t)
	options := ProofOptions{VerificationMethod: w3cVerification, ProofPurpose: ProofPurposeAssertionMethod, Created: time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)}
	sign := func(message []byte) ([]byte, error) { return ed25519.Sign(private, message), nil }

	cases := map[string]func(d map[string]any){
		"value": func(d map[string]any) {
			d["name"] = map[string]any{"@value": "Alumni", "@language": "ar", "@direction": "rtl"}
		},
		"context default": func(d map[string]any) {
			d["@context"] = append(fixture.As[[]any](d["@context"]), map[string]any{"@direction": "rtl"})
		},
		"term definition": func(d map[string]any) {
			withTerm(d, "motto", map[string]any{"@id": "https://example.test/motto", "@direction": "ltr"})
			d["motto"] = "Ad astra"
		},
	}
	for name, mutate := range cases {
		document := object(t, w3cUnsecured)
		mutate(document)
		if _, err := signObject(t, document, options, contexts, sign); !errors.Is(err, ErrBaseDirectionUnsupported) {
			t.Errorf("sign with @direction in %s: got %v, want ErrBaseDirectionUnsupported", name, err)
		}
	}

	document := object(t, w3cUnsecured)
	document["name"] = map[string]any{"@value": "Alumni", "@language": "ar"}
	secured, err := signObject(t, document, options, contexts, sign)
	if err != nil {
		t.Fatal(err)
	}
	keys := []ed25519.PublicKey{public}
	if err := verifyObject(t, secured, contexts, keys, assertionNow); err != nil {
		t.Fatalf("without @direction: %v", err)
	}
	for _, direction := range []string{"ltr", "rtl"} {
		directed := maps.Clone(secured)
		directed["name"] = map[string]any{"@value": "Alumni", "@language": "ar", "@direction": direction}
		if err := verifyObject(t, directed, contexts, keys, assertionNow); !errors.Is(err, ErrBaseDirectionUnsupported) {
			t.Errorf("verify with @direction %s: got %v, want ErrBaseDirectionUnsupported", direction, err)
		}
	}
}

func TestSignRefusesInvalidInput(t *testing.T) {
	contexts := pinned(t)
	unsecured := object(t, w3cUnsecured)
	options := ProofOptions{VerificationMethod: w3cVerification, ProofPurpose: ProofPurposeAssertionMethod, Created: time.Now()}
	ok := func([]byte) ([]byte, error) { return make([]byte, ed25519.SignatureSize), nil }
	secured := maps.Clone(unsecured)
	secured["proof"] = map[string]any{}
	noMethod := options
	noMethod.VerificationMethod = " "
	noPurpose := options
	noPurpose.ProofPurpose = ""
	noCreated := options
	noCreated.Created = time.Time{}

	cases := []struct {
		name     string
		document map[string]any
		options  ProofOptions
		sign     SignFunc
	}{
		{"already secured", secured, options, ok},
		{"no verificationMethod", unsecured, noMethod, ok},
		{"no purpose", unsecured, noPurpose, ok},
		{"no creation time", unsecured, noCreated, ok},
		{"nil signer", unsecured, options, nil},
		{"short signature", unsecured, options, func([]byte) ([]byte, error) { return []byte{1}, nil }},
		{"signer error", unsecured, options, func([]byte) ([]byte, error) { return nil, errors.New("hsm offline") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := signObject(t, c.document, c.options, contexts, c.sign)
			assertUnexpected(t, err)
		})
	}
}

func TestVerifyChecksTheVerifierExpectations(t *testing.T) {
	contexts := pinned(t)
	private, public := w3cKeys(t)
	created := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	secured, err := signObject(t, object(t, w3cUnsecured), ProofOptions{
		VerificationMethod: w3cVerification,
		ProofPurpose:       ProofPurposeAuthentication,
		Created:            created,
		Challenge:          "nonce",
		Domain:             "https://verifier.example",
	}, contexts, func(message []byte) ([]byte, error) { return ed25519.Sign(private, message), nil })
	if err != nil {
		t.Fatal(err)
	}
	keys := []ed25519.PublicKey{public}
	matching := VerifyOptions{
		ProofPurpose:       ProofPurposeAuthentication,
		VerificationMethod: w3cVerification,
		Challenge:          "nonce",
		Domain:             "https://verifier.example",
		Now:                created.Add(time.Minute),
	}
	if err := verifyObject(t, secured, contexts, keys, matching); err != nil {
		t.Fatalf("matching options: %v", err)
	}
	skewed := matching
	skewed.Now, skewed.ClockSkew = created.Add(-30*time.Second), time.Minute
	if err := verifyObject(t, secured, contexts, keys, skewed); err != nil {
		t.Fatalf("created within the clock skew: %v", err)
	}

	required := map[string]func(o *VerifyOptions){
		"no proofPurpose":      func(o *VerifyOptions) { o.ProofPurpose = "" },
		"no verification time": func(o *VerifyOptions) { o.Now = time.Time{} },
	}
	for name, mutate := range required {
		o := matching
		mutate(&o)
		t.Run(name, func(t *testing.T) { assertUnexpected(t, verifyObject(t, secured, contexts, keys, o)) })
	}

	options := map[string]func(o *VerifyOptions){
		"another purpose":             func(o *VerifyOptions) { o.ProofPurpose = ProofPurposeAssertionMethod },
		"another verification method": func(o *VerifyOptions) { o.VerificationMethod = "did:example:other#key" },
		"another challenge":           func(o *VerifyOptions) { o.Challenge = "another-nonce" },
		"another domain":              func(o *VerifyOptions) { o.Domain = "https://other.example" },
		"created in the future":       func(o *VerifyOptions) { o.Now = created.Add(-time.Hour) },
	}
	for name, mutate := range options {
		o := matching
		mutate(&o)
		if err := verifyObject(t, secured, contexts, keys, o); !errors.Is(err, ErrInvalidProof) {
			t.Errorf("%s: got %v, want ErrInvalidProof", name, err)
		}
	}

	proof := fixture.As[map[string]any](secured["proof"])
	with := func(member string, value any) map[string]any {
		changed := maps.Clone(proof)
		changed[member] = value
		document := maps.Clone(secured)
		document["proof"] = changed
		return document
	}
	// resigned also signs the changed proof, so only the guard on member can refuse it.
	resigned := func(member string, value any) map[string]any {
		document := with(member, value)
		changed := fixture.As[map[string]any](document["proof"])
		unsecured := maps.Clone(document)
		delete(unsecured, "proof")
		config := maps.Clone(changed)
		delete(config, "proofValue")
		hashData, err := hashData(unsecured, config, contexts)
		if err != nil {
			t.Fatal(err)
		}
		changed["proofValue"] = "z" + base58.Encode(ed25519.Sign(private, hashData))
		return document
	}
	withProofs := func(proofs ...any) map[string]any {
		document := maps.Clone(secured)
		document["proof"] = proofs
		return document
	}
	documents := map[string]map[string]any{
		"challenge altered":                 resigned("challenge", "another-nonce"),
		"another proof purpose":             resigned("proofPurpose", ProofPurposeAssertionMethod),
		"wrong cryptosuite":                 resigned("cryptosuite", "ecdsa-rdfc-2019"),
		"not multibase":                     with("proofValue", "u"+strings.TrimPrefix(fixture.As[string](proof["proofValue"]), "z")),
		"short signature":                   with("proofValue", "z"+base58.Encode([]byte{1, 2, 3})),
		"created not a dateTime":            resigned("created", "2026-11-06"),
		"expired":                           resigned("expires", "2026-11-06T00:00:30Z"),
		"expires at now":                    resigned("expires", "2026-11-06T00:01:00Z"),
		"domain array without the verifier": resigned("domain", []any{"https://other.example"}),
		"chained proof":                     resigned("previousProof", "urn:uuid:1"),
		"empty proof set":                   withProofs(),
		"ambiguous proof set":               withProofs(proof, with("domain", "x")["proof"]),
	}
	for name, document := range documents {
		if err := verifyObject(t, document, contexts, keys, matching); !errors.Is(err, ErrInvalidProof) {
			t.Errorf("%s: got %v, want ErrInvalidProof", name, err)
		}
	}
	notExpired := resigned("expires", "2026-11-06T00:02:00Z")
	if err := verifyObject(t, notExpired, contexts, keys, matching); err != nil {
		t.Errorf("expires after now: %v", err)
	}
	withinSkew := resigned("expires", "2026-11-06T00:00:30Z")
	lenient := matching
	lenient.ClockSkew = time.Minute
	if err := verifyObject(t, withinSkew, contexts, keys, lenient); err != nil {
		t.Errorf("expired within the clock skew: %v", err)
	}
	domains := resigned("domain", []any{"https://other.example", "https://verifier.example"})
	if err := verifyObject(t, domains, contexts, keys, matching); err != nil {
		t.Errorf("domain array naming the verifier: %v", err)
	}
	other := map[string]any{"type": ProofType, "cryptosuite": "ecdsa-rdfc-2019", "proofPurpose": ProofPurposeAuthentication, "verificationMethod": "did:example:other#key", "proofValue": "zabc"}
	if err := verifyObject(t, withProofs(other, proof), contexts, keys, matching); err != nil {
		t.Errorf("proof set: %v", err)
	}
}

// blankNodeClique links size blank nodes to each other, so all share one
// first-degree hash: the shape that makes RDFC-1.0 run in factorial time.
func blankNodeClique(size int) map[string]any {
	graph := make([]any, size)
	for i := range graph {
		var links []any
		for j := range size {
			if j != i {
				links = append(links, fmt.Sprintf("_:b%d", j))
			}
		}
		graph[i] = map[string]any{"@id": fmt.Sprintf("_:b%d", i), "p": links}
	}
	return map[string]any{
		"@context": map[string]any{"p": map[string]any{"@id": "https://example.test/p", "@type": "@id"}},
		"@graph":   graph,
	}
}

func TestCanonicalizeRefusesDatasetPoisoning(t *testing.T) {
	if _, err := canonicalize(blankNodeClique(9), nil); !errors.Is(err, ErrCanonicalizationTooComplex) {
		t.Fatalf("clique of 9: got %v, want ErrCanonicalizationTooComplex", err)
	}
	if _, err := canonicalize(blankNodeClique(maxAmbiguousBlankNodes), nil); err != nil {
		t.Fatalf("clique within the bound: %v", err)
	}
	graph := make([]any, maxBlankNodes+1)
	for i := range graph {
		graph[i] = map[string]any{"@id": fmt.Sprintf("_:b%d", i), "p": fmt.Sprintf("https://example.test/%d", i)}
	}
	many := map[string]any{
		"@context": map[string]any{"p": map[string]any{"@id": "https://example.test/p", "@type": "@id"}},
		"@graph":   graph,
	}
	if _, err := canonicalize(many, nil); !errors.Is(err, ErrCanonicalizationTooComplex) {
		t.Fatalf("too many blank nodes: got %v, want ErrCanonicalizationTooComplex", err)
	}
}

func assertUnexpected(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("unexpected error succeeded")
	}
	for _, s := range []error{ErrContextNotPinned, ErrInvalidDocument, ErrCanonicalization, ErrCanonicalizationTooComplex, ErrInvalidProof, ErrBaseDirectionUnsupported, errconfig.ErrConfig} {
		if errors.Is(err, s) {
			t.Fatalf("argument/port fault %v matches %v", err, s)
		}
	}
}

func TestPinnedConfigurationBeforeDocument(t *testing.T) {
	for _, raw := range []string{"not JSON", "[]", "{}"} {
		contexts := PinnedContexts{"https://example.com/context": []byte(raw)}
		err := VerifyEdDSARDFC2022([]byte("not JSON"), contexts, nil, assertionNow)
		if !errors.Is(err, errconfig.ErrConfig) {
			t.Fatalf("context %s: %v, want ErrConfig", raw, err)
		}
		for _, expected := range []error{ErrContextNotPinned, ErrInvalidDocument, ErrCanonicalization, ErrCanonicalizationTooComplex, ErrInvalidProof, ErrBaseDirectionUnsupported} {
			if errors.Is(err, expected) {
				t.Fatalf("configuration matches expected sentinel %v: %v", expected, err)
			}
		}
	}
}

func TestSignerCause(t *testing.T) {
	_, err := SignEdDSARDFC2022([]byte(w3cUnsecured), ProofOptions{VerificationMethod: w3cVerification, ProofPurpose: ProofPurposeAssertionMethod, Created: assertionNow.Now}, pinned(t), func([]byte) ([]byte, error) { return nil, context.Canceled })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("signer error lost: %v", err)
	}
}

func TestCanonicalizationKeepsJSONGoldCause(t *testing.T) {
	_, err := canonicalize(map[string]any{"@context": map[string]any{"@version": 2}}, nil)
	var cause *ld.JsonLdError
	if !errors.Is(err, ErrCanonicalization) || !errors.As(err, &cause) {
		t.Fatalf("canonicalization lost json-gold cause: %v", err)
	}
}

func TestCanonicalizationTypeAssertionKeepsCause(t *testing.T) {
	got, err := canonicalize(object(t, `{"":0}`), nil)
	var cause *runtime.TypeAssertionError
	if got != "" || !errors.Is(err, ErrCanonicalization) || !errors.As(err, &cause) {
		t.Fatalf("canonical = %q, error = %v; want empty, ErrCanonicalization and type assertion cause", got, err)
	}
}
