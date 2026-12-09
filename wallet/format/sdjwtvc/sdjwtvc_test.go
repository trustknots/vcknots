package sdjwtvc_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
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

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/formattest"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
)

type metadataSource struct {
	documents map[string][]byte
	err       error
	calls     atomic.Int64
}

func (s *metadataSource) Fetch(_ context.Context, uri string) ([]byte, error) {
	s.calls.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	document, ok := s.documents[uri]
	if !ok {
		return nil, wallet.ErrUnavailable
	}
	return document, nil
}

type sample struct {
	format *sdjwtvc.Format
	source *metadataSource
	store  *soft.Store
	holder key.Ref
	issuer key.PublicKey
	wrong  key.PublicKey
	keys   []credential.ResolvedKeys
	raw    []byte
}

func newSample(t *testing.T) sample {
	t.Helper()
	source := &metadataSource{documents: map[string][]byte{}}
	f := newFormat(t, source, sdjwtvc.MetadataPolicyIfAvailable)
	store := &soft.Store{}
	private, err := (jose.JSONWebKey{Key: fixture.Key(t, jose.EdDSA)}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	holder, err := store.Import(private)
	if err != nil {
		t.Fatal(err)
	}
	issuer := publicKey(t, fixture.Key(t, jose.ES256))
	wrong := publicKey(t, fixture.Key(t, jose.ES384))
	keys := []credential.ResolvedKeys{{KeyResolution: credential.KeyResolutionJWTVCIssuer, Identity: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example"}, Candidates: []key.PublicKey{wrong, issuer}, Root: "root"}}
	name := disclosureText(t, "salt", "given_name", "Alice")
	secret := disclosureText(t, "other salt", "email", "alice@example.com")
	raw := signToken(t, map[string]any{"vct": "https://type.example/id", "iss": "https://issuer.example", "cnf": map[string]any{"jwk": jsontext.Value(holder.Public.JWK())}, "_sd": []string{hashText(name), hashText(secret)}}, name, secret)
	return sample{f, source, store, holder, issuer, wrong, keys, raw}
}

func newFormat(t *testing.T, source sdjwtvc.TypeMetadata, policy sdjwtvc.MetadataPolicy) *sdjwtvc.Format {
	t.Helper()
	f, err := sdjwtvc.New(sdjwtvc.Options{TypeMetadata: source, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestNewFormatOptions(t *testing.T) {
	s := newSample(t)
	f, err := sdjwtvc.NewFormat(s.source)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := f.VerifyProof(t.Context(), s.raw, s.keys, credential.VerificationTime{Now: fixture.Now})
	if err != nil || !proof.At.Equal(fixture.Now) {
		t.Fatalf("VerifyProof time = %v, error = %v", proof.At, err)
	}

	f, err = sdjwtvc.NewFormat(s.source, sdjwtvc.WithRequiredMetadata(), sdjwtvc.WithRequiredMetadata())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.VerifyProof(t.Context(), s.raw, s.keys, credential.VerificationTime{Now: fixture.Now}); err == nil {
		t.Fatal("required metadata must reject an unavailable document")
	}
	if _, err := sdjwtvc.NewFormat(s.source, sdjwtvc.Option{}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("empty option = %v, want ErrConfig", err)
	}
	if _, err := sdjwtvc.NewFormat((*metadataSource)(nil)); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("typed nil source = %v, want ErrConfig", err)
	}
}

func publicKey(t *testing.T, signer crypto.Signer) key.PublicKey {
	t.Helper()
	raw, err := (jose.JSONWebKey{Key: signer.Public()}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func marshal(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func disclosureText(t *testing.T, values ...any) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString(marshal(t, values))
}

func hashText(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func signToken(t *testing.T, payload map[string]any, disclosures ...string) []byte {
	t.Helper()
	return signPayload(t, marshal(t, payload), map[string]any{"typ": "dc+sd-jwt", "kid": "issuer-key"}, disclosures...)
}

func signPayload(t *testing.T, payload []byte, header map[string]any, disclosures ...string) []byte {
	t.Helper()
	private := fixture.Key(t, jose.ES256)
	compact, err := jws.Sign(jose.ES256, header, payload, func(message []byte) ([]byte, error) {
		h := sha256.Sum256(message)
		der, err := private.Sign(rand.Reader, h[:], crypto.SHA256)
		if err != nil {
			return nil, err
		}
		return jws.P1363FromDER(jose.ES256, der)
	})
	if err != nil {
		t.Fatal(err)
	}
	return []byte(compact + "~" + strings.Join(disclosures, "~") + strings.Repeat("~", min(1, len(disclosures))))
}

func TestFormat(t *testing.T) {
	s := newSample(t)
	parsed, err := s.format.Parse(t.Context(), s.raw)
	if err != nil {
		t.Fatal(err)
	}
	disclose := append(slices.Clone(parsed.Disclosure.Mandatory), credential.ClaimPath{"given_name"})
	parts := strings.Split(string(s.raw), "~")
	issuerJWT := strings.Split(parts[0], ".")
	issuerJWT[2] = strings.Repeat("A", len(issuerJWT[2]))
	parts[0] = strings.Join(issuerJWT, ".")
	formattest.TestFormat(t, s.format, formattest.Fixture{
		VerificationTime: credential.VerificationTime{Now: fixture.Now},
		Raw:              s.raw, InvalidProofRaw: []byte(strings.Join(parts, "~")), Keys: s.keys, WrongKeys: []credential.ResolvedKeys{{Candidates: []key.PublicKey{s.wrong}}},
		TokenInput: presentation.TokenInput{Now: fixture.Now, Raw: s.raw, Holder: &s.holder, Audience: "https://verifier.example", Nonce: "nonce", Disclose: disclose, Algorithms: []string{"EdDSA"}},
		Store:      s.store, PortCalls: func() int { return int(s.source.calls.Load()) },
		Disclosed: func(raw []byte) ([]credential.ClaimPath, error) {
			parts := strings.Split(tokenText(t, raw), "~")
			message, err := jws.Parse(parts[0], jws.Algorithms())
			if err != nil {
				return nil, err
			}
			var object map[string]any
			if err := json.Unmarshal(message.UnverifiedPayload(), &object); err != nil {
				return nil, err
			}
			var paths []credential.ClaimPath
			var plain func(map[string]any, credential.ClaimPath)
			plain = func(object map[string]any, parent credential.ClaimPath) {
				for name, value := range object {
					if name == "_sd" {
						continue
					}
					path := append(slices.Clone(parent), name)
					paths = append(paths, path)
					if child, ok := value.(map[string]any); ok {
						plain(child, path)
					}
				}
			}
			plain(object, nil)
			for _, encoded := range parts[1 : len(parts)-1] {
				decoded, err := base64.RawURLEncoding.DecodeString(encoded)
				if err != nil {
					return nil, err
				}
				var disclosure []any
				if err := json.Unmarshal(decoded, &disclosure); err != nil {
					return nil, err
				}
				paths = append(paths, credential.ClaimPath{disclosure[1]})
			}
			return paths, nil
		},
	})
}

func TestParseRefusesDisclosureViolations(t *testing.T) {
	s := newSample(t)
	name := disclosureText(t, "s", "name", "Alice")
	other := disclosureText(t, "other", "name", "Bob")
	reserved := disclosureText(t, "s", "_sd", "bad")
	fixed := disclosureText(t, "s", "vct", "https://type.example/id")
	array := disclosureText(t, "s", "element")
	base := func(extra map[string]any) map[string]any {
		object := map[string]any{"vct": "https://type.example/id"}
		for k, v := range extra {
			object[k] = v
		}
		return object
	}
	tests := []struct {
		name string
		raw  []byte
	}{
		{"nested duplicate digest", signToken(t, base(map[string]any{"nested": map[string]any{"_sd": []string{hashText(name), hashText(name)}}}), name)},
		{"nested duplicate decoy digest", signToken(t, base(map[string]any{"nested": map[string]any{"_sd": []string{hashText("decoy"), hashText("decoy")}}}))},
		{"duplicate across levels", signToken(t, base(map[string]any{"_sd": []string{hashText(name)}, "nested": map[string]any{"_sd": []string{hashText(name)}}}), name)},
		{"duplicate claim name", signToken(t, base(map[string]any{"_sd": []string{hashText(name), hashText(other)}}), name, other)},
		{"collision with plain claim", signToken(t, base(map[string]any{"name": "plain", "_sd": []string{hashText(name)}}), name)},
		{"reserved _sd", signToken(t, base(map[string]any{"_sd": []string{hashText(reserved)}}), reserved)},
		{"registered claim disclosure", signToken(t, map[string]any{"_sd": []string{hashText(fixed)}}, fixed)},
		{"wrong disclosure kind", signToken(t, base(map[string]any{"_sd": []string{hashText(array)}}), array)},
		{"unreferenced disclosure", signToken(t, base(nil), name)},
		{"repeated disclosure", signToken(t, base(map[string]any{"_sd": []string{hashText(name)}}), name, name)},
		{"nested _sd_alg", signToken(t, base(map[string]any{"nested": map[string]any{"_sd_alg": "sha-256"}}))},
		{"registered subclaim", signToken(t, base(map[string]any{"status": map[string]any{"_sd": []string{hashText("decoy")}}}))},
		{"null integrity", signToken(t, base(map[string]any{"vct#integrity": nil}))},
		{"cnf kid DID", signToken(t, base(map[string]any{"cnf": map[string]any{"kid": "did:example:123#key"}}))},
		{"trailing KB JWT", append(slices.Clone(s.raw), []byte(strings.Split(string(s.raw), "~")[0])...)},
		{"fractional status index", signToken(t, base(map[string]any{"status": map[string]any{"status_list": map[string]any{"uri": "https://status.example/a", "idx": jsontext.Value("1.00000000000000001")}}}))},
		{"invalid _sd", signToken(t, base(map[string]any{"_sd": "bad"}))},
		{"invalid digest", signToken(t, base(map[string]any{"_sd": []any{7}}))},
		{"bad hash algorithm", signToken(t, base(map[string]any{"_sd_alg": "md5"}))},
		{"duplicate JSON member", signPayload(t, []byte(`{"vct":"https://type.example/id","nested":{"a":1,"a":2}}`), map[string]any{"typ": "dc+sd-jwt"})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := s.format.Parse(t.Context(), tt.raw); !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("Parse = %v, want ErrRefused", err)
			}
		})
	}
}

func TestRFC9901Disclosure(t *testing.T) {
	s := newSample(t)
	encoded := "WyIyR0xDNDJzS1F2ZUNmR2ZyeU5STjl3IiwgImdpdmVuX25hbWUiLCAiSm9obiJd"
	raw := signToken(t, map[string]any{"vct": "urn:example:id", "_sd": []string{"jsu9yVulwQQlhFlM_3JlzMaSFzglhQG0DpfayQwLUK4"}}, encoded)
	parsed, err := s.format.Parse(t.Context(), raw)
	if err != nil || parsed.Claims["given_name"] != "John" {
		t.Fatalf("RFC 9901 §5.1 disclosure = %v, %v", parsed.Claims, err)
	}
}

func TestNestedDisclosureClosure(t *testing.T) {
	s := newSample(t)
	child := disclosureText(t, "c", "street", "Main Street")
	parent := disclosureText(t, "p", "address", map[string]any{"city": "London", "_sd": []string{hashText(child)}})
	secret := disclosureText(t, "s", "secret", "withhold me")
	raw := signToken(t, map[string]any{"vct": "https://type.example/id", "_sd": []string{hashText(parent), hashText(secret)}}, child, parent, secret)
	parsed, err := s.format.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	item := parsed.Disclosure.Items[0]
	if !item.Path.Equal(credential.ClaimPath{"address", "street"}) || len(item.Requires) != 1 || !item.Requires[0].Equal(credential.ClaimPath{"address"}) {
		t.Fatalf("nested item = %+v", item)
	}
	presented, err := s.format.CreatePresentation(t.Context(), presentation.TokenInput{Raw: raw, Disclose: []credential.ClaimPath{item.Path}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tokenText(t, presented.Token), child) || !strings.Contains(tokenText(t, presented.Token), parent) || strings.Contains(tokenText(t, presented.Token), secret) {
		t.Fatalf("wrong disclosure closure: %s", presented.Token)
	}
	reparsed, err := s.format.Parse(t.Context(), []byte(tokenText(t, presented.Token)))
	if err != nil || reparsed.Claims["secret"] != nil || !reflect.DeepEqual(reparsed.Claims["address"], map[string]any{"city": "London", "street": "Main Street"}) {
		t.Fatalf("presented claims = %+v, %v", reparsed.Claims, err)
	}
}

func TestArrayDisclosure(t *testing.T) {
	s := newSample(t)
	child := disclosureText(t, "child", "name", "DE")
	element := disclosureText(t, "element", map[string]any{"_sd": []string{hashText(child)}})
	other := disclosureText(t, "other", "FR")
	raw := signToken(t, map[string]any{"vct": "https://type.example/id", "nat": []any{map[string]any{"...": hashText("decoy")}, map[string]any{"...": hashText(element)}, map[string]any{"...": hashText(other)}}}, child, element, other)
	parsed, err := s.format.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	item := parsed.Disclosure.Items[0]
	if !reflect.DeepEqual(parsed.Claims["nat"], []any{map[string]any{"name": "DE"}, "FR"}) || !item.Path.Equal(credential.ClaimPath{"nat", 0, "name"}) || len(item.Requires) != 1 || !item.Requires[0].Equal(credential.ClaimPath{"nat", 0}) {
		t.Fatalf("array claims=%v, item=%+v", parsed.Claims, item)
	}
	presented, err := s.format.CreatePresentation(t.Context(), presentation.TokenInput{Raw: raw, Disclose: []credential.ClaimPath{item.Path}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := tokenText(t, presented.Token)
	reparsed, err := s.format.Parse(t.Context(), []byte(text))
	if err != nil || !reflect.DeepEqual(reparsed.Claims["nat"], []any{map[string]any{"name": "DE"}}) {
		t.Fatalf("array presentation claims=%v, err=%v", reparsed.Claims, err)
	}
	if !strings.Contains(text, child) || !strings.Contains(text, element) || strings.Contains(text, other) || !slices.ContainsFunc(presented.Disclosed, item.Path.Equal) || !slices.ContainsFunc(presented.Disclosed, item.Requires[0].Equal) {
		t.Fatalf("array disclosure closure: %+v, %s", presented.Disclosed, text)
	}
}

func TestSHA384Disclosure(t *testing.T) {
	s := newSample(t)
	disclosure := disclosureText(t, "salt", "name", "Alice")
	sum := sha512.Sum384([]byte(disclosure))
	claims := map[string]any{"vct": "https://type.example/id", "_sd_alg": "sha-384", "_sd": []string{base64.RawURLEncoding.EncodeToString(sum[:])}, "cnf": map[string]any{"jwk": jsontext.Value(s.holder.Public.JWK())}}
	raw := signToken(t, claims, disclosure)
	t.Run("matching digest", func(t *testing.T) {
		parsed, err := s.format.Parse(t.Context(), raw)
		if err != nil || parsed.Claims["name"] != "Alice" {
			t.Fatalf("sha-384 Parse = %v, %v", parsed.Claims, err)
		}
	})
	t.Run("mismatched digest", func(t *testing.T) {
		claims["_sd"] = []string{hashText(disclosure)}
		if _, err := s.format.Parse(t.Context(), signToken(t, claims, disclosure)); !errors.Is(err, credential.ErrRefused) {
			t.Fatalf("sha-256 digest declared as sha-384 = %v", err)
		}
	})
	presented, err := s.format.CreatePresentation(t.Context(), presentation.TokenInput{Now: fixture.Now, Raw: raw, Holder: &s.holder, Audience: "aud", Nonce: "nonce", Disclose: []credential.ClaimPath{{"name"}}}, s.holder.Signer(s.store))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tokenText(t, presented.Token), "~")
	kb, err := jws.Parse(parts[len(parts)-1], []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		t.Fatal(err)
	}
	public, err := s.holder.Public.CryptoKey()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := kb.Verify(public)
	if err != nil {
		t.Fatal(err)
	}
	var binding map[string]any
	if err := json.Unmarshal(payload, &binding); err != nil {
		t.Fatal(err)
	}
	sum = sha512.Sum384([]byte(strings.Join(parts[:len(parts)-1], "~") + "~"))
	if binding["sd_hash"] != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatalf("sha-384 sd_hash = %v", binding["sd_hash"])
	}
}

func TestParseLocatorsTypesStatus(t *testing.T) {
	s := newSample(t)
	private := fixture.Key(t, jose.ES256)
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: fixture.Now, NotAfter: fixture.Now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"vct": "https://type.example/id", "aka_vcts": []string{"urn:example:base"}, "nbf": fixture.Now.Unix(), "exp": fixture.Now.Add(time.Hour).Unix(),
		"status": map[string]any{"status_list": []any{map[string]any{"uri": "https://status.example/a", "idx": 5}, map[string]any{"uri": "https://status.example/b", "idx": 9}}},
	}
	raw := signPayload(t, marshal(t, payload), map[string]any{"typ": "dc+sd-jwt", "kid": "issuer-key", "x5c": []string{base64.StdEncoding.EncodeToString(der)}})
	parsed, err := s.format.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ClaimedIssuer != "" || !reflect.DeepEqual(parsed.Types, []string{"https://type.example/id", "urn:example:base"}) ||
		!reflect.DeepEqual(parsed.Meta["vct_values"], [][]string{parsed.Types}) || parsed.KeyLocators[0].KeyID != "issuer-key" ||
		!reflect.DeepEqual(parsed.KeyLocators[0].X5C, [][]byte{der}) || len(parsed.StatusReferences) != 2 || parsed.StatusReferences[1].Index != 9 ||
		!parsed.Validity.NotBefore.Equal(fixture.Now) || !parsed.Validity.NotAfter.Equal(fixture.Now.Add(time.Hour)) {
		t.Fatalf("Parse = %+v", parsed)
	}
	if s.source.calls.Load() != 0 {
		t.Fatal("Parse fetched metadata")
	}
}

func TestKeyBindingJWT(t *testing.T) {
	s := newSample(t)
	in := presentation.TokenInput{
		Now: fixture.Now.Add(time.Hour), Raw: s.raw, Holder: &s.holder, Audience: "https://verifier.example", Nonce: "nonce", Algorithms: []string{"EdDSA"}, Disclose: []credential.ClaimPath{{"given_name"}},
		TransactionData: []presentation.TransactionData{{Encoded: "eyJ0eXBlIjoicGF5bWVudCJ9", HashAlgorithms: []string{"sha-256"}}}, TransactionDataAlgorithm: "sha-256",
	}
	presented, err := s.format.CreatePresentation(t.Context(), in, s.holder.Signer(s.store))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tokenText(t, presented.Token), "~")
	kb, err := jws.Parse(parts[len(parts)-1], []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := s.holder.Public.CryptoKey()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := kb.Verify(pub)
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	combined := strings.Join(parts[:len(parts)-1], "~") + "~"
	if kb.Header.ExtraHeaders["typ"] != "kb+jwt" || claims["aud"] != in.Audience || claims["nonce"] != in.Nonce || claims["iat"] != float64(in.Now.Unix()) ||
		claims["sd_hash"] != hashText(combined) || claims["transaction_data_hashes_alg"] != "sha-256" || !reflect.DeepEqual(claims["transaction_data_hashes"], []any{hashText(in.TransactionData[0].Encoded)}) {
		t.Fatalf("KB claims = %v", claims)
	}
	withoutTime := in
	withoutTime.Now = time.Time{}
	sign := func(context.Context, []byte) ([]byte, error) {
		t.Fatal("called signer without a presentation time")
		return nil, nil
	}
	if _, err := s.format.CreatePresentation(t.Context(), withoutTime, sign); err == nil {
		t.Fatal("signed a holder proof without a presentation time")
	}
	in.Algorithms = []string{"ES256"}
	if _, err := s.format.CreatePresentation(t.Context(), in, s.holder.Signer(s.store)); !errors.Is(err, presentation.ErrRefused) || errors.Is(err, key.ErrUnsupported) {
		t.Fatalf("forbidden algorithm: %v", err)
	}
	in.Holder = nil
	if _, err := s.format.CreatePresentation(t.Context(), in, nil); err == nil {
		t.Fatal("transaction data without holder binding was accepted")
	}
	in.TransactionData = nil
	presented, err = s.format.CreatePresentation(t.Context(), in, nil)
	if err != nil || presented.KeyBound || !strings.HasSuffix(tokenText(t, presented.Token), "~") {
		t.Fatalf("without holder = %+v, %v", presented, err)
	}
}

func TestKeyBindingAudienceNonceRequired(t *testing.T) {
	s := newSample(t)
	for _, tt := range []struct{ name, audience, nonce string }{{"missing audience", "", "nonce"}, {"missing nonce", "aud", ""}} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := s.format.CreatePresentation(t.Context(), presentation.TokenInput{Now: fixture.Now, Raw: s.raw, Holder: &s.holder, Audience: tt.audience, Nonce: tt.nonce}, s.holder.Signer(s.store))
			if err == nil || !strings.Contains(err.Error(), "audience and nonce required") {
				t.Fatalf("Present = %v", err)
			}
		})
	}
}

func TestIssuerKeyCandidates(t *testing.T) {
	s := newSample(t)
	for _, tt := range []struct {
		name       string
		candidates []key.PublicKey
		refused    bool
	}{
		{"empty", nil, true},
		{"unusable then valid", []key.PublicKey{{}, s.issuer}, false},
		{"unusable only", []key.PublicKey{{}}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			keys := slices.Clone(s.keys)
			keys[0].Candidates = tt.candidates
			_, err := s.format.VerifyProof(t.Context(), s.raw, keys, credential.VerificationTime{Now: fixture.Now})
			if tt.refused {
				if !errors.Is(err, credential.ErrRefused) || strings.Contains(err.Error(), "%!") {
					t.Fatalf("VerifyProof = %v", err)
				}
			} else if err != nil {
				t.Fatalf("VerifyProof = %v", err)
			}
		})
	}
}

func TestStoreErrorsSurvive(t *testing.T) {
	s := newSample(t)
	if err := s.store.Delete(t.Context(), s.holder.ID); err != nil {
		t.Fatal(err)
	}
	_, err := s.format.CreatePresentation(t.Context(), presentation.TokenInput{Now: fixture.Now, Raw: s.raw, Holder: &s.holder, Audience: "aud", Nonce: "n"}, s.holder.Signer(s.store))
	if !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("Present = %v, want ErrInvalidated", err)
	}
}

func TestUnverifiedCredentialDoesNotFetchMetadata(t *testing.T) {
	s := newSample(t)
	keys := []credential.ResolvedKeys{{Candidates: []key.PublicKey{s.wrong}}}
	if _, err := s.format.VerifyProof(t.Context(), s.raw, keys, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, credential.ErrRefused) || s.source.calls.Load() != 0 {
		t.Fatalf("VerifyProof = %v, metadata calls=%d", err, s.source.calls.Load())
	}
}

func TestExplicitExpiryIsNotAbsent(t *testing.T) {
	s := newSample(t)
	policy := credential.Policy{Formats: []string{s.format.ID()}, SigningAlgorithms: []string{"ES256"}, Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionJWTVCIssuer}}}
	for _, tt := range []struct {
		name             string
		exp              int64
		refused, expired bool
	}{
		{"zero time", -62135596800, true, true},
		{"epoch", 0, false, true},
		{"future", fixture.Now.Add(time.Hour).Unix(), false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := signToken(t, map[string]any{"vct": "https://type.example/id", "exp": tt.exp})
			parsed, err := s.format.Parse(t.Context(), raw)
			if tt.refused {
				if !errors.Is(err, credential.ErrRefused) {
					t.Fatalf("unrepresentable explicit expiry = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			verified, err := s.format.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now})
			if err != nil {
				t.Fatal(err)
			}
			_, err = credential.Accept(parsed, credential.Verification{KeyResolution: s.keys[0].KeyResolution, Issuer: s.keys[0].Identity, Algorithm: verified.Algorithm, RawDigest: verified.RawDigest}, nil, policy, credential.Expectation{Dataset: "dates"}, fixture.Now)
			if tt.expired && !errors.Is(err, credential.ErrExpired) || !tt.expired && err != nil {
				t.Fatalf("Accept = %v, expired=%t", err, tt.expired)
			}
		})
	}
}

func TestFractionalNumericDateValidityBoundaries(t *testing.T) {
	s := newSample(t)
	for _, tc := range []struct {
		fraction string
		bound    time.Duration
	}{
		{"000000100", 100 * time.Nanosecond},
		{"0000001001", 101 * time.Nanosecond},
		{"000000100" + strings.Repeat("0", 128), 100 * time.Nanosecond},
	} {
		for _, claim := range []string{"nbf", "exp"} {
			t.Run(claim+"/"+tc.fraction, func(t *testing.T) {
				stamp := jsonv1.Number(fmt.Sprintf("%d.%s", fixture.Now.Unix(), tc.fraction))
				raw := signToken(t, map[string]any{"vct": "https://type.example/id", claim: stamp})
				parsed, err := s.format.Parse(t.Context(), raw)
				if err != nil {
					t.Fatal(err)
				}
				at := fixture.Now.Add(tc.bound)
				before, on := parsed.Validity.CheckAt(at.Add(-time.Nanosecond), 0), parsed.Validity.CheckAt(at, 0)
				if claim == "nbf" && (!errors.Is(before, credential.ErrNotYetValid) || on != nil) {
					t.Fatalf("not-before should start at %s: before=%v at=%v", at.Format(time.RFC3339Nano), before, on)
				}
				if claim == "exp" && (before != nil || !errors.Is(on, credential.ErrExpired)) {
					t.Fatalf("expiry should start at %s: before=%v at=%v", at.Format(time.RFC3339Nano), before, on)
				}
			})
		}
	}
}

func TestNumericDateValidityRejectsInvertedIntervalBeforeRounding(t *testing.T) {
	s := newSample(t)
	raw := signToken(t, map[string]any{
		"vct": "https://type.example/id",
		"nbf": jsonv1.Number("1.000000001"),
		"exp": jsonv1.Number("1.0000000001"),
	})
	if _, err := s.format.Parse(t.Context(), raw); !errors.Is(err, credential.ErrMalformed) {
		t.Fatalf("inverted NumericDate interval = %v, want malformed", err)
	}
}

func TestRestoredCredentialMatchesExactIntegers(t *testing.T) {
	s := newSample(t)
	disclosure := disclosureText(t, "numeric claim", "selected", uint64(18446744073709551615))
	raw := signToken(t, map[string]any{
		"vct": "https://type.example/id", "iss": "https://issuer.example",
		"visible": int64(9007199254740993), "_sd": []string{hashText(disclosure)},
	}, disclosure)
	parsed, err := s.format.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := s.format.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now})
	if err != nil {
		t.Fatal(err)
	}
	policy := credential.Policy{
		Formats: []string{s.format.ID()}, SigningAlgorithms: []string{"ES256"},
		Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionJWTVCIssuer}},
	}
	verification := credential.Verification{
		KeyResolution: s.keys[0].KeyResolution, Issuer: s.keys[0].Identity,
		Algorithm: proof.Algorithm, RawDigest: proof.RawDigest, At: proof.At,
	}
	accepted, err := credential.Accept(parsed, verification, nil, policy, credential.Expectation{Dataset: "integers"}, fixture.Now)
	if err != nil {
		t.Fatal(err)
	}
	record := accepted.Record()
	reparsed, err := s.format.Parse(t.Context(), record.Raw)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := credential.Restore(record, reparsed)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		claim, integer string
		match          bool
	}{
		{"visible", "9007199254740992", false},
		{"visible", "9007199254740993", true},
		{"selected", "18446744073709551614", false},
		{"selected", "18446744073709551615", true},
	} {
		query := presentation.Query{Credentials: []presentation.CredentialQuery{{
			ID: "number", Format: s.format.ID(), Claims: []presentation.ClaimsQuery{{
				Path: credential.ClaimPath{tc.claim}, Values: []any{jsonv1.Number(tc.integer)},
			}},
		}}}
		matches := presentation.Match(query, []presentation.Candidate{{Credential: restored}})
		if got := len(matches.Queries[0].Answers) > 0; got != tc.match {
			t.Errorf("%s matches %s = %t, want %t", tc.claim, tc.integer, got, tc.match)
		}
	}
}

func TestHolderKeyMismatch(t *testing.T) {
	s := newSample(t)
	raw := signToken(t, map[string]any{"vct": "https://type.example/id", "cnf": map[string]any{"jwk": jsontext.Value(s.issuer.JWK())}})
	_, err := s.format.CreatePresentation(t.Context(), presentation.TokenInput{Now: fixture.Now, Raw: raw, Holder: &s.holder, Audience: "aud", Nonce: "nonce"}, s.holder.Signer(s.store))
	if !errors.Is(err, credential.ErrKeyBinding) {
		t.Fatalf("mismatched holder key = %v", err)
	}
}

func TestTransactionAlgorithmFromSelection(t *testing.T) {
	s := newSample(t)
	in := presentation.TokenInput{
		Now: fixture.Now, Raw: s.raw, Holder: &s.holder, Audience: "aud", Nonce: "nonce",
		TransactionData:          []presentation.TransactionData{{Encoded: "opaque", HashAlgorithms: []string{"sha-1"}}},
		TransactionDataAlgorithm: "sha-384",
	}
	out, err := s.format.CreatePresentation(t.Context(), in, s.holder.Signer(s.store))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tokenText(t, out.Token), "~")
	kb, err := jws.Parse(parts[len(parts)-1], jws.Algorithms())
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Algorithm string   `json:"transaction_data_hashes_alg"`
		Hashes    []string `json:"transaction_data_hashes"`
	}
	if err := json.Unmarshal(kb.UnverifiedPayload(), &claims); err != nil {
		t.Fatal(err)
	}
	hash := sha512.Sum384([]byte("opaque"))
	if claims.Algorithm != "sha-384" || !reflect.DeepEqual(claims.Hashes, []string{base64.RawURLEncoding.EncodeToString(hash[:])}) {
		t.Fatalf("transaction claims = %+v", claims)
	}
}

func tokenText(t *testing.T, raw []byte) string {
	t.Helper()
	var token string
	if err := json.Unmarshal(raw, &token); err != nil {
		t.Fatal(err)
	}
	return token
}
