package oid4vp

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
)

func encryptionJWK(t *testing.T, alg, kid string) map[string]any {
	t.Helper()
	raw, err := json.Marshal(jose.JSONWebKey{Key: fixture.Key(t, jose.ES256).Public(), KeyID: kid, Algorithm: alg, Use: "enc"})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func TestResponseEncryptionKeySelectedByAlgorithm(t *testing.T) {
	bad := encryptionJWK(t, "ES256", "signing-algorithm")
	good := encryptionJWK(t, "ECDH-ES+A256KW", "encryption-key")
	for _, offered := range [][]string{nil, {"A128GCM", "A256GCM"}} {
		metadata := map[string]any{"jwks": map[string]any{"keys": []any{bad, good}}}
		want := jose.A128GCM
		if offered != nil {
			metadata["encrypted_response_enc_values_supported"] = offered
			want = jose.A256GCM
		}
		raw, err := json.Marshal(metadata)
		if err != nil {
			t.Fatal(err)
		}
		values := requestValues("redirect_uri:https://verifier.example/cb", "direct_post.jwt")
		values.Set("client_metadata", string(raw))
		r, err := testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
		if err != nil {
			t.Fatal(err)
		}
		if r.Encryption == nil || r.Encryption.Key.KeyID != "encryption-key" || r.Encryption.Algorithm != jose.ECDH_ES_A256KW || r.Encryption.Encryption != want {
			t.Fatalf("selection = %+v", r.Encryption)
		}
		enc, err := jose.NewEncrypter(r.Encryption.Encryption, jose.Recipient{Algorithm: r.Encryption.Algorithm, Key: r.Encryption.Key.Key, KeyID: r.Encryption.Key.KeyID}, nil)
		if err != nil {
			t.Fatal(err)
		}
		message, err := enc.Encrypt([]byte(`{"vp_token":{}}`))
		if err != nil {
			t.Fatal(err)
		}
		compact, err := message.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := jose.ParseEncryptedCompact(compact, []jose.KeyAlgorithm{jose.ECDH_ES_A256KW}, []jose.ContentEncryption{want})
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := parsed.Decrypt(fixture.Key(t, jose.ES256))
		if err != nil || string(plaintext) != `{"vp_token":{}}` || parsed.Header.KeyID != "encryption-key" {
			t.Fatalf("selected key cannot deliver encrypted response: %s %v", plaintext, err)
		}
	}
}

func TestResponseEncryptionRefusals(t *testing.T) {
	tests := []struct {
		name string
		keys func() []any
		enc  any
	}{
		{"missing keys", func() []any { return nil }, nil},
		{"missing algorithm", func() []any { k := encryptionJWK(t, "", "a"); delete(k, "alg"); return []any{k} }, nil},
		{"missing kid", func() []any { k := encryptionJWK(t, "ECDH-ES", ""); return []any{k} }, nil},
		{"duplicate kid", func() []any { return []any{encryptionJWK(t, "ECDH-ES", "a"), encryptionJWK(t, "ECDH-ES", "a")} }, nil},
		{"wrong use", func() []any { k := encryptionJWK(t, "ECDH-ES", "a"); k["use"] = "sig"; return []any{k} }, nil},
		{"wrong key operations", func() []any { k := encryptionJWK(t, "ECDH-ES", "a"); k["key_ops"] = []string{"sign"}; return []any{k} }, nil},
		{"private material", func() []any { k := encryptionJWK(t, "ECDH-ES", "a"); k["d"] = "AA"; return []any{k} }, nil},
		{"empty enc", func() []any { return []any{encryptionJWK(t, "ECDH-ES", "a")} }, []string{}},
		{"unsupported enc", func() []any { return []any{encryptionJWK(t, "ECDH-ES", "a")} }, []string{"unknown"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			metadata := map[string]any{"jwks": map[string]any{"keys": tc.keys()}}
			if tc.enc != nil {
				metadata["encrypted_response_enc_values_supported"] = tc.enc
			}
			raw, err := json.Marshal(metadata)
			if err != nil {
				t.Fatal(err)
			}
			values := requestValues("redirect_uri:https://verifier.example/cb", "direct_post.jwt")
			values.Set("client_metadata", string(raw))
			if _, err := testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)}); !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("bad encryption key accepted: %v", err)
			}
		})
	}
}

func TestVerifierAlgorithmLimitsReachRequest(t *testing.T) {
	values := requestValues("redirect_uri:https://verifier.example/cb", "direct_post")
	values.Set("client_metadata", `{"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["ES384"],"kb-jwt_alg_values":["ES256"]},"jwt_vc_json":{"alg_values":["ES512"]},"mso_mdoc":{"deviceauth_alg_values":[-9,-50],"issuerauth_alg_values":[-9,-35,-265]},"ldp_vc":{"proof_type_values":["DataIntegrityProof"]}}}`)
	r, err := testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"dc+sd-jwt": {"ES256"}, "jwt_vc_json": {"ES512"}, "mso_mdoc": {"-9", "-50"}, "ldp_vc": {"DataIntegrityProof"}}
	if !reflect.DeepEqual(r.Request.Algorithms, want) {
		t.Fatalf("algorithm limits = %v", r.Request.Algorithms)
	}
	wantIssuer := map[string][]string{"mso_mdoc": {"ESP256", "ES256", "ES384", "-265"}}
	if !reflect.DeepEqual(r.Request.IssuerAlgorithms, wantIssuer) {
		t.Fatalf("issuer algorithm limits = %v", r.Request.IssuerAlgorithms)
	}
}

func TestMdocVerifierIssuerAlgorithmListRejectsInvalidValues(t *testing.T) {
	for _, value := range []string{`null`, `[]`, `[null]`, `["-9"]`, `[-9.1]`} {
		t.Run(value, func(t *testing.T) {
			raw := []byte(`{"vp_formats_supported":{"mso_mdoc":{"issuerauth_alg_values":` + value + `}}}`)
			if _, _, err := requestMetadata(relyingPartyMetadata{raw: raw}, "direct_post"); !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("malformed issuer algorithm list: %v", err)
			}
		})
	}
}
