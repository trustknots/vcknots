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

func TestDCQLWireValues(t *testing.T) {
	values := requestValues("redirect_uri:https://verifier.example/cb", "direct_post")
	values.Set("dcql_query", `{"extension":"ignored","credentials":[{"id":"sd","format":"dc+sd-jwt","meta":{"vct_values":["type-a","type-b"]},"claims":[{"id":"c","path":["people",0,null,"age"],"values":[9007199254740993,true,"value"]}],"claim_sets":[["c"]],"trusted_authorities":[{"type":"aki","values":["authority"]}]},{"id":"vc","format":"jwt_vc_json","meta":{"type_values":[["VerifiableCredential","Identity"],["Other"]]},"require_cryptographic_holder_binding":false,"multiple":true},{"id":"mdoc","format":"mso_mdoc","meta":{"doctype_value":"org.iso.18013.5.1.mDL"}}],"credential_sets":[{"options":[["sd","mdoc"],["vc"]]},{"options":[["vc"]],"required":false}]}`)
	r, err := testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
	if err != nil {
		t.Fatal(err)
	}
	q := r.Request.Query
	if !q.Credentials[0].RequireKeyBinding || q.Credentials[1].RequireKeyBinding || !q.Credentials[2].RequireKeyBinding || !q.Credentials[1].Multiple {
		t.Fatalf("holder binding/multiple defaults: %+v", q.Credentials)
	}
	if !q.CredentialSets[0].Required || q.CredentialSets[1].Required {
		t.Fatalf("credential set defaults: %+v", q.CredentialSets)
	}
	wantMeta := []map[string][][]string{{"vct_values": {{"type-a"}, {"type-b"}}}, {"type_values": {{"VerifiableCredential", "Identity"}, {"Other"}}}, {"doctype_value": {{"org.iso.18013.5.1.mDL"}}}}
	for i, c := range q.Credentials {
		if !reflect.DeepEqual(c.Meta, wantMeta[i]) {
			t.Fatalf("meta[%d]=%v", i, c.Meta)
		}
	}
	claim := q.Credentials[0].Claims[0]
	if !reflect.DeepEqual([]any(claim.Path), []any{"people", 0, nil, "age"}) || !reflect.DeepEqual(claim.Values, []any{json.Number("9007199254740993"), true, "value"}) {
		t.Fatalf("claim = %+v", claim)
	}
	if !reflect.DeepEqual(q.Credentials[0].ClaimSets, [][]string{{"c"}}) || q.Credentials[0].TrustedAuthorities[0].Values[0] != "authority" {
		t.Fatalf("claim/authority constraints = %+v", q.Credentials[0])
	}
}

func TestDCQLMalformedWireRefused(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{"credentials":[]}`, `{"credentials":[],"credentials":[]}`, `{"credentials":[{"id":"a","format":"dc+sd-jwt","require_cryptographic_holder_binding":null}]}`, `{"credentials":[{"id":"a","format":"dc+sd-jwt","multiple":"true"}]}`, `{"credentials":[{"id":"a","format":"dc+sd-jwt","claims":[{"path":[1.5]}]}]}`} {
		values := requestValues("redirect_uri:https://verifier.example/cb", "direct_post")
		values.Set("dcql_query", raw)
		if _, err := testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)}); !errors.Is(err, presentation.ErrMalformed) {
			t.Fatalf("query %s: %v", raw, err)
		}
	}
}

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
	values.Set("client_metadata", `{"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["ES384"],"kb-jwt_alg_values":["ES256"]},"jwt_vc_json":{"alg_values":["ES512"]},"mso_mdoc":{"deviceauth_alg_values":[-9,-50]},"ldp_vc":{"proof_type_values":["DataIntegrityProof"]}}}`)
	r, err := testRequestClient(t, &http.Client{}, requestOptions(&recordingAuthenticator{prefix: presentation.PrefixRedirectURI})).receiveRequest(t.Context(), requestInput{Invocation: invocation(values)})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"dc+sd-jwt": {"ES256"}, "jwt_vc_json": {"ES512"}, "mso_mdoc": {"-9", "-50"}, "ldp_vc": {"DataIntegrityProof"}}
	if !reflect.DeepEqual(r.Request.Algorithms, want) {
		t.Fatalf("algorithm limits = %v", r.Request.Algorithms)
	}
}

func TestDCQLMdocClaimPath(t *testing.T) {
	for _, tc := range []struct {
		path  string
		valid bool
	}{
		{`["namespace","element"]`, true},
		{`["namespace"]`, false},
		{`["namespace",0]`, false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			raw := `{"credentials":[{"id":"mdoc","format":"mso_mdoc","claims":[{"path":` + tc.path + ` }]}]}`
			_, err := parseDCQL([]byte(raw))
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("parse DCQL: %v, valid path = %t", err, tc.valid)
			}
		})
	}
}

func TestDCQLRefusesMalformedIDs(t *testing.T) {
	for _, raw := range []string{
		`{"credentials":[{"id":"bad id","format":"dc+sd-jwt"}]}`,
		`{"credentials":[{"id":"ok","format":"dc+sd-jwt","claims":[{"id":"bad id","path":["name"]}]}]}`,
	} {
		if _, err := parseDCQL([]byte(raw)); !errors.Is(err, presentation.ErrMalformed) {
			t.Fatalf("expected malformed query for %s, got %v", raw, err)
		}
	}
}
