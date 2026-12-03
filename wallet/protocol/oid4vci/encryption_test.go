package oid4vci

import (
	"bytes"
	"crypto/ecdsa"
	json "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/issuance"
)

type encryptionFixture struct {
	*issuanceFixture
	base    http.Handler
	private *ecdsa.PrivateKey
	mode    string
	publics []string
}

func enableCredentialEncryption(t *testing.T, x *issuanceFixture) *encryptionFixture {
	t.Helper()
	e := &encryptionFixture{issuanceFixture: x, base: x.server.Config.Handler, private: fixture.As[*ecdsa.PrivateKey](fixture.Key(t, jose.ES256))}
	x.metadata["credential_request_encryption"] = map[string]any{"jwks": map[string]any{"keys": []any{jose.JSONWebKey{Key: e.private.Public(), KeyID: "issuer-encryption", Algorithm: "ECDH-ES", Use: "enc"}}}, "enc_values_supported": []string{"A256GCM"}, "encryption_required": true}
	x.metadata["credential_response_encryption"] = map[string]any{"alg_values_supported": []string{"ECDH-ES"}, "enc_values_supported": []string{"A256GCM"}, "encryption_required": true}
	x.server.Config.Handler = http.HandlerFunc(e.serve)
	return e
}

func (e *encryptionFixture) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/credential" && r.URL.Path != "/deferred" {
		e.base.ServeHTTP(w, r)
		return
	}
	if r.Header.Get("Content-Type") != "application/jwt" {
		e.t.Errorf("unencrypted request Content-Type = %q", r.Header.Get("Content-Type"))
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		e.t.Error(err)
		return
	}
	message, err := jose.ParseEncryptedCompact(string(raw), []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A256GCM})
	if err != nil {
		e.t.Error(err)
		return
	}
	if message.Header.KeyID != "issuer-encryption" {
		e.t.Errorf("request kid = %q", message.Header.KeyID)
	}
	plain, err := message.Decrypt(e.private)
	if err != nil {
		e.t.Error(err)
		return
	}
	var request struct {
		Encryption struct {
			JWK jose.JSONWebKey `json:"jwk"`
			Enc string          `json:"enc"`
		} `json:"credential_response_encryption"`
	}
	if err := json.Unmarshal(plain, &request); err != nil {
		e.t.Error(err)
		return
	}
	if !request.Encryption.JWK.IsPublic() || request.Encryption.JWK.Algorithm != "ECDH-ES" || request.Encryption.Enc != "A256GCM" {
		e.t.Errorf("response parameters = %+v", request.Encryption)
		return
	}
	pub, err := request.Encryption.JWK.MarshalJSON()
	if err != nil {
		e.t.Error(err)
		return
	}
	e.publics = append(e.publics, string(pub))
	r.Body = io.NopCloser(bytes.NewReader(plain))
	r.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	e.base.ServeHTTP(recorder, r)
	if e.mode == "plaintext" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(recorder.Code)
		if _, err := w.Write(recorder.Body.Bytes()); err != nil {
			e.t.Error(err)
		}
		return
	}
	alg, enc, public := jose.ECDH_ES, jose.A256GCM, request.Encryption.JWK.Key
	switch e.mode {
	case "wrong key":
		public = e.private.Public()
	case "wrong alg":
		alg = jose.ECDH_ES_A256KW
	case "downgraded enc":
		enc = jose.A128GCM
	}
	options := &jose.EncrypterOptions{}
	if e.mode == "zip" {
		options.Compression = jose.DEFLATE
	}
	encrypter, err := jose.NewEncrypter(enc, jose.Recipient{Algorithm: alg, Key: public}, options)
	if err != nil {
		e.t.Error(err)
		return
	}
	response, err := encrypter.Encrypt(recorder.Body.Bytes())
	if err != nil {
		e.t.Error(err)
		return
	}
	compact, err := response.CompactSerialize()
	if err != nil {
		e.t.Error(err)
		return
	}
	if e.mode == "tampered" {
		parts := strings.Split(compact, ".")
		if parts[4][0] == 'A' {
			parts[4] = "B" + parts[4][1:]
		} else {
			parts[4] = "A" + parts[4][1:]
		}
		compact = strings.Join(parts, ".")
	}
	w.Header().Set("Content-Type", "application/jwt")
	w.WriteHeader(recorder.Code)
	if _, err := io.WriteString(w, compact); err != nil {
		e.t.Error(err)
	}
}

func TestCredentialEncryption(t *testing.T) {
	for _, mode := range []string{"success", "plaintext", "wrong key", "wrong alg", "downgraded enc", "tampered", "zip"} {
		t.Run(mode, func(t *testing.T) {
			x := newIssuanceFixture(t)
			e := enableCredentialEncryption(t, x)
			e.mode = mode
			f := x.authorized()
			err := f.RequestCredentials(t.Context())
			if mode == "success" {
				if err != nil || x.stored() != 1 || f.issuance.State() != issuance.StateCompleted {
					t.Fatalf("encrypted issuance: %v, stored=%d state=%v", err, x.stored(), f.issuance.State())
				}
			} else if !errors.Is(err, ErrMalformed) || x.stored() != 0 || f.issuance.State() != issuance.StateFailed {
				t.Fatalf("bad JWE accepted: %v, stored=%d state=%v", err, x.stored(), f.issuance.State())
			}
		})
	}
}

func TestEncryptedDeferredCheckpoint(t *testing.T) {
	d := newDeferredFixture(t)
	e := enableCredentialEncryption(t, d.issuanceFixture)
	f := d.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	f, err = d.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	d.now = f.NextAttemptAt()
	if err := f.RequestDeferredCredential(t.Context()); err != nil {
		t.Fatal(err)
	}
	if d.stored() != 1 || len(e.publics) != 2 || e.publics[0] == e.publics[1] || len(d.keys.specs) != 1 {
		t.Fatalf("stored=%d response keys=%v store generations=%v", d.stored(), e.publics, d.keys.specs)
	}
}

func TestRequiredEncryptionRefusedBeforeToken(t *testing.T) {
	for _, invalid := range []string{"no request encryption", "request enc", "response enc", "response alg", "private JWK", "no kid"} {
		t.Run(invalid, func(t *testing.T) {
			x := newIssuanceFixture(t)
			e := enableCredentialEncryption(t, x)
			request := fixture.As[map[string]any](x.metadata["credential_request_encryption"])
			response := fixture.As[map[string]any](x.metadata["credential_response_encryption"])
			switch invalid {
			case "no request encryption":
				delete(x.metadata, "credential_request_encryption")
			case "request enc":
				request["enc_values_supported"] = []string{"unsupported"}
			case "response enc":
				response["enc_values_supported"] = []string{"unsupported"}
			case "response alg":
				response["alg_values_supported"] = []string{"RSA1_5"}
			case "private JWK":
				request["jwks"] = map[string]any{"keys": []any{jose.JSONWebKey{Key: e.private, KeyID: "private", Algorithm: "ECDH-ES", Use: "enc"}}}
			case "no kid":
				request["jwks"] = map[string]any{"keys": []any{jose.JSONWebKey{Key: e.private.Public(), Algorithm: "ECDH-ES", Use: "enc"}}}
			}
			_, err := x.receive()
			if err == nil || len(x.tokenForms) != 0 || len(x.keys.specs) != 0 {
				t.Fatalf("unsupported encryption: %v token requests=%d key calls=%v", err, len(x.tokenForms), x.keys.specs)
			}
		})
	}
}
