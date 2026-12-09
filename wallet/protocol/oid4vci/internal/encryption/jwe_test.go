package encryption

import (
	"crypto/ecdsa"
	"errors"
	"mime"
	"net/http"
	"reflect"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/wire"
)

func FuzzEncryptedCredentialResponse(f *testing.F) {
	private := fixture.As[*ecdsa.PrivateKey](fixture.Key(f, jose.ES256))
	encryption := &ResponseKey{private: private, algorithm: jose.ECDH_ES, encoding: jose.A128GCM}
	encrypter, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.ECDH_ES, Key: &private.PublicKey}, nil)
	if err != nil {
		f.Fatal(err)
	}
	for _, plaintext := range []string{`{"credentials":[{"credential":"jwt"}],"notification_id":"n"}`, `{"transaction_id":"t","interval":5}`, `{"credentials":null}`, `[]`} {
		message, err := encrypter.Encrypt([]byte(plaintext))
		if err != nil {
			f.Fatal(err)
		}
		compact, err := message.CompactSerialize()
		if err != nil {
			f.Fatal(err)
		}
		f.Add([]byte(compact), "application/jwt")
	}
	f.Add([]byte(`{"credentials":[{"credential":"jwt"}]}`), "application/json")
	f.Add([]byte(``), "application/jwt; charset=")
	f.Fuzz(func(t *testing.T, raw []byte, contentType string) {
		resp := &httpfetch.Response{Header: http.Header{"Content-Type": {contentType}}, Body: raw}
		var value wire.CredentialResponse
		if err := DecodeResponse(resp, encryption, &value); err != nil {
			if !errors.Is(err, wire.ErrMalformed) {
				t.Fatalf("unclassified encrypted response error: %v", err)
			}
			return
		}
		if mediaType, _, err := mime.ParseMediaType(contentType); err != nil || mediaType != "application/jwt" {
			t.Fatalf("accepted an unencrypted credential response: %v", err)
		}
		message, err := jose.ParseEncryptedCompact(string(raw), []jose.KeyAlgorithm{encryption.algorithm}, []jose.ContentEncryption{encryption.encoding})
		if err != nil || message.Header.ExtraHeaders["zip"] != nil {
			t.Fatalf("accepted a JWE outside the requested encryption: %v", err)
		}
		plaintext, err := message.Decrypt(private)
		if err != nil {
			t.Fatal(err)
		}
		var want wire.CredentialResponse
		if err := wire.DecodeJSONResponse(&httpfetch.Response{Header: http.Header{"Content-Type": {"application/json"}}, Body: plaintext}, &want); err != nil || !reflect.DeepEqual(value, want) {
			t.Fatalf("encrypted response decodes differently from its plaintext: %v", err)
		}
	})
}
