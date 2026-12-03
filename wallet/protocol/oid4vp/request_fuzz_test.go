package oid4vp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

func FuzzRequestObject(f *testing.F) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"oauth-authz-req+jwt"}`))
	f.Add([]byte(`{"client_id":"redirect_uri:https://verifier.example/cb","nonce":"n"}`))
	f.Add([]byte(`{"request":"nested"}`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, compact := range []string{string(raw), header + "." + base64.RawURLEncoding.EncodeToString(raw) + ".AA"} {
			signed, claims, err := parseRequestObject(compact, Options{}, false)
			if err != nil {
				if !errors.Is(err, presentation.ErrMalformed) {
					t.Fatalf("unclassified request object error: %v", err)
				}
				continue
			}
			if string(signed.SigningInput)+"."+base64.RawURLEncoding.EncodeToString(signed.Signature) != compact {
				t.Fatal("request object compact round trip differs")
			}
			for _, name := range []string{"request", "request_uri", "request_uri_method"} {
				if _, exists := claims[name]; exists {
					t.Fatal("nested request accepted")
				}
			}
		}
	})
}

func FuzzDCAPIRequest(f *testing.F) {
	f.Add([]byte(`{"response_type":"vp_token","response_mode":"dc_api","nonce":"n","dcql_query":{"credentials":[{"id":"a","format":"dc+sd-jwt"}]}}`), uint8(0))
	f.Add([]byte(`{"request":{"payload":"e30","signatures":[{"protected":"e30","signature":"AA"}]}}`), uint8(2))
	f.Add([]byte(`null`), uint8(1))
	f.Fuzz(func(t *testing.T, raw []byte, protocol uint8) {
		c := fuzzClient(t)
		r, err := c.receiveDCAPIRequest(t.Context(), DCAPIInvocation{Protocol: []string{dcapiUnsigned, dcapiSigned, dcapiMultisigned}[protocol%3], Origin: "https://verifier.example", Data: raw})
		if err != nil {
			if !isRequestRefusal(err) {
				t.Fatalf("unclassified request error: %v", err)
			}
			return
		}
		if r.Request.Nonce == "" || len(r.Request.Query.Credentials) == 0 || r.Request.Origin != "https://verifier.example" {
			t.Fatal("accepted incomplete or foreign DC API request")
		}
	})
}

func FuzzDeliveryResponse(f *testing.F) {
	f.Add([]byte(`{"redirect_uri":"https://verifier.example/done"}`))
	f.Add([]byte(`{"redirect_uri":"javascript:invalid"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		c := fuzzClient(t)
		c.http.Transport = fuzzTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})
		r := request{ClientID: "redirect_uri:https://verifier.example/cb", ResponseMode: "direct_post", ResponseURI: "https://verifier.example/cb"}
		s, err := presentation.NewRefusedSession("session", presentation.Request{}, presentation.DeclineReasonDenied)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Decline(presentation.DeclineReasonDenied); err != nil {
			t.Fatal(err)
		}
		e := &Exchange{client: c, request: r, session: s}
		delivery, err := e.Send(t.Context())
		if err != nil {
			if !errors.Is(err, presentation.ErrMalformed) && !errors.Is(err, presentation.ErrRefused) {
				t.Fatalf("unclassified delivery response error: %v", err)
			}
			return
		}
		if delivery.RedirectURI != "" {
			u, err := url.Parse(delivery.RedirectURI)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
				t.Fatalf("unsafe delivery redirect accepted: %v", err)
			}
		}
	})
}

func FuzzDCQL(f *testing.F) {
	f.Add([]byte(`{"credentials":[{"id":"a","format":"dc+sd-jwt","claims":[{"path":["name",0,null]}]}]}`))
	f.Add([]byte(`{"credentials":[{"claims":[{"path":[-1]}]}]}`))
	f.Add([]byte(`{"credentials":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		query, err := parseDCQL(raw)
		if err != nil {
			if !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("unclassified DCQL error: %v", err)
			}
			return
		}
		if len(query.Credentials) == 0 {
			t.Fatal("empty credentials accepted")
		}
		for _, credential := range query.Credentials {
			for _, claim := range credential.Claims {
				for _, part := range claim.Path {
					switch v := part.(type) {
					case nil, string:
					case int:
						if v < 0 {
							t.Fatal("negative DCQL index accepted")
						}
					default:
						t.Fatalf("DCQL path type %T", part)
					}
				}
			}
		}
	})
}

func FuzzTransactionData(f *testing.F) {
	f.Add([]byte(`{"type":"payment","credential_ids":["a"],"transaction_data_hashes_alg":["sha-256"]}`))
	f.Add([]byte(`{"type":"payment","credential_ids":[]}`))
	f.Add([]byte(`[]`))
	types := []TransactionDataType{{Type: "payment", Validate: func(json.RawMessage) error { return nil }}}
	f.Fuzz(func(t *testing.T, raw []byte) {
		wrapped, err := json.Marshal([]string{base64.RawURLEncoding.EncodeToString(raw)})
		if err != nil {
			t.Fatal(err)
		}
		for _, input := range [][]byte{raw, wrapped} {
			entries, err := parseTransactionEntries(input, types)
			if err != nil {
				var authorization *AuthorizationError
				if !errors.Is(err, presentation.ErrInvalidTransaction) || !errors.As(err, &authorization) || authorization.Reason != presentation.DeclineReasonInvalidTransaction {
					t.Fatalf("unclassified transaction error: %v", err)
				}
				continue
			}
			if len(entries) == 0 {
				t.Fatal("empty transaction data accepted")
			}
			for _, entry := range entries {
				if entry.Type != "payment" || len(entry.CredentialIDs) == 0 || len(entry.HashAlgorithms) == 0 {
					t.Fatal("invalid transaction fields accepted")
				}
				decoded, err := base64.RawURLEncoding.Strict().DecodeString(entry.Encoded)
				if err != nil || !json.Valid(decoded) || strings.ContainsAny(entry.Encoded, "\r\n") {
					t.Fatalf("invalid transaction encoding accepted: %v", err)
				}
			}
		}
	})
}

func FuzzClientMetadata(f *testing.F) {
	f.Add([]byte(`{"vp_formats_supported":{"dc+sd-jwt":{"kb-jwt_alg_values":["EdDSA"]}}}`), false)
	f.Add([]byte(`{"jwks":{"keys":[]}}`), true)
	f.Add([]byte(`{"vp_formats_supported":{"jwt_vc_json":{"alg_values":[]}}}`), false)
	seed, err := json.Marshal(map[string]any{"jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: fixture.Key(f, jose.ES256).Public(), KeyID: "enc", Algorithm: "ECDH-ES", Use: "enc"}}}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed, true)
	f.Fuzz(func(t *testing.T, raw []byte, encrypted bool) {
		mode := "direct_post"
		if encrypted {
			mode = "direct_post.jwt"
		}
		algorithms, encryption, err := requestMetadata(relyingPartyMetadata{raw: raw}, mode)
		if err != nil {
			if !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("unclassified client metadata error: %v", err)
			}
			return
		}
		for _, values := range algorithms {
			if len(values) == 0 {
				t.Fatal("empty algorithms accepted")
			}
			for _, value := range values {
				if value == "" {
					t.Fatal("empty algorithm accepted")
				}
			}
		}
		if encrypted != (encryption != nil) || encryption != nil && (!encryption.Key.IsPublic() || encryption.Key.KeyID == "" || encryption.Encryption == "") {
			t.Fatal("missing or invalid response encryption key")
		}
	})
}

type fuzzTransport func(*http.Request) (*http.Response, error)

func (f fuzzTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fuzzClient(t testing.TB) *Client {
	t.Helper()
	w, err := wallet.New(wallet.Options{Repository: mem.New(), PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash, presentation.PrefixRedirectURI}}})
	if err != nil {
		t.Fatal(err)
	}
	httpClient := &http.Client{Timeout: time.Second, Transport: fuzzTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/oauth-authz-req+jwt"}}, Body: io.NopCloser(strings.NewReader("invalid"))}, nil
	})}
	c, err := New(w, httpClient, Options{Authenticators: []VerifierAuthenticator{&recordingAuthenticator{prefix: presentation.PrefixRedirectURI}}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func FuzzRequestURI(f *testing.F) {
	f.Add(invocation(requestValues("redirect_uri:https://verifier.example/cb", "direct_post")))
	f.Add("haip-vp://present?client_id=redirect_uri%3Ahttps%3A%2F%2Fverifier.example%2Fcb&request_uri=https%3A%2F%2Fverifier.example%2Frequest")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		c := fuzzClient(t)
		r, err := c.receiveRequest(t.Context(), requestInput{Invocation: raw})
		if err != nil {
			if !isRequestRefusal(err) {
				t.Fatalf("unclassified request error: %v", err)
			}
			return
		}
		if r.Request.Nonce == "" || len(r.Request.Query.Credentials) == 0 || r.ResponseURI == "" {
			t.Fatal("accepted incomplete request")
		}
	})
}

func FuzzDCAPIObject(f *testing.F) {
	f.Add([]byte(`{"response_type":"vp_token","nonce":"n","dcql_query":{"credentials":[{"id":"a","format":"dc+sd-jwt"}]}}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		fields, err := parseDCAPIObject(raw)
		if err != nil {
			if !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("unclassified DC API error: %v", err)
			}
			return
		}
		if fields == nil {
			t.Fatal("null DC API object accepted")
		}
		encoded, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		again, err := parseDCAPIObject(encoded)
		if err != nil {
			t.Fatalf("DC API object round trip differs: %v", err)
		}
		second, err := json.Marshal(again)
		if err != nil || !bytes.Equal(encoded, second) {
			t.Fatalf("DC API object re-encoding differs: %v", err)
		}
	})
}

func FuzzVPCheckpoint(f *testing.F) {
	f.Add([]byte(`{"version":1,"session_id":"session","request":{"invocation":"openid4vp://present"}}`))
	f.Add([]byte(`{"version":0}`))
	f.Add([]byte(`{"version":1,"session_id":"s","request":{"dcapi":{"Origin":"https://verifier.example"}},"selections":[{"disclose":[["name",0,null]]}]}`))
	c := fuzzClient(f)
	f.Fuzz(func(t *testing.T, raw []byte) {
		e, err := c.Restore(raw)
		if err != nil {
			if !errors.Is(err, presentation.ErrMalformed) && !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("unclassified VP checkpoint error: %v", err)
			}
			return
		}
		encoded, err := json.Marshal(e.restored)
		if err != nil {
			t.Fatal(err)
		}
		again, err := c.Restore(encoded)
		if err != nil {
			t.Fatalf("VP checkpoint cannot reparse: %v", err)
		}
		second, err := json.Marshal(again.restored)
		if err != nil || !bytes.Equal(encoded, second) {
			t.Fatalf("VP checkpoint round trip differs: %v", err)
		}

		if e.restored.Version != checkpointVersion || e.restored.SessionID == "" || len(bytes.TrimSpace(encoded)) == 0 {
			t.Fatal("incomplete checkpoint accepted")
		}
	})
}

// isRequestRefusal reports the classes a Verifier's request may be refused with; ErrUnavailable covers request_uri fetches.
func isRequestRefusal(err error) bool {
	for _, class := range []error{presentation.ErrMalformed, presentation.ErrRefused, presentation.ErrPrefix, presentation.ErrUnauthenticated, wallet.ErrUnavailable} {
		if errors.Is(err, class) {
			return true
		}
	}
	return false
}
