package oid4vci

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/json"
	nativejson "encoding/json/v2"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

const (
	fuzzIssuerMetadata        = `{"credential_issuer":"https://issuer.example","credential_endpoint":"https://issuer.example/credential","credential_configurations_supported":{"id":{"format":"dc+sd-jwt","proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["EdDSA"]}}}}}`
	fuzzAuthorizationMetadata = `{"issuer":"https://issuer.example","token_endpoint":"https://issuer.example/token","authorization_endpoint":"https://issuer.example/authorize","grant_types_supported":["authorization_code"]}`
	fuzzOffer                 = `{"credential_issuer":"https://issuer.example","credential_configuration_ids":["id"]}`
)

func fuzzClient(t testing.TB, body func(*http.Request) []byte) *Client {
	t.Helper()
	w, err := wallet.New(wallet.Options{Repository: mem.New(), PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash, presentation.PrefixRedirectURI}}})
	if err != nil {
		t.Fatal(err)
	}
	httpClient := &http.Client{Timeout: time.Second, Transport: attestationRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(body(r)))}, nil
	})}
	c, err := New(w, httpClient, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func FuzzAuthorizationResponse(f *testing.F) {
	f.Add("state=state&iss=https%3A%2F%2Fissuer.example&code=code", true)
	f.Add("state=other", false)
	f.Add("", false)
	f.Fuzz(func(t *testing.T, raw string, requireIssuer bool) {
		values, err := url.ParseQuery(raw)
		if err != nil {
			return
		}
		err = verifyAuthorizationResponse(authorizationExpectation{State: "state", Issuer: "https://issuer.example", RequireIssuer: requireIssuer}, values)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("unclassified authorization response error: %v", err)
			}
			return
		}
		if len(values["state"]) != 1 || values.Get("state") != "state" || (requireIssuer || len(values["iss"]) > 0) && (len(values["iss"]) != 1 || values.Get("iss") != "https://issuer.example") {
			t.Fatal("accepted mismatched authorization response")
		}
	})
}

func FuzzCredentialOffer(f *testing.F) {
	f.Add(fuzzOffer)
	f.Add(`{"credentials":["draft"]}`)
	f.Add("openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fissuer.example%2Foffer")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		c := fuzzClient(t, func(r *http.Request) []byte {
			switch {
			case strings.Contains(r.URL.Path, "openid-credential-issuer"):
				return []byte(fuzzIssuerMetadata)
			case strings.Contains(r.URL.Path, "oauth-authorization-server"):
				return []byte(fuzzAuthorizationMetadata)
			default:
				return []byte(fuzzOffer)
			}
		})
		for _, input := range []string{raw, "haip-vci://offer?credential_offer=" + url.QueryEscape(raw)} {
			flow, err := c.ReceiveOffer(t.Context(), input)
			if err != nil {
				if !errors.Is(err, ErrMalformed) && !errors.Is(err, errors.ErrUnsupported) {
					t.Fatalf("unclassified offer error: %v", err)
				}
				continue
			}
			view := flow.view
			if view.CredentialIssuer == "" || len(view.Configurations) == 0 || view.Grant != authorizationCode && view.Grant != preAuthorizedCode {
				t.Fatal("incomplete offer accepted")
			}
			seen := map[string]bool{}
			for _, config := range view.Configurations {
				if config.ID == "" || seen[config.ID] || config.Format == "" {
					t.Fatal("invalid offer configuration accepted")
				}
				seen[config.ID] = true
			}
		}
	})
}

func FuzzIssuerMetadata(f *testing.F) {
	f.Add([]byte(fuzzIssuerMetadata))
	f.Add([]byte(`{"credential_issuer":"https://issuer.example","credentials_supported":[]}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		c := fuzzClient(t, func(*http.Request) []byte { return raw })
		m, err := c.fetchIssuerMetadata(t.Context(), "https://issuer.example")
		if err != nil {
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("unclassified issuer metadata error: %v", err)
			}
			return
		}
		if m.CredentialIssuer != "https://issuer.example" || len(m.Configurations) == 0 || c.verifyURL(m.CredentialEndpoint, false) != nil {
			t.Fatal("invalid issuer metadata accepted")
		}
		for id, config := range m.Configurations {
			if id == "" || config.Format == "" {
				t.Fatal("incomplete credential configuration accepted")
			}
		}
	})
}

func FuzzAuthorizationMetadata(f *testing.F) {
	f.Add([]byte(fuzzAuthorizationMetadata))
	f.Add([]byte(`{"issuer":"https://other.example","token_endpoint":"https://issuer.example/token"}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		c := fuzzClient(t, func(*http.Request) []byte { return raw })
		m, err := c.fetchAuthorizationMetadata(t.Context(), issuerMetadata{CredentialIssuer: "https://issuer.example"}, "", authorizationCode)
		if err != nil {
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("unclassified authorization metadata error: %v", err)
			}
			return
		}
		if m.Issuer != "https://issuer.example" || c.verifyURL(m.TokenEndpoint, false) != nil || c.verifyURL(m.AuthorizationEndpoint, false) != nil {
			t.Fatal("invalid authorization metadata accepted")
		}
	})
}

func FuzzEndpointResponse(f *testing.F) {
	f.Add([]byte(`{"access_token":"token","token_type":"Bearer","expires_in":60}`))
	f.Add([]byte(`{"credentials":[{"credential":"jwt"}]}`))
	f.Add([]byte(`{"error":"invalid_request","error_description":"refused"}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, prototype := range []any{tokenResponse{}, credentialResponse{}, endpointError{}} {
			value := reflect.New(reflect.TypeOf(prototype)).Interface()
			resp := &httpfetch.Response{Header: http.Header{"Content-Type": {"application/json"}}, Body: raw}
			if err := decodeResponse(resp, value); err != nil {
				if !errors.Is(err, ErrMalformed) {
					t.Fatalf("unclassified endpoint response error: %v", err)
				}
				continue
			}
			encoded, err := nativejson.Marshal(value, nativejson.OmitZeroStructFields(true))
			if err != nil {
				t.Fatal(err)
			}
			want := reflect.New(reflect.TypeOf(prototype)).Interface()
			if err := nativejson.Unmarshal(raw, want); err != nil {
				t.Fatal(err)
			}
			expected, err := nativejson.Marshal(want, nativejson.OmitZeroStructFields(true))
			if err != nil || !bytes.Equal(encoded, expected) {
				t.Fatalf("endpoint decoder changed message fields: %v", err)
			}
			again := reflect.New(reflect.TypeOf(prototype)).Interface()
			resp.Body = encoded
			if err := decodeResponse(resp, again); err != nil {
				t.Fatalf("endpoint response cannot reparse: %v", err)
			}
			second, err := nativejson.Marshal(again, nativejson.OmitZeroStructFields(true))
			if err != nil || !bytes.Equal(encoded, second) {
				t.Fatalf("endpoint response round trip differs: %v", err)
			}
		}
	})
}

// serveInProcess hands requests straight to the fixture servers' handlers.
// Their loopback TLS round trips could exceed the fixture client's one-second timeout under fuzzing load.
func serveInProcess(x *issuanceFixture, servers ...*httptest.Server) {
	handlers := map[string]http.Handler{}
	for _, server := range append(servers, x.server) {
		handlers[strings.TrimPrefix(server.URL, "https://")] = server.Config.Handler
	}
	x.client.http.Transport = attestationRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		handler, ok := handlers[r.URL.Host]
		if !ok {
			return nil, errors.New("request to a host outside the fixture")
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, r)
		return recorder.Result(), nil
	})
}

// fuzzStatus maps any input to a final HTTP status; 1xx is never a final answer.
func fuzzStatus(status uint16) int {
	if code := int(status); code >= 200 && code <= 599 {
		return code
	}
	return 200 + int(status)%400
}

// transientStatus is the retryable class: 408, 429 and 5xx. Redirects are answers, since httpfetch never follows them.
func transientStatus(code int) bool {
	return code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500
}

func FuzzNonceResponse(f *testing.F) {
	for _, seed := range []string{`{"c_nonce":"nonce-1"}`, `{"c_nonce":" spaced ","extension":true}`, `{"c_nonce":""}`, `{}`, `{"c_nonce":1}`, `{"c_nonce":"a","c_nonce":"b"}`, `null`, `[]`, ``} {
		f.Add(uint16(http.StatusOK), []byte(seed))
	}
	f.Add(uint16(http.StatusNoContent), []byte(``))
	f.Add(uint16(http.StatusBadRequest), []byte(`{"error":"invalid_request"}`))
	f.Add(uint16(http.StatusServiceUnavailable), []byte(`{"c_nonce":"nonce-1"}`))
	f.Fuzz(func(t *testing.T, status uint16, raw []byte) {
		code := fuzzStatus(status)
		x := newIssuanceFixture(t)
		serveInProcess(x)
		nonceCalls, credentialCalls := 0, 0
		var nonces []any
		interceptAttestationRequests(x, func(w http.ResponseWriter, r *http.Request) bool {
			switch r.URL.Path {
			case "/nonce":
				nonceCalls++
				w.WriteHeader(code)
				if _, err := w.Write(raw); err != nil && !errors.Is(err, http.ErrBodyNotAllowed) {
					t.Error(err)
				}
				return true
			case "/credential":
				credentialCalls++
				var body struct {
					Proofs struct {
						JWT []string `json:"jwt"`
					} `json:"proofs"`
				}
				if err := nativejson.UnmarshalRead(r.Body, &body); err != nil {
					t.Fatal(err)
				}
				for _, proof := range body.Proofs.JWT {
					_, _, claims := x.verifyProof(proof)
					nonces = append(nonces, claims["nonce"])
				}
				w.WriteHeader(http.StatusBadRequest)
				x.write(w, map[string]any{"error": "invalid_request"})
				return true
			}
			return false
		})
		err := x.authorized().RequestCredentials(t.Context())
		if nonceCalls != 1 {
			t.Fatalf("nonce requests=%d", nonceCalls)
		}
		if credentialCalls == 0 {
			want := ErrMalformed
			if transientStatus(code) {
				want = wallet.ErrUnavailable
			} else if code >= 300 {
				want = ErrRefused
			}
			if !errors.Is(err, want) {
				t.Fatalf("nonce response status %d: %v", code, err)
			}
			return
		}
		var want struct {
			Value string `json:"c_nonce"`
		}
		if decodeErr := nativejson.Unmarshal(raw, &want); decodeErr != nil || code >= 300 || want.Value == "" || credentialCalls != 1 || len(nonces) == 0 {
			t.Fatalf("accepted nonce response without a c_nonce: %v", decodeErr)
		}
		for _, nonce := range nonces {
			if nonce != want.Value {
				t.Fatalf("proof nonce %v, want %q", nonce, want.Value)
			}
		}
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("credential refusal lost its class: %v", err)
		}
	})
}

func FuzzPARResponse(f *testing.F) {
	valid := []byte(`{"request_uri":"urn:example:request:123","expires_in":60}`)
	f.Add(uint16(http.StatusCreated), valid)
	f.Add(uint16(http.StatusCreated), []byte(`{"request_uri":"https://as.example/par/1","expires_in":9223372036,"extension":true}`))
	for _, body := range []string{`{"expires_in":60}`, `{"request_uri":"relative","expires_in":60}`, `{"request_uri":"https://as.example/%zz","expires_in":60}`, `{"request_uri":"urn:example:request:123"}`, `{"request_uri":"urn:example:request:123","expires_in":0}`, `{"request_uri":"urn:example:request:123","expires_in":-1}`, `{"request_uri":"urn:example:request:123","expires_in":9223372037}`, `{"request_uri":"urn:example:request:123","expires_in":9223372036854775807}`, `{"request_uri":"urn:example:request:123","expires_in":1.5}`, `{"request_uri":"urn:example:one","request_uri":"urn:example:two","expires_in":60}`, `not json`, ``} {
		f.Add(uint16(http.StatusCreated), []byte(body))
	}
	f.Add(uint16(http.StatusOK), valid)
	f.Add(uint16(http.StatusNoContent), []byte(``))
	f.Add(uint16(http.StatusFound), []byte(``))
	f.Add(uint16(http.StatusBadRequest), []byte(`{"error":"invalid_request"}`))
	f.Add(uint16(http.StatusTooManyRequests), []byte(`{"error":"slow_down"}`))
	f.Add(uint16(http.StatusServiceUnavailable), valid)
	f.Fuzz(func(t *testing.T, status uint16, raw []byte) {
		code := fuzzStatus(status)
		x := newAuthorizationFixture(t)
		serveInProcess(x.issuanceFixture, x.par)
		x.authorization["pushed_authorization_request_endpoint"] = x.par.URL + "/par"
		x.parStatus, x.parBody = code, string(raw)
		flow := x.receiveAuthorization()
		location, err := flow.BeginAuthorization(t.Context())
		if len(x.parForms) != 1 || err != nil && (location != "" || flow.stage == authorizing) {
			t.Fatalf("PAR calls=%d location=%q stage=%d err=%v", len(x.parForms), location, flow.stage, err)
		}
		switch {
		case err == nil:
			var pushed struct {
				RequestURI string `json:"request_uri"`
				ExpiresIn  int64  `json:"expires_in"`
			}
			if decodeErr := nativejson.Unmarshal(raw, &pushed); decodeErr != nil || code != http.StatusCreated {
				t.Fatalf("accepted PAR response with status %d: %v", code, decodeErr)
			}
			if u, parseErr := url.Parse(pushed.RequestURI); parseErr != nil || !u.IsAbs() {
				t.Fatalf("accepted PAR request_uri %q", pushed.RequestURI)
			}
			if pushed.ExpiresIn <= 0 || pushed.ExpiresIn > math.MaxInt64/int64(time.Second) {
				t.Fatalf("accepted PAR lifetime %d", pushed.ExpiresIn)
			}
			u, parseErr := url.Parse(location)
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			q := u.Query()
			if len(q) != 2 || q.Get("request_uri") != pushed.RequestURI || q.Get("client_id") != "wallet-client" || flow.stage != authorizing {
				t.Fatalf("authorization request does not carry the pushed request_uri: %v stage=%d", q, flow.stage)
			}
		case code >= 200 && code < 300:
			if !errors.Is(err, ErrMalformed) || flow.stage != offered {
				t.Fatalf("2xx PAR rejection: stage=%d err=%v", flow.stage, err)
			}
		case transientStatus(code):
			if !errors.Is(err, wallet.ErrUnavailable) || flow.stage != offered {
				t.Fatalf("transient PAR failure: stage=%d err=%v", flow.stage, err)
			}
		default:
			if !errors.Is(err, ErrRefused) || flow.stage != ended {
				t.Fatalf("PAR refusal: stage=%d err=%v", flow.stage, err)
			}
		}
	})
}

func FuzzAttestationChallengeResponse(f *testing.F) {
	for _, seed := range []string{`{"attestation_challenge":"challenge-1"}`, `{"attestation_challenge":" padded ","extension":true}`, `{"attestation_challenge":" \t "}`, `{"attestation_challenge":""}`, `{}`, `{"attestation_challenge":1}`, `{"attestation_challenge":"a","attestation_challenge":"b"}`, `null`, `[]`, ``} {
		f.Add(uint16(http.StatusOK), []byte(seed))
	}
	f.Add(uint16(http.StatusCreated), []byte(`{"attestation_challenge":"challenge-1"}`))
	f.Add(uint16(http.StatusNoContent), []byte(``))
	f.Add(uint16(http.StatusBadRequest), []byte(`{"error":"invalid_client"}`))
	f.Add(uint16(http.StatusTooManyRequests), []byte(`{"attestation_challenge":"challenge-1"}`))
	f.Fuzz(func(t *testing.T, status uint16, raw []byte) {
		code := fuzzStatus(status)
		x := newIssuanceFixture(t)
		serveInProcess(x)
		enableWalletAttestation(t, x)
		x.authorization["challenge_endpoint"] = x.server.URL + "/challenge"
		challenges := 0
		var sent []any
		interceptAttestationRequests(x, func(w http.ResponseWriter, r *http.Request) bool {
			switch r.URL.Path {
			case "/challenge":
				challenges++
				w.WriteHeader(code)
				if _, err := w.Write(raw); err != nil && !errors.Is(err, http.ErrBodyNotAllowed) {
					t.Error(err)
				}
				return true
			case "/token":
				sent = append(sent, verifyClientAttestation(t, r, x.server.URL)["challenge"])
			}
			return false
		})
		flow, err := x.receive()
		if err != nil {
			t.Fatal(err)
		}
		err = flow.RequestToken(t.Context(), "")
		if challenges != 1 {
			t.Fatalf("challenge requests=%d", challenges)
		}
		if len(sent) == 0 {
			want, stage := ErrMalformed, offered
			if transientStatus(code) {
				want = wallet.ErrUnavailable
			} else if code >= 300 {
				want, stage = ErrRefused, ended
			}
			if !errors.Is(err, want) || flow.stage != stage {
				t.Fatalf("challenge response status %d: stage=%d err=%v", code, flow.stage, err)
			}
			return
		}
		var want struct {
			Challenge string `json:"attestation_challenge"`
		}
		if decodeErr := nativejson.Unmarshal(raw, &want); decodeErr != nil || code >= 300 || strings.TrimSpace(want.Challenge) == "" {
			t.Fatalf("accepted challenge response without a challenge: %v", decodeErr)
		}
		if err != nil || len(sent) != 1 || sent[0] != want.Challenge {
			t.Fatalf("PoP challenge %v, want %q: %v", sent, want.Challenge, err)
		}
	})
}

func FuzzDPoPChallenge(f *testing.F) {
	f.Add(`DPoP error="use_dpop_nonce", error_description="nonce, please"`)
	f.Add(`Bearer realm="issuer", DPoP error="invalid_token"`)
	f.Add(`DPoP error="unterminated`)
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		params, err := parseDPoPChallenge([]string{raw})
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("unclassified challenge error: %v", err)
			}
			return
		}
		if params == nil {
			return
		}
		fieldsByName := map[string]string{}
		for _, name := range []string{"error", "error_description"} {
			if value, ok := params[name]; ok {
				fieldsByName[name] = value
			}
		}
		encoded := mime.FormatMediaType("DPoP", fieldsByName)
		_, fields, _ := strings.Cut(encoded, ";")
		again, err := parseDPoPChallenge([]string{"DPoP " + fields})
		if err != nil {
			t.Fatalf("DPoP challenge cannot reparse: %v", err)
		}
		for name, value := range fieldsByName {
			if actual, ok := again[name]; !ok || actual != value {
				t.Fatalf("DPoP challenge %s changed", name)
			}
		}
	})
}

func FuzzVCICheckpoint(f *testing.F) {
	c := fuzzClient(f, func(r *http.Request) []byte {
		if strings.Contains(r.URL.Path, "openid-credential-issuer") {
			return []byte(fuzzIssuerMetadata)
		}
		return []byte(fuzzAuthorizationMetadata)
	})
	flow, err := c.ReceiveOffer(f.Context(), "openid-credential-offer://?credential_offer="+url.QueryEscape(fuzzOffer))
	if err != nil {
		f.Fatal(err)
	}
	seed, err := flow.Checkpoint()
	if err != nil {
		f.Fatal(err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(seed, &document); err != nil {
		f.Fatal(err)
	}
	document["ClientID"] = json.RawMessage(`"wallet-fuzz-client"`)
	seed, err = json.Marshal(document)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	document["Registration"] = json.RawMessage(`{"Method":"private_key_jwt","ClientID":"saved-private-client","AuthorizationServer":"https://issuer.example","Audience":"saved-audience","KeyID":"saved-kid","Algorithm":"ES256","PublicKeyThumbprint":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`)
	private, err := json.Marshal(document)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(private)
	delete(document, "Registration")
	document["Version"] = json.RawMessage(`1`)
	v1, err := json.Marshal(document)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(v1)
	f.Add([]byte(`{"Version":0}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		restored, err := c.Restore(raw)
		if err != nil {
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, credential.ErrSchema) && !errors.Is(err, issuance.ErrMalformed) && !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("unclassified checkpoint error: %v", err)
			}
			return
		}
		var header struct {
			Version  int
			ClientID string
		}
		if err := nativejson.Unmarshal(raw, &header); err != nil {
			t.Fatal(err)
		}
		if header.Version != 1 && header.Version != checkpointVersion || restored.clientID != header.ClientID {
			t.Fatal("VCI checkpoint lost version or client identity")
		}
		encoded, err := restored.Checkpoint()
		if err != nil {
			t.Fatalf("accepted checkpoint cannot encode: %v", err)
		}
		if err := nativejson.Unmarshal(encoded, &header); err != nil || header.Version != checkpointVersion {
			t.Fatalf("checkpoint did not emit the current version: %v", err)
		}
		again, err := c.Restore(encoded)
		if err != nil {
			t.Fatalf("accepted checkpoint cannot reparse: %v", err)
		}
		second, err := again.Checkpoint()
		if err != nil || !bytes.Equal(encoded, second) {
			t.Fatalf("VCI checkpoint round trip differs: %v", err)
		}
	})
}

func FuzzEncryptedCredentialResponse(f *testing.F) {
	private := fixture.As[*ecdsa.PrivateKey](fixture.Key(f, jose.ES256))
	encryption := &responseEncryption{private: private, algorithm: jose.ECDH_ES, encoding: jose.A128GCM}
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
		var value credentialResponse
		if err := decodeCredentialResponse(resp, encryption, &value); err != nil {
			if !errors.Is(err, ErrMalformed) {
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
		var want credentialResponse
		if err := decodeResponse(&httpfetch.Response{Header: http.Header{"Content-Type": {"application/json"}}, Body: plaintext}, &want); err != nil || !reflect.DeepEqual(value, want) {
			t.Fatalf("encrypted response decodes differently from its plaintext: %v", err)
		}
	})
}

func FuzzAttestation(f *testing.F) {
	private := fixture.As[ed25519.PrivateKey](fixture.Key(f, jose.EdDSA))
	sign := func(typ string, claims map[string]any) string {
		payload, err := json.Marshal(claims)
		if err != nil {
			f.Fatal(err)
		}
		token, err := jws.Sign(jose.EdDSA, map[string]any{"typ": typ}, payload, func(input []byte) ([]byte, error) { return ed25519.Sign(private, input), nil })
		if err != nil {
			f.Fatal(err)
		}
		return token
	}
	now := fixture.Now.Unix()
	f.Add(sign("key-attestation+jwt", map[string]any{"iss": "attester", "iat": now, "exp": now + 60, "attested_keys": []any{}}), false, true)
	f.Add(sign("oauth-client-attestation+jwt", map[string]any{"iss": "attester", "sub": "client", "iat": now, "cnf": map[string]any{"jwk": map[string]any{}}}), true, true)
	f.Add(sign("key-attestation+jwt", map[string]any{"iat": now, "exp": now}), false, true)
	f.Add(sign("key-attestation+jwt", map[string]any{"iat": now + 1}), false, false)
	f.Add(sign("oauth-client-attestation+jwt", map[string]any{"sub": "client"}), true, false)
	f.Fuzz(func(t *testing.T, token string, client, checkTime bool) {
		typ := "key-attestation+jwt"
		if client {
			typ = "oauth-client-attestation+jwt"
		}
		at := time.Time{}
		if checkTime {
			at = fixture.Now
		}
		message, claims, err := parseAttestation(token, typ, at)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("unclassified attestation error: %v", err)
			}
			return
		}
		if message.Header.ExtraHeaders["typ"] != typ || claims.IssuedAt == nil {
			t.Fatal("accepted attestation without its type or iat")
		}
		if checkTime && (*claims.IssuedAt > now || claims.ExpiresAt != nil && *claims.ExpiresAt <= now || claims.NotBefore != nil && *claims.NotBefore > now) {
			t.Fatal("accepted attestation outside its validity")
		}
	})
}
