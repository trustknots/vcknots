package oid4vp_test

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/federation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/x509sandns"
	"github.com/trustknots/vcknots/wallet/trust"
)

const dcapiOrigin = "https://verifier.example"

func dcapiWallet(t *testing.T, f *exchangeFixture, unsigned bool, prefixes ...presentation.Prefix) *wallet.Wallet {
	t.Helper()
	if len(prefixes) == 0 {
		prefixes = []presentation.Prefix{presentation.PrefixX509Hash, presentation.PrefixVerifierAttestation, presentation.PrefixOpenIDFederation}
	}
	w, err := wallet.New(wallet.Options{Repository: f.repo, Formats: []wallet.Format{f.format}, CredentialPolicy: credential.Policy{Formats: []string{"test"}, SigningAlgorithms: []string{"ES256"}}, PresentationPolicy: presentation.Policy{Prefixes: prefixes, AllowUnsignedDCAPI: unsigned}, Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func dcapiClient(t *testing.T, f *exchangeFixture, unsigned bool, authenticators ...oid4vp.VerifierAuthenticator) *oid4vp.Client {
	t.Helper()
	c, err := oid4vp.New(dcapiWallet(t, f, unsigned), oid4vp.Options{HTTPClient: f.http, Authenticators: authenticators, Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func dcapiClaims(t *testing.T, f *exchangeFixture, mode string) map[string]any {
	t.Helper()
	values := f.values(t, "direct_post")
	if mode == "dc_api.jwt" {
		values = f.values(t, "direct_post.jwt")
	}
	claims := map[string]any{"response_type": "vp_token", "response_mode": mode, "nonce": "nonce", "dcql_query": json.RawMessage(values.Get("dcql_query")), "state": "ignored", "response_uri": f.uri, "origin": "https://attacker.example"}
	if metadata := values.Get("client_metadata"); metadata != "" {
		claims["client_metadata"] = json.RawMessage(metadata)
	}
	return claims
}

func dcapiInvocation(t *testing.T, protocol string, data any) oid4vp.DCAPIInvocation {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return oid4vp.DCAPIInvocation{Protocol: "openid4vp-v1-" + protocol, Data: raw, Origin: dcapiOrigin}
}

func dcapiSigningFields(t *testing.T, input string) (map[string]any, string) {
	t.Helper()
	u, err := url.Parse(input)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(u.Query().Get("request"), ".")
	if len(parts) != 3 {
		t.Fatal("fixture has no signed request")
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var fields, claims map[string]any
	if err := json.Unmarshal(header, &fields); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return fields, fixture.As[string](claims["client_id"])
}

func signedDCAPI(t *testing.T, f *exchangeFixture, claims map[string]any, header map[string]any, id string) oid4vp.DCAPIInvocation {
	t.Helper()
	claims["client_id"] = id
	compact := signedJWT(t, f.key, jose.ES256, header, claims)
	return dcapiInvocation(t, "signed", map[string]any{"request": compact})
}

func multisignedDCAPI(t *testing.T, signer crypto.Signer, claims map[string]any, headers ...map[string]any) oid4vp.DCAPIInvocation {
	t.Helper()
	var payload string
	signatures := []map[string]string{}
	for _, header := range headers {
		compact := signedJWT(t, signer, jose.ES256, header, claims)
		parts := strings.Split(compact, ".")
		if payload != "" && payload != parts[1] {
			t.Fatal("signature fixtures have different payloads")
		}
		payload = parts[1]
		signatures = append(signatures, map[string]string{"protected": parts[0], "signature": parts[2]})
	}
	return dcapiInvocation(t, "multisigned", map[string]any{"request": map[string]any{"payload": payload, "signatures": signatures}})
}

func TestUnsignedDCAPI(t *testing.T) {
	for _, allowed := range []bool{true, false} {
		t.Run(fmt.Sprint(allowed), func(t *testing.T) {
			f := newExchangeFixture(t)
			c := dcapiClient(t, f, allowed)
			claims := dcapiClaims(t, f, "dc_api")
			claims["client_id"], claims["expected_origins"] = map[string]any{"malformed": "ignored"}, 42
			e, err := c.ReceiveDCAPIRequest(t.Context(), dcapiInvocation(t, "unsigned", claims))
			if !allowed {
				if !errors.Is(err, presentation.ErrUnauthenticated) || e != nil || f.repo.reads != 0 {
					t.Fatalf("unsigned policy: exchange=%v reads=%d err=%v", e, f.repo.reads, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			s, err := e.Session()
			if err != nil {
				t.Fatal(err)
			}
			r := s.Request()
			if len(r.Verifier.Authentications) != 0 || r.Origin != dcapiOrigin || r.Audience() != "origin:"+dcapiOrigin {
				t.Fatalf("unsigned identity: %+v", r)
			}
		})
	}
}

func TestSignedDCAPIExpectedOrigins(t *testing.T) {
	for _, row := range []struct {
		name     string
		origins  any
		accepted bool
	}{
		{"A.2/matching", []string{"https://other.example", dcapiOrigin}, true},
		{"A.2/mismatch", []string{"https://attacker.example"}, false},
		{"A.2/exact origin", []string{dcapiOrigin + "/"}, false},
		{"A.2/empty", []string{}, false},
		{"A.2/missing", nil, false},
		{"A.2/not an array", dcapiOrigin, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newExchangeFixture(t)
			a, _, input := attestationRequest(t, f, fixture.Now.Add(time.Hour))
			header, id := dcapiSigningFields(t, input)
			claims := dcapiClaims(t, f, "dc_api")
			claims["expected_origins"] = row.origins
			c := dcapiClient(t, f, false, a)
			e, err := c.ReceiveDCAPIRequest(t.Context(), signedDCAPI(t, f, claims, header, id))
			if !row.accepted {
				if !errors.Is(err, presentation.ErrUnauthenticated) || e != nil || f.repo.reads != 0 {
					t.Fatalf("origin refusal: exchange=%v reads=%d err=%v", e, f.repo.reads, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			s, err := e.Session()
			if err != nil {
				t.Fatal(err)
			}
			if len(s.Request().Verifier.Authentications) != 1 || s.Request().Audience() != "origin:"+dcapiOrigin {
				t.Fatalf("signed identity: %+v", s.Request())
			}
		})
	}
}

func TestMultiSignedPolicy(t *testing.T) {
	for _, row := range []struct {
		name string
		want error
	}{
		{"A.3.2.2/all valid", nil},
		{"A.3.2.2/unknown prefix ignored", nil},
		{"A.3.2.2/allowed signature fails", presentation.ErrRefused},
		{"A.3.2.2/policy excludes configured authenticator", presentation.ErrUnauthenticated},
		{"A.3.2.2/payload client_id refused", presentation.ErrMalformed},
		{"5.0/multisigned typ missing", presentation.ErrMalformed},
		{"5.0/multisigned second typ missing", presentation.ErrMalformed},
		{"default 2a/allowed prefix without authenticator", presentation.ErrPrefix},
		{"any/allowed prefix without authenticator", nil},
		{"any/multisigned second typ missing", presentation.ErrMalformed},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newExchangeFixture(t)
			a, _, input := attestationRequest(t, f, fixture.Now.Add(time.Hour))
			header, id := dcapiSigningFields(t, input)
			header["client_id"] = id
			if row.name == "5.0/multisigned typ missing" {
				delete(header, "typ")
			}
			claims := dcapiClaims(t, f, "dc_api")
			claims["expected_origins"] = []string{dcapiOrigin}
			invocation := multisignedDCAPI(t, f.key, claims, header, header)
			if strings.Contains(row.name, "second typ missing") {
				second := maps.Clone(header)
				delete(second, "typ")
				invocation = multisignedDCAPI(t, f.key, claims, header, second)
			}
			if strings.Contains(row.name, "without authenticator") {
				invocation = multisignedDCAPI(t, f.key, claims, header, map[string]any{"typ": "oauth-authz-req+jwt", "client_id": "x509_hash:unregistered"})
			}
			var data map[string]any
			if err := json.Unmarshal(invocation.Data, &data); err != nil {
				t.Fatal(err)
			}
			signatures := fixture.As[[]any](fixture.As[map[string]any](data["request"])["signatures"])
			if strings.Contains(row.name, "unknown") {
				ignored, err := json.Marshal(map[string]string{"client_id": "custom:ignored", "alg": "none"})
				if err != nil {
					t.Fatal(err)
				}
				signatures = append(signatures, map[string]any{"protected": base64.RawURLEncoding.EncodeToString(ignored), "signature": "invalid"})
				fixture.As[map[string]any](data["request"])["signatures"] = signatures
			}
			if strings.Contains(row.name, "fails") {
				fixture.As[map[string]any](signatures[1])["signature"] = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
			}
			if strings.Contains(row.name, "payload") {
				claims["client_id"] = id
				invocation = multisignedDCAPI(t, f.key, claims, header)
			} else {
				var err error
				invocation.Data, err = json.Marshal(data)
				if err != nil {
					t.Fatal(err)
				}
			}
			c := dcapiClient(t, f, true, a)
			if strings.HasPrefix(row.name, "any/") {
				var err error
				opts := oid4vp.Options{HTTPClient: f.http, Authenticators: []oid4vp.VerifierAuthenticator{a}, Now: func() time.Time { return fixture.Now }, AcceptAnyDCAPISignature: true}
				c, err = oid4vp.New(dcapiWallet(t, f, true), opts)
				if err != nil {
					t.Fatal(err)
				}
			}
			if strings.Contains(row.name, "excludes") {
				var err error
				c, err = oid4vp.New(dcapiWallet(t, f, true, presentation.PrefixX509Hash), oid4vp.Options{HTTPClient: f.http, Authenticators: []oid4vp.VerifierAuthenticator{a}, Now: func() time.Time { return fixture.Now }})
				if err != nil {
					t.Fatal(err)
				}
			}
			e, err := c.ReceiveDCAPIRequest(t.Context(), invocation)
			if row.want != nil {
				if !errors.Is(err, row.want) || e != nil || f.repo.reads != 0 {
					t.Fatalf("invalid signature accepted: exchange=%v reads=%d err=%v", e, f.repo.reads, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			s, err := e.Session()
			if err != nil {
				t.Fatal(err)
			}
			want := 2
			if strings.HasPrefix(row.name, "any/") {
				want = 1
			}
			if len(s.Request().Verifier.Authentications) != want {
				t.Fatalf("authentications=%+v", s.Request().Verifier.Authentications)
			}
		})
	}
}

type dcapiTransport struct{ fixture *exchangeFixture }

func (d dcapiTransport) RoundTrip(*http.Request) (*http.Response, error) {
	d.fixture.posts.Add(1)
	return nil, errors.New("unexpected DC API HTTP request")
}

func testDCAPIDelivery(t *testing.T) {
	t.Helper()
	for _, mode := range []string{"dc_api", "dc_api.jwt"} {
		t.Run(mode, func(t *testing.T) {
			f := newExchangeFixture(t)
			f.http.Transport = dcapiTransport{fixture: f}
			c := dcapiClient(t, f, true)
			e, err := c.ReceiveDCAPIRequest(t.Context(), dcapiInvocation(t, "unsigned", dcapiClaims(t, f, mode)))
			if err != nil {
				t.Fatal(err)
			}
			s := selectExchange(t, e, f.id)
			if err := s.Approve(s.Snapshot().Version); err != nil {
				t.Fatal(err)
			}
			delivery, err := e.Send(t.Context())
			if err != nil || delivery.DCAPI == nil || delivery.RedirectURI != "" || f.posts.Load() != 0 {
				t.Fatalf("delivery=%+v posts=%d err=%v", delivery, f.posts.Load(), err)
			}
			if delivery.DCAPI.Protocol != "openid4vp-v1-unsigned" {
				t.Fatalf("protocol=%s", delivery.DCAPI.Protocol)
			}
			raw := dcapiResponse(t, f, delivery, mode)
			var response struct {
				VPToken map[string][]string `json:"vp_token"`
				State   string              `json:"state"`
			}
			if err := json.Unmarshal(raw, &response); err != nil {
				t.Fatal(err)
			}
			if len(response.VPToken["identity"]) != 1 || response.VPToken["identity"][0] != "presentation" || response.State != "" {
				t.Fatalf("response=%s", raw)
			}
			if s.State() != presentation.StateClosed || s.Outcome() != presentation.OutcomeUnknown {
				t.Fatalf("handoff: state=%v outcome=%v, want closed with unknown delivery", s.State(), s.Outcome())
			}
			if repeat, err := e.Send(t.Context()); !errors.Is(err, presentation.ErrState) || repeat.DCAPI != nil {
				t.Fatalf("second send: delivery=%+v err=%v", repeat, err)
			}
		})
	}
}

func dcapiResponse(t *testing.T, f *exchangeFixture, delivery oid4vp.Delivery, mode string) []byte {
	t.Helper()
	raw := []byte(delivery.DCAPI.Data)
	if mode != "dc_api.jwt" {
		return raw
	}
	var response map[string]string
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatal(err)
	}
	if len(response) != 1 || response["response"] == "" {
		t.Fatalf("encrypted response leaked plaintext: %s", raw)
	}
	message, err := jose.ParseEncryptedCompact(response["response"], []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A128GCM})
	if err != nil {
		t.Fatal(err)
	}
	raw, err = message.Decrypt(f.key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDCAPIJWTResponseEncrypted(t *testing.T) {
	f := newExchangeFixture(t)
	c := dcapiClient(t, f, true)
	e, err := c.ReceiveDCAPIRequest(t.Context(), dcapiInvocation(t, "unsigned", dcapiClaims(t, f, "dc_api.jwt")))
	if err != nil {
		t.Fatal(err)
	}
	s := selectExchange(t, e, f.id)
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
	delivery, err := e.Send(t.Context())
	if err != nil || delivery.DCAPI == nil {
		t.Fatalf("delivery=%+v err=%v", delivery, err)
	}
	if !strings.Contains(string(dcapiResponse(t, f, delivery, "dc_api.jwt")), `"vp_token"`) || f.posts.Load() != 0 {
		t.Fatal("encrypted response lost token or made a POST")
	}
}

func TestDCAPIOriginFromInvocationOnly(t *testing.T) {
	f := newExchangeFixture(t)
	c := dcapiClient(t, f, true)
	claims := dcapiClaims(t, f, "dc_api")
	claims["origin"], claims["expected_origins"] = "https://attacker.example", []string{"https://attacker.example"}
	invocation := dcapiInvocation(t, "unsigned", claims)
	invocation.Origin = ""
	if e, err := c.ReceiveDCAPIRequest(t.Context(), invocation); e != nil || !errors.Is(err, presentation.ErrMalformed) || f.repo.reads != 0 {
		t.Fatalf("request origin used: e=%v err=%v", e, err)
	}
	invocation.Origin = dcapiOrigin
	e, err := c.ReceiveDCAPIRequest(t.Context(), invocation)
	if err != nil {
		t.Fatal(err)
	}
	s, err := e.Session()
	if err != nil {
		t.Fatal(err)
	}
	if s.Request().Origin != dcapiOrigin || s.Request().Audience() != "origin:"+dcapiOrigin {
		t.Fatalf("origin=%s", s.Request().Origin)
	}
}

func TestDCAPIResume(t *testing.T) {
	for _, kind := range []string{"unsigned", "signed", "multisigned"} {
		t.Run(kind, func(t *testing.T) {
			f := newExchangeFixture(t)
			claims := dcapiClaims(t, f, "dc_api")
			invocation := dcapiInvocation(t, "unsigned", claims)
			c := dcapiClient(t, f, true)
			var roots *verifierRoots
			if kind != "unsigned" {
				a, r, input := attestationRequest(t, f, fixture.Now.Add(time.Hour))
				roots = r
				header, id := dcapiSigningFields(t, input)
				claims["expected_origins"] = []string{dcapiOrigin}
				c = dcapiClient(t, f, true, a)
				if kind == "signed" {
					invocation = signedDCAPI(t, f, claims, header, id)
				} else {
					header["client_id"] = id
					invocation = multisignedDCAPI(t, f.key, claims, header)
				}
			}
			e, err := c.ReceiveDCAPIRequest(t.Context(), invocation)
			if err != nil {
				t.Fatal(err)
			}
			s := selectExchange(t, e, f.id)
			if err := s.Approve(s.Snapshot().Version); err != nil {
				t.Fatal(err)
			}
			raw := checkpointBytes(t, e)
			reads := f.repo.reads
			restored, err := c.Restore(raw)
			if err != nil || f.repo.reads != reads {
				t.Fatalf("restore reads=%d err=%v", f.repo.reads-reads, err)
			}
			if _, err := restored.Session(); !errors.Is(err, presentation.ErrUnauthenticated) {
				t.Fatalf("restored session: %v", err)
			}
			if _, err := restored.Send(t.Context()); !errors.Is(err, presentation.ErrUnauthenticated) {
				t.Fatalf("restored send: %v", err)
			}
			if _, err := restored.Authenticate(t.Context()); err != nil {
				t.Fatal(err)
			}
			restoredSession, err := restored.Session()
			if err != nil {
				t.Fatal(err)
			}
			const wantAudience = "origin:" + dcapiOrigin
			if got := restoredSession.Request().Audience(); got != wantAudience || got != s.Request().Audience() {
				t.Fatalf("restored audience = %q, want %q", got, wantAudience)
			}
			delivery, err := restored.Send(t.Context())
			if err != nil || delivery.DCAPI == nil || f.posts.Load() != 0 {
				t.Fatalf("restored delivery=%+v err=%v", delivery, err)
			}
			if roots != nil {
				roots.roots = nil
				restored, err = c.Restore(raw)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := restored.Authenticate(t.Context()); !errors.Is(err, wallet.ErrConfig) {
					t.Fatalf("restored request did not re-authenticate roots: %v", err)
				}
			}
		})
	}
}

func TestDCAPIReceiveSingleClock(t *testing.T) {
	for _, row := range []struct {
		name                   string
		attestation, statement time.Duration
		accepted               bool
	}{
		{"both exp now-skew+1ns", time.Nanosecond, time.Nanosecond, true},
		{"attestation exp now-skew", 0, time.Nanosecond, false},
		{"entity statement exp now-skew", time.Nanosecond, 0, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newExchangeFixture(t)
			now := fixture.Now.Add(500 * time.Millisecond)
			a, _, ai := attestationRequest(t, f, now.Add(-time.Second+row.attestation))
			ah, aid := dcapiSigningFields(t, ai)
			ah["client_id"] = aid
			fed, fi := federationRequest(t, f, now.Add(-time.Second+row.statement))
			fh, fid := dcapiSigningFields(t, fi)
			fh["client_id"] = fid
			claims := dcapiClaims(t, f, "dc_api")
			claims["expected_origins"] = []string{dcapiOrigin}
			reads := 0
			c, err := oid4vp.New(dcapiWallet(t, f, false), oid4vp.Options{HTTPClient: f.http, Authenticators: []oid4vp.VerifierAuthenticator{a, fed}, ClockSkew: time.Second, Now: func() time.Time { reads++; return now.Add(time.Duration(reads-1) * time.Hour) }})
			if err != nil {
				t.Fatal(err)
			}
			e, err := c.ReceiveDCAPIRequest(t.Context(), multisignedDCAPI(t, f.key, claims, ah, fh))
			if row.accepted {
				if err != nil || e == nil {
					t.Fatalf("valid expiries refused: %v", err)
				}
				s, err := e.Session()
				if err != nil {
					t.Fatal(err)
				}
				if len(s.Request().Verifier.Authentications) != 2 {
					t.Fatalf("authentications=%+v", s.Request().Verifier.Authentications)
				}
			} else if e != nil || !errors.Is(err, presentation.ErrRefused) || f.repo.reads != 0 {
				t.Fatalf("expired exchange=%v reads=%d err=%v", e, f.repo.reads, err)
			}
			if reads != 1 || f.posts.Load() != 0 {
				t.Fatalf("clock reads=%d posts=%d", reads, f.posts.Load())
			}
		})
	}
}

func TestDCAPIErrorDelivery(t *testing.T) {
	for _, mode := range []string{"dc_api", "dc_api.jwt"} {
		for _, malformed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/malformed=%v", mode, malformed), func(t *testing.T) {
				f := newExchangeFixture(t)
				c := dcapiClient(t, f, true)
				claims := dcapiClaims(t, f, mode)
				if malformed {
					claims["nonce"] = ""
				}
				e, err := c.ReceiveDCAPIRequest(t.Context(), dcapiInvocation(t, "unsigned", claims))
				if malformed {
					if e == nil || !errors.Is(err, presentation.ErrMalformed) {
						t.Fatalf("no decline-only exchange: %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
				s, err := e.Session()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := s.Decline(presentation.DeclineReasonDenied); err != nil {
					t.Fatal(err)
				}
				delivery, err := e.Send(t.Context())
				if err != nil || delivery.DCAPI == nil || f.posts.Load() != 0 {
					t.Fatalf("delivery=%+v err=%v", delivery, err)
				}
				if string(delivery.DCAPI.Data) != `{"error":"access_denied"}` {
					t.Fatalf("error response=%s", delivery.DCAPI.Data)
				}
				if s.State() != presentation.StateClosed || s.Outcome() != presentation.OutcomeDeclined {
					t.Fatalf("decline: state=%v outcome=%v, want closed with declined outcome", s.State(), s.Outcome())
				}
				if repeat, err := e.Send(t.Context()); !errors.Is(err, presentation.ErrState) || repeat.DCAPI != nil {
					t.Fatalf("second send: delivery=%+v err=%v", repeat, err)
				}
			})
		}
	}
}

func TestDCAPIInputRefused(t *testing.T) {
	for _, row := range []struct {
		name, protocol, raw string
		want                error
	}{
		{"A.1/unknown protocol", "other", `{}`, errors.ErrUnsupported},
		{"A.2/null", "unsigned", `null`, presentation.ErrMalformed},
		{"A.2/array", "unsigned", `[]`, presentation.ErrMalformed},
		{"A.2/duplicate member", "unsigned", `{"nonce":"a","nonce":"b"}`, presentation.ErrMalformed},
		{"A.3.2.1/request missing", "signed", `{}`, presentation.ErrMalformed},
		{"A.3.2.2/no signatures", "multisigned", `{"request":{"payload":"e30","signatures":[]}}`, presentation.ErrMalformed},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newExchangeFixture(t)
			c := dcapiClient(t, f, true)
			invocation := oid4vp.DCAPIInvocation{Protocol: "openid4vp-v1-" + row.protocol, Data: json.RawMessage(row.raw), Origin: dcapiOrigin}
			if e, err := c.ReceiveDCAPIRequest(t.Context(), invocation); e != nil || !errors.Is(err, row.want) || f.repo.reads != 0 || f.posts.Load() != 0 {
				t.Fatalf("invalid input admitted: exchange=%v reads=%d err=%v", e, f.repo.reads, err)
			}
		})
	}
}

func TestDCAPIJWTMissingKeyError(t *testing.T) {
	f := newExchangeFixture(t)
	c := dcapiClient(t, f, true)
	claims := dcapiClaims(t, f, "dc_api.jwt")
	delete(claims, "client_metadata")
	e, err := c.ReceiveDCAPIRequest(t.Context(), dcapiInvocation(t, "unsigned", claims))
	if e == nil || !errors.Is(err, presentation.ErrMalformed) {
		t.Fatalf("missing key error: exchange=%v err=%v", e, err)
	}
	s, err := e.Session()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Select([]presentation.Selection{{QueryID: "identity", CredentialID: f.id}}, nil); !errors.Is(err, presentation.ErrState) {
		t.Fatalf("invalid encryption request accepts selection: %v", err)
	}
	if _, err := s.Decline(presentation.DeclineReasonInvalidRequest); err != nil {
		t.Fatal(err)
	}
	delivery, err := e.Send(t.Context())
	if err != nil || delivery.DCAPI == nil || string(delivery.DCAPI.Data) != `{"error":"invalid_request"}` || f.posts.Load() != 0 {
		t.Fatalf("error=%+v err=%v", delivery, err)
	}
}

func TestDCAPIX509SANDNS(t *testing.T) {
	for _, id := range []string{"registered-verifier.example", "wrong-name.example"} {
		t.Run("5.9.3/"+id, func(t *testing.T) {
			f := newExchangeFixture(t)
			rootKey := fixture.Key(t, jose.ES256)
			rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Verifier Root"}, NotBefore: fixture.Now.Add(-time.Hour), NotAfter: fixture.Now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
			rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
			if err != nil {
				t.Fatal(err)
			}
			root, err := x509.ParseCertificate(rootDER)
			if err != nil {
				t.Fatal(err)
			}
			leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: fixture.Now.Add(-time.Hour), NotAfter: fixture.Now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, DNSNames: []string{"registered-verifier.example"}}
			leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, f.key.Public(), rootKey)
			if err != nil {
				t.Fatal(err)
			}
			a, err := x509sandns.New(x509sandns.Options{Roots: &verifierRoots{roots: []trust.Root{{Certificate: rootDER}}}})
			if err != nil {
				t.Fatal(err)
			}
			c, err := oid4vp.New(dcapiWallet(t, f, false, presentation.PrefixX509Hash, presentation.PrefixX509SANDNS), oid4vp.Options{HTTPClient: f.http, Authenticators: []oid4vp.VerifierAuthenticator{a}, Now: func() time.Time { return fixture.Now }})
			if err != nil {
				t.Fatal(err)
			}
			claims := dcapiClaims(t, f, "dc_api")
			claims["expected_origins"] = []string{dcapiOrigin}
			header := map[string]any{"typ": "oauth-authz-req+jwt", "x5c": []string{base64.StdEncoding.EncodeToString(leafDER)}}
			e, err := c.ReceiveDCAPIRequest(t.Context(), signedDCAPI(t, f, claims, header, "x509_san_dns:"+id))
			if id == "wrong-name.example" {
				if e != nil || !errors.Is(err, presentation.ErrRefused) || f.repo.reads != 0 {
					t.Fatalf("wrong SAN accepted: exchange=%v err=%v", e, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("distinct platform Origin refused: %v", err)
			}
			s, err := e.Session()
			if err != nil {
				t.Fatal(err)
			}
			if len(s.Request().Verifier.Authentications) != 1 || s.Request().Origin != dcapiOrigin {
				t.Fatalf("authenticated request=%+v", s.Request())
			}
		})
	}
}

func TestDCAPIExpectedOriginBeforeAuthentication(t *testing.T) {
	f := newExchangeFixture(t)
	f.http.Transport = dcapiTransport{fixture: f}
	roots := &verifierRoots{roots: []trust.Root{{Federation: &trust.FederationAnchor{EntityID: "https://anchor.example", JWKS: keySet(t, f.key, "anchor")}}}}
	a, err := federation.New(federation.Options{Roots: roots, Client: f.http})
	if err != nil {
		t.Fatal(err)
	}
	c := dcapiClient(t, f, false, a)
	claims := dcapiClaims(t, f, "dc_api")
	claims["expected_origins"] = []string{"https://other.example"}
	input := signedDCAPI(t, f, claims, map[string]any{"typ": "oauth-authz-req+jwt", "kid": "request"}, "openid_federation:https://verifier.example")
	if e, err := c.ReceiveDCAPIRequest(t.Context(), input); e != nil || !errors.Is(err, presentation.ErrUnauthenticated) || f.posts.Load() != 0 || f.repo.reads != 0 {
		t.Fatalf("invalid origin reached authentication: e=%v fetches=%d err=%v", e, f.posts.Load(), err)
	}
}

func TestDCAPICheckpointInputRefused(t *testing.T) {
	for _, mixed := range []bool{true, false} {
		t.Run(fmt.Sprintf("mixed=%v", mixed), func(t *testing.T) {
			f := newExchangeFixture(t)
			c := dcapiClient(t, f, true)
			e, err := c.ReceiveDCAPIRequest(t.Context(), dcapiInvocation(t, "unsigned", dcapiClaims(t, f, "dc_api")))
			if err != nil {
				t.Fatal(err)
			}
			raw := editCheckpoint(t, checkpointBytes(t, e), func(fields map[string]any) {
				input := fixture.As[map[string]any](fields["request"])
				if mixed {
					input["invocation"] = "openid4vp://present"
				} else {
					delete(fixture.As[map[string]any](input["dcapi"]), "Origin")
				}
			})
			reads := f.repo.reads
			if _, err := c.Restore(raw); !errors.Is(err, presentation.ErrMalformed) || f.repo.reads != reads || f.posts.Load() != 0 {
				t.Fatalf("invalid checkpoint: err=%v reads=%d", err, f.repo.reads-reads)
			}
		})
	}
}

func TestDCAPITransactionData(t *testing.T) {
	valid := `{"type":"payment","credential_ids":["identity"]}`
	cause := errors.New("private validator diagnostic")
	for _, row := range []struct {
		name, entry string
		cause       error
		refused     bool
	}{
		{"valid", valid, nil, false},
		{"case variant", `{"TYPE":"payment","credential_ids":["identity"]}`, nil, true},
		{"unsupported algorithm", `{"type":"payment","credential_ids":["identity"],"transaction_data_hashes_alg":["sha-1"]}`, nil, true},
		{"validator error", valid, cause, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newExchangeFixture(t)
			client, err := oid4vp.New(newTransactionWallet(t, f), oid4vp.Options{
				HTTPClient:           f.http,
				TransactionDataTypes: []oid4vp.TransactionDataType{{Type: "payment", Validate: func(json.RawMessage) error { return row.cause }}},
			})
			if err != nil {
				t.Fatal(err)
			}
			claims := dcapiClaims(t, f, "dc_api")
			claims["dcql_query"] = json.RawMessage(`{"credentials":[{"id":"identity","format":"dc+sd-jwt"}]}`)
			claims["transaction_data"] = json.RawMessage(transactionArray(row.entry))
			e, err := client.ReceiveDCAPIRequest(t.Context(), dcapiInvocation(t, "unsigned", claims))
			if !row.refused {
				if err != nil {
					t.Fatal(err)
				}
				s, err := e.Session()
				if err != nil {
					t.Fatal(err)
				}
				entries := s.Request().TransactionData
				if len(entries) != 1 || !reflect.DeepEqual(entries[0].HashAlgorithms, []string{"sha-256"}) {
					t.Fatalf("transaction data=%+v", entries)
				}
				return
			}
			var refusal *oid4vp.AuthorizationError
			if e == nil || !errors.As(err, &refusal) || refusal.Code() != "invalid_transaction_data" || row.cause != nil && !errors.Is(err, row.cause) {
				t.Fatalf("exchange returned=%t err=%v", e != nil, err)
			}
			s, err := e.Session()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Decline(0); err != nil {
				t.Fatal(err)
			}
			delivery, err := e.Send(t.Context())
			if err != nil || delivery.DCAPI == nil || string(delivery.DCAPI.Data) != `{"error":"invalid_transaction_data"}` || f.posts.Load() != 0 {
				t.Fatalf("delivery=%+v err=%v posts=%d", delivery, err, f.posts.Load())
			}
		})
	}
}
