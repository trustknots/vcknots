package oid4vp_test

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/format"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/redirecturi"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

type countingRepository struct {
	wallet.Repository
	reads int
}

func (r *countingRepository) List(ctx context.Context) ([]credential.Record, error) {
	r.reads++
	return r.Repository.List(ctx)
}

func (r *countingRepository) Get(ctx context.Context, id credential.ID) (credential.Record, error) {
	r.reads++
	return r.Repository.Get(ctx, id)
}

func (r *countingRepository) LookupGrant(ctx context.Context, dataset credential.DatasetID) (wallet.Grant, bool, error) {
	r.reads++
	return r.Repository.LookupGrant(ctx, dataset)
}

type exchangeFormat struct {
	presentError error
	calls        int
}

func (*exchangeFormat) ID() string { return "test" }
func (*exchangeFormat) Parse(_ context.Context, raw []byte) (credential.ParsedCredential, error) {
	var fields credential.ParsedCredential
	if err := json.Unmarshal(raw, &fields); err != nil {
		return credential.ParsedCredential{}, err
	}
	return credential.NewParsedCredential(raw, fields)
}

func (*exchangeFormat) VerifyProof(context.Context, []byte, []credential.ResolvedKeys, credential.VerificationTime) (credential.ProofVerification, error) {
	return credential.ProofVerification{}, errors.New("unexpected credential verification")
}

func (f *exchangeFormat) CreatePresentation(_ context.Context, _ presentation.TokenInput, _ format.HolderSigner) (presentation.Presentation, error) {
	f.calls++
	return presentation.Presentation{Token: json.RawMessage(`"presentation"`)}, f.presentError
}

type exchangeFixture struct {
	client    *oid4vp.Client
	http      *http.Client
	wallet    *wallet.Wallet
	repo      *countingRepository
	format    *exchangeFormat
	id        credential.ID
	uri       string
	posts     atomic.Int32
	status    atomic.Int32
	body      atomic.Value
	mediaType atomic.Value
	forms     chan url.Values
	key       crypto.Signer
}

func newExchangeFixture(t *testing.T, authenticators ...oid4vp.VerifierAuthenticator) *exchangeFixture {
	t.Helper()
	f := &exchangeFixture{repo: &countingRepository{Repository: mem.New()}, format: &exchangeFormat{}, forms: make(chan url.Values, 8)}
	f.status.Store(http.StatusOK)
	f.body.Store(`{"redirect_uri":"https://verifier.example/done"}`)
	f.mediaType.Store("application/json")
	server, httpClient := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.posts.Add(1)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Error("response must be a form POST")
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		f.forms <- r.PostForm
		w.Header().Set("Content-Type", fixture.As[string](f.mediaType.Load()))
		w.WriteHeader(int(f.status.Load()))
		if _, err := w.Write([]byte(fixture.As[string](f.body.Load()))); err != nil {
			t.Error(err)
		}
	}))
	f.uri, f.http = server.URL+"/response", httpClient
	f.http.Timeout = time.Second
	policy := credential.Policy{Formats: []string{"test"}, SigningAlgorithms: []string{"ES256"}}
	var err error
	f.wallet, err = wallet.New(wallet.Options{
		Repository: f.repo, Formats: []wallet.Format{f.format}, CredentialPolicy: policy,
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{
			presentation.PrefixX509Hash, presentation.PrefixRedirectURI, presentation.PrefixX509SANDNS,
			presentation.PrefixDecentralizedIdentifier, presentation.PrefixVerifierAttestation, presentation.PrefixOpenIDFederation,
		}}, Now: func() time.Time { return fixture.Now },
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(credential.ParsedCredential{Format: "test", KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}}, Claims: credential.Claims{"name": "Ada"}})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := f.format.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	policy.Issuers = []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}}
	c, err := credential.Accept(parsed, credential.Verification{
		RawDigest: parsed.Digest(), Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example"},
		KeyResolution: credential.KeyResolutionX5C, Algorithm: "ES256", At: fixture.Now,
	}, nil, policy, credential.Expectation{Dataset: "dataset"}, fixture.Now)
	if err != nil {
		t.Fatal(err)
	}
	f.id = c.ID()
	if _, err := f.repo.Add(t.Context(), []credential.Record{c.Record()}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	if len(authenticators) == 0 {
		authenticators = []oid4vp.VerifierAuthenticator{redirecturi.Authenticator{}}
	}
	f.client, err = oid4vp.New(f.wallet, oid4vp.Options{HTTPClient: f.http, Authenticators: authenticators, Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	f.key = fixture.Key(t, jose.ES256)
	return f
}

func (f *exchangeFixture) values(t *testing.T, mode string) url.Values {
	t.Helper()
	v := url.Values{
		"client_id": {"redirect_uri:" + f.uri}, "response_uri": {f.uri},
		"response_type": {"vp_token"}, "response_mode": {mode}, "nonce": {"nonce"}, "state": {"state"},
		"dcql_query": {`{"credentials":[{"id":"identity","format":"test","require_cryptographic_holder_binding":false}]}`},
	}
	if mode == "direct_post.jwt" {
		metadata, err := json.Marshal(map[string]any{"jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: f.key.Public(), KeyID: "response", Algorithm: "ECDH-ES", Use: "enc",
		}}}})
		if err != nil {
			t.Fatal(err)
		}
		v.Set("client_metadata", string(metadata))
	}
	return v
}

func invocationURL(v url.Values) string { return "openid4vp://present?" + v.Encode() }

func receiveExchange(t *testing.T, f *exchangeFixture, v url.Values) *oid4vp.Exchange {
	t.Helper()
	e, err := f.client.ReceiveRequest(t.Context(), invocationURL(v))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func selectExchange(t *testing.T, e *oid4vp.Exchange, id credential.ID) *presentation.Session {
	t.Helper()
	s, err := e.Session()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Select([]presentation.Selection{{QueryID: "identity", CredentialID: id}}, nil); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDeliveryByResponseMode(t *testing.T) {
	testDCAPIDelivery(t)
	for _, mode := range []string{"direct_post", "direct_post.jwt"} {
		t.Run(mode, func(t *testing.T) {
			f := newExchangeFixture(t)
			e := receiveExchange(t, f, f.values(t, mode))
			s := selectExchange(t, e, f.id)
			if err := s.Approve(s.Snapshot().Version); err != nil {
				t.Fatal(err)
			}
			delivery, err := e.Send(t.Context())
			if err != nil || delivery.RedirectURI != "https://verifier.example/done" || delivery.DCAPI != nil || f.posts.Load() != 1 {
				t.Fatalf("delivery=%+v posts=%d err=%v", delivery, f.posts.Load(), err)
			}
			form := <-f.forms
			var response struct {
				VPToken map[string][]string `json:"vp_token"`
				State   string              `json:"state"`
			}
			if mode == "direct_post.jwt" {
				if len(form) != 1 {
					t.Fatalf("encrypted response leaks plaintext fields: %v", form)
				}
				message, err := jose.ParseEncryptedCompact(form.Get("response"), []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A128GCM})
				if err != nil {
					t.Fatal(err)
				}
				raw, err := message.Decrypt(f.key)
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(raw, &response); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := json.Unmarshal([]byte(form.Get("vp_token")), &response.VPToken); err != nil {
					t.Fatal(err)
				}
				response.State = form.Get("state")
			}
			if len(response.VPToken["identity"]) != 1 || response.VPToken["identity"][0] != "presentation" || response.State != "state" {
				t.Fatalf("response=%+v", response)
			}
			if s.State() != presentation.StateClosed || s.Outcome() != presentation.OutcomeDelivered {
				t.Fatalf("session=%d/%d", s.State(), s.Outcome())
			}
			record, err := f.repo.Get(t.Context(), f.id)
			if err != nil || !record.LastPresentationPreparedAt.Equal(fixture.Now) {
				t.Fatalf("presentation not recorded: %+v %v", record, err)
			}
		})
	}
}

type acceptingAuthenticator struct{ prefix presentation.Prefix }

func (a acceptingAuthenticator) Prefix() presentation.Prefix { return a.prefix }
func (a acceptingAuthenticator) Authenticate(_ context.Context, r oid4vp.SignedRequest, _ credential.VerificationTime) (presentation.Authentication, error) {
	return presentation.Authentication{Prefix: a.prefix, ClientID: r.ClientID}, nil
}

func (a acceptingAuthenticator) AuthenticateMetadata(ctx context.Context, r oid4vp.SignedRequest, o credential.VerificationTime) (presentation.Authentication, json.RawMessage, error) {
	auth, err := a.Authenticate(ctx, r, o)
	return auth, json.RawMessage(`{}`), err
}

func signedInvocation(t *testing.T, v url.Values, signer crypto.Signer, header map[string]any) string {
	t.Helper()
	claims := map[string]any{"aud": "https://self-issued.me/v2", "exp": fixture.Now.Add(time.Hour).Unix()}
	for name, values := range v {
		if name == "dcql_query" || name == "client_metadata" {
			claims[name] = json.RawMessage(values[0])
		} else {
			claims[name] = values[0]
		}
	}
	compact := signedJWT(t, signer, jose.ES256, header, claims)
	return invocationURL(url.Values{"client_id": {v.Get("client_id")}, "request": {compact}})
}

func TestReceiveRequestReadsOnlyAfterAuthentication(t *testing.T) {
	for _, row := range []struct {
		name     string
		change   func(url.Values)
		accepted bool
	}{
		{"accepted", func(url.Values) {}, true},
		{"default endpoint", func(v url.Values) { v.Del("response_uri") }, true},
		{"redirect mismatch", func(v url.Values) { v.Set("response_uri", "https://other.example/collect") }, false},
		{"encrypted redirect mismatch", func(v url.Values) {
			v.Set("response_uri", "https://other.example/collect")
			v.Set("response_mode", "direct_post.jwt")
		}, false},
		{"different path", func(v url.Values) { v.Set("response_uri", v.Get("response_uri")+"/other") }, false},
		{"mismatch with parameter error", func(v url.Values) { v.Set("response_uri", "https://other.example/collect"); v.Set("scope", "openid") }, false},
		{"unsigned x509_san_dns", func(v url.Values) { v.Set("client_id", "x509_san_dns:verifier.example") }, false},
		{"missing client_id", func(v url.Values) { v.Del("client_id") }, false},
		{"consumed scope", func(v url.Values) { v.Set("scope", "openid") }, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newExchangeFixture(t, redirecturi.Authenticator{}, acceptingAuthenticator{presentation.PrefixX509SANDNS})
			v := f.values(t, "direct_post")
			row.change(v)
			e, err := f.client.ReceiveRequest(t.Context(), invocationURL(v))
			if row.accepted {
				if err != nil || e == nil || f.repo.reads == 0 {
					t.Fatalf("accepted control: exchange=%v reads=%d err=%v", e, f.repo.reads, err)
				}
			} else if err == nil || f.repo.reads != 0 {
				t.Fatalf("refusal: exchange=%v reads=%d err=%v", e, f.repo.reads, err)
			}
			if f.posts.Load() != 0 {
				t.Fatalf("receive sent a response: %d", f.posts.Load())
			}
		})
	}
}

func TestAuthenticatedParameterErrors(t *testing.T) {
	for _, prefix := range []presentation.Prefix{
		presentation.PrefixRedirectURI, presentation.PrefixX509SANDNS, presentation.PrefixX509Hash,
		presentation.PrefixDecentralizedIdentifier, presentation.PrefixVerifierAttestation, presentation.PrefixOpenIDFederation,
	} {
		t.Run(string(prefix), func(t *testing.T) {
			auth := oid4vp.VerifierAuthenticator(acceptingAuthenticator{prefix})
			if prefix == presentation.PrefixRedirectURI {
				auth = redirecturi.Authenticator{}
			}
			f := newExchangeFixture(t, auth)
			v := f.values(t, "direct_post")
			v.Del("nonce")
			input := invocationURL(v)
			if prefix != presentation.PrefixRedirectURI {
				v.Set("client_id", string(prefix)+":verifier")
				input = signedInvocation(t, v, f.key, map[string]any{"typ": "oauth-authz-req+jwt"})
			}
			e, err := f.client.ReceiveRequest(t.Context(), input)
			var refusal *oid4vp.AuthorizationError
			if e == nil || !errors.As(err, &refusal) || refusal.Code() != "invalid_request" || !errors.Is(err, presentation.ErrRefused) || !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("authenticated parameter error: exchange=%v err=%v", e, err)
			}
			if f.repo.reads != 0 || f.posts.Load() != 0 {
				t.Fatalf("refused request caused effects: reads=%d posts=%d", f.repo.reads, f.posts.Load())
			}
			s, err := e.Session()
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Select(nil, nil); !errors.Is(err, presentation.ErrState) {
				t.Fatalf("malformed request allows Select: %v", err)
			}
			if _, err := s.View(); !errors.Is(err, presentation.ErrState) {
				t.Fatalf("malformed request allows View: %v", err)
			}
			if err := s.Approve(0); !errors.Is(err, presentation.ErrState) {
				t.Fatalf("malformed request allows Approve: %v", err)
			}
			if _, err := e.Send(t.Context()); !errors.Is(err, presentation.ErrState) || f.posts.Load() != 0 {
				t.Fatalf("error sent without host decline: %v posts=%d", err, f.posts.Load())
			}
			decision, err := s.Decline(0)
			if err != nil || decision.Reason != refusal.Reason {
				t.Fatalf("decline=%+v %v", decision, err)
			}
			if _, err := e.Send(t.Context()); err != nil {
				t.Fatal(err)
			}
			form := <-f.forms
			if len(form) != 2 || form.Get("error") != "invalid_request" || form.Has("error_description") || form.Has("vp_token") {
				t.Fatalf("error response=%v", form)
			}
		})
	}
}

func TestDeclineSendsOnlyHostCode(t *testing.T) {
	for _, row := range []struct {
		reason presentation.DeclineReason
		code   string
	}{
		{0, "access_denied"},
		{presentation.DeclineReasonDenied, "access_denied"},
		{presentation.DeclineReasonInvalidRequest, "invalid_request"},
		{presentation.DeclineReasonUnknownQuery, "invalid_scope"},
		{presentation.DeclineReasonUnsupportedResponse, "unsupported_response_type"},
	} {
		t.Run(row.code+fmt.Sprint(row.reason), func(t *testing.T) {
			f := newExchangeFixture(t)
			e := receiveExchange(t, f, f.values(t, "direct_post"))
			s, err := e.Session()
			if err != nil {
				t.Fatal(err)
			}
			decision, err := s.Decline(row.reason)
			if err != nil {
				t.Fatal(err)
			}
			if f.posts.Load() != 0 {
				t.Fatal("Decline sent before Send")
			}
			if _, err := e.Send(t.Context()); err != nil {
				t.Fatal(err)
			}
			form := <-f.forms
			want := row.reason
			if want == 0 {
				want = presentation.DeclineReasonDenied
			}
			if decision.Reason != want || form.Get("error") != row.code || form.Has("error_description") || form.Has("vp_token") {
				t.Fatalf("decision=%+v response=%v", decision, form)
			}
		})
	}
	f := newExchangeFixture(t)
	e := receiveExchange(t, f, f.values(t, "direct_post"))
	s, err := e.Session()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Decline(presentation.DeclineReason(255)); err == nil || s.State() != presentation.StateOpen || f.posts.Load() != 0 {
		t.Fatalf("invalid decline reason accepted: %v", err)
	}
}

func TestParameterErrorSuggestedCodes(t *testing.T) {
	for _, row := range []struct {
		parameter, value, code string
	}{
		{"scope", "openid", "invalid_scope"},
		{"response_type", "id_token", "unsupported_response_type"},
		{"dcql_query", `{"credentials":[{"id":"","format":"test"}]}`, "invalid_request"},
		{"client_metadata", `"not metadata"`, "invalid_request"},
	} {
		t.Run(row.parameter, func(t *testing.T) {
			f := newExchangeFixture(t)
			v := f.values(t, "direct_post")
			v.Set(row.parameter, row.value)
			e, err := f.client.ReceiveRequest(t.Context(), invocationURL(v))
			var refusal *oid4vp.AuthorizationError
			if e == nil || !errors.As(err, &refusal) || refusal.Code() != row.code || !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("parameter error: exchange=%v err=%v", e, err)
			}
			if f.posts.Load() != 0 || f.repo.reads != 0 {
				t.Fatal("malformed request caused effects")
			}
			s, err := e.Session()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Decline(refusal.Reason); err != nil {
				t.Fatal(err)
			}
			if _, err := e.Send(t.Context()); err != nil {
				t.Fatal(err)
			}
			form := <-f.forms
			if form.Get("error") != row.code || form.Has("error_description") {
				t.Fatalf("response=%v", form)
			}
		})
	}
}

func TestMalformedDCQLConstraintsRefusedBeforeMatching(t *testing.T) {
	for _, tc := range []struct {
		name     string
		query    string
		invalids []string
	}{
		{"credential_sets", `{"credentials":[{"id":"identity","format":"test","meta":{}}],"credential_sets":%s}`, []string{"null", "[]"}},
		{"claims", `{"credentials":[{"id":"identity","format":"test","meta":{},"claims":%s}]}`, []string{"null", "[]"}},
		{"claim_sets", `{"credentials":[{"id":"identity","format":"test","meta":{},"claims":[{"id":"name","path":["name"]}],"claim_sets":%s}]}`, []string{"null", "[]", "[null]"}},
		{"trusted_authorities", `{"credentials":[{"id":"identity","format":"test","meta":{},"trusted_authorities":%s}]}`, []string{"null", "[]"}},
		{"values", `{"credentials":[{"id":"identity","format":"test","meta":{},"claims":[{"path":["name"],"values":%s}]}]}`, []string{"null", "[]"}},
	} {
		for _, invalid := range tc.invalids {
			t.Run(tc.name+"/"+invalid, func(t *testing.T) {
				f := newExchangeFixture(t)
				query := fmt.Sprintf(tc.query, invalid)
				for _, channel := range []string{"redirect", "dcapi"} {
					var e *oid4vp.Exchange
					var err error
					switch channel {
					case "redirect":
						v := f.values(t, "direct_post")
						v.Set("dcql_query", query)
						e, err = f.client.ReceiveRequest(t.Context(), invocationURL(v))
					case "dcapi":
						claims := dcapiClaims(t, f, "dc_api")
						claims["dcql_query"] = json.RawMessage(query)
						e, err = dcapiClient(t, f, true).ReceiveDCAPIRequest(t.Context(), dcapiInvocation(t, "unsigned", claims))
					}
					var refusal *oid4vp.AuthorizationError
					if e == nil || !errors.As(err, &refusal) || refusal.Code() != "invalid_request" || !errors.Is(err, presentation.ErrMalformed) {
						t.Errorf("%s: expected an invalid_request exchange, got %v", channel, err)
						continue
					}
					s, err := e.Session()
					if err != nil || s.State() != presentation.StateRefused {
						t.Errorf("%s: want decline-only session, got %v", channel, err)
					}
				}
				if f.repo.reads != 0 || f.format.calls != 0 || f.posts.Load() != 0 {
					t.Fatal("malformed DCQL caused credential processing or delivery")
				}
			})
		}
	}
}

func TestUnauthenticatedParameterErrorHasNoTarget(t *testing.T) {
	f := newExchangeFixture(t)
	v := f.values(t, "direct_post")
	v.Set("response_uri", "https://user:password@verifier.example/response")
	v.Set("scope", "openid")
	e, err := f.client.ReceiveRequest(t.Context(), invocationURL(v))
	if e != nil || !errors.Is(err, presentation.ErrMalformed) || f.repo.reads != 0 || f.posts.Load() != 0 {
		t.Fatalf("unauthenticated parameter error exposes a target: exchange=%v err=%v reads=%d posts=%d", e, err, f.repo.reads, f.posts.Load())
	}
}

func TestEncryptedDecline(t *testing.T) {
	f := newExchangeFixture(t)
	e := receiveExchange(t, f, f.values(t, "direct_post.jwt"))
	s, err := e.Session()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Decline(0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Send(t.Context()); err != nil {
		t.Fatal(err)
	}
	form := <-f.forms
	if len(form) != 1 || !form.Has("response") {
		t.Fatalf("unencrypted decline: %v", form)
	}
	message, err := jose.ParseEncryptedCompact(form.Get("response"), []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A128GCM})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := message.Decrypt(f.key)
	if err != nil {
		t.Fatal(err)
	}
	var response map[string]any
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatal(err)
	}
	if len(response) != 2 || response["error"] != "access_denied" || response["state"] != "state" {
		t.Fatalf("encrypted response=%s", raw)
	}
}

func TestReceiveRequestSchemes(t *testing.T) {
	f := newExchangeFixture(t)
	for _, scheme := range []string{"openid4vp", "haip-vp", "https"} {
		input := strings.Replace(invocationURL(f.values(t, "direct_post")), "openid4vp:", scheme+":", 1)
		if _, err := f.client.ReceiveRequest(t.Context(), input); err != nil {
			t.Fatalf("%s: %v", scheme, err)
		}
	}
	if f.posts.Load() != 0 {
		t.Fatal("receive sent a response")
	}
}

type conflictingRepository struct {
	wallet.Repository
	cancel context.CancelFunc
	writes int
}

func (r *conflictingRepository) Put(_ context.Context, _ credential.Record, _ uint64) (uint64, error) {
	r.writes++
	if r.writes == 5 {
		r.cancel()
	}
	return 0, wallet.ErrConflict
}

func TestSendNothingUnrecorded(t *testing.T) {
	f := newExchangeFixture(t)
	e := receiveExchange(t, f, f.values(t, "direct_post"))
	s := selectExchange(t, e, f.id)
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := &conflictingRepository{Repository: f.repo.Repository, cancel: cancel}
	f.repo.Repository = r
	_, err := e.Send(ctx)
	if !errors.Is(err, wallet.ErrConflict) || !errors.Is(err, context.Canceled) || r.writes != 5 || f.posts.Load() != 0 {
		t.Fatalf("unrecorded delivery: err=%v writes=%d posts=%d", err, r.writes, f.posts.Load())
	}
}

type unavailableTransport struct{ cause error }

func (u unavailableTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, u.cause
}

func TestSendDeliveryFailures(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusInternalServerError, 0} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			f := newExchangeFixture(t)
			e := receiveExchange(t, f, f.values(t, "direct_post"))
			s := selectExchange(t, e, f.id)
			if err := s.Approve(s.Snapshot().Version); err != nil {
				t.Fatal(err)
			}
			cause := errors.New("transport disconnected")
			if status == 0 {
				f.http.Transport = unavailableTransport{cause}
			} else {
				f.status.Store(int32(status))
			}
			_, err := e.Send(t.Context())
			kind, outcome := presentation.ErrRefused, presentation.OutcomeUndelivered
			if status == 0 || status == http.StatusInternalServerError {
				kind = wallet.ErrUnavailable
			}
			if status == 0 {
				outcome = presentation.OutcomeUnknown
				if !errors.Is(err, cause) {
					t.Fatalf("transport cause lost: %v", err)
				}
			}
			if !errors.Is(err, kind) || s.State() != presentation.StateClosed || s.Outcome() != outcome {
				t.Fatalf("err=%v session=%d/%d", err, s.State(), s.Outcome())
			}
			posts := f.posts.Load()
			if _, err := e.Send(t.Context()); !errors.Is(err, presentation.ErrState) || f.posts.Load() != posts {
				t.Fatalf("ambiguous/rejected response sent again: err=%v", err)
			}
		})
	}
}

func signedJWT(t *testing.T, signer crypto.Signer, algorithm jose.SignatureAlgorithm, header map[string]any, claims any) string {
	t.Helper()
	options := &jose.SignerOptions{}
	for name, value := range header {
		options.WithHeader(jose.HeaderKey(name), value)
	}
	jwtSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: signer}, options)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	message, err := jwtSigner.Sign(raw)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := message.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}
