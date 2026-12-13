package oid4vp_test

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/redirecturi"
)

func TestReceiveRefusesDisallowedVerifier(t *testing.T) {
	f := newExchangeFixture(t)
	w, err := wallet.New(wallet.Options{Repository: f.repo, Formats: []wallet.Format{f.format}, CredentialPolicy: credential.Policy{Formats: []string{"test"}, SigningAlgorithms: []string{"ES256"}}, PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}, Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	client, err := oid4vp.New(w, oid4vp.Options{HTTPClient: f.http, Authenticators: []oid4vp.VerifierAuthenticator{redirecturi.Authenticator{}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, missingNonce := range []bool{false, true} {
		v := f.values(t, "direct_post")
		if missingNonce {
			v.Del("nonce")
		}
		e, err := client.ReceiveRequest(t.Context(), invocationURL(v))
		if e != nil || !errors.Is(err, presentation.ErrPrefix) || f.repo.reads != 0 || f.posts.Load() != 0 {
			t.Fatalf("policy refusal: exchange=%v err=%v reads=%d posts=%d", e, err, f.repo.reads, f.posts.Load())
		}
	}
}

func TestReceiveRefusesUndeliverableResponse(t *testing.T) {
	for _, mode := range []string{"fragment", "direct_post.jwt"} {
		t.Run(mode, func(t *testing.T) {
			f := newExchangeFixture(t)
			v := f.values(t, mode)
			want := error(presentation.ErrMalformed)
			if mode == "fragment" {
				v.Del("response_uri")
				v.Set("redirect_uri", f.uri)
				want = errors.ErrUnsupported
			} else {
				v.Set("client_metadata", `{}`)
			}
			e, err := f.client.ReceiveRequest(t.Context(), invocationURL(v))
			if e != nil || !errors.Is(err, want) || f.repo.reads != 0 || f.format.calls != 0 || f.posts.Load() != 0 {
				t.Fatalf("undeliverable request: exchange=%v err=%v", e, err)
			}
		})
	}
}

func TestSendValidatesTransportBeforePresent(t *testing.T) {
	f := newExchangeFixture(t)
	e := approvedExchange(t, f)
	f.http.Timeout = 0
	_, err := e.Send(t.Context())
	record, readErr := f.repo.Get(t.Context(), f.id)
	if !errors.Is(err, wallet.ErrConfig) || readErr != nil || !record.LastPresentationPreparedAt.IsZero() || f.format.calls != 0 || f.posts.Load() != 0 {
		t.Fatalf("undeliverable send had effects: err=%v record=%+v calls=%d posts=%d", err, record, f.format.calls, f.posts.Load())
	}
}

func TestUndeliverableRequestKeepsCause(t *testing.T) {
	f := newExchangeFixture(t)
	v := f.values(t, "direct_post.jwt")
	v.Set("client_metadata", `"not metadata"`)
	e, err := f.client.ReceiveRequest(t.Context(), invocationURL(v))
	var cause *jsonv2.SemanticError
	if e != nil || !errors.As(err, &cause) || !errors.Is(err, presentation.ErrMalformed) {
		t.Fatalf("metadata cause lost: exchange=%v err=%v", e, err)
	}
}

func TestDeclinedCheckpointNeedsNoCredential(t *testing.T) {
	f := newExchangeFixture(t)
	e := approvedExchange(t, f)
	s, err := e.Session()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Decline(presentation.DeclineReasonDenied); err != nil {
		t.Fatal(err)
	}
	raw := checkpointBytes(t, e)
	record, err := f.repo.Get(t.Context(), f.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.repo.Delete(t.Context(), f.id, record.AddedVersion); err != nil {
		t.Fatal(err)
	}
	reads := f.repo.reads
	restored, err := f.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.repo.reads != reads {
		t.Fatal("decline restoration read credentials")
	}
	if _, err := restored.Send(t.Context()); err != nil {
		t.Fatal(err)
	}
	if form := <-f.forms; form.Get("error") != "access_denied" || f.format.calls != 0 {
		t.Fatalf("decline=%v", form)
	}
}

func TestDeliveryRedirectURI(t *testing.T) {
	for _, uri := range []string{"javascript:alert(1)", "/relative", "myapp://callback", "http://verifier.example/done", "https://verifier.example/done#code"} {
		t.Run(uri, func(t *testing.T) {
			f := newExchangeFixture(t)
			e := approvedExchange(t, f)
			raw, err := json.Marshal(map[string]string{"redirect_uri": uri})
			if err != nil {
				t.Fatal(err)
			}
			f.body.Store(string(raw))
			delivery, err := e.Send(t.Context())
			s, sessionErr := e.Session()
			if sessionErr != nil {
				t.Fatal(sessionErr)
			}
			if uri == "https://verifier.example/done#code" {
				if err != nil || delivery.RedirectURI != uri || s.Outcome() != presentation.OutcomeDelivered {
					t.Fatalf("valid redirect: %+v %v", delivery, err)
				}
			} else if !errors.Is(err, presentation.ErrMalformed) || delivery.RedirectURI != "" || s.Outcome() != presentation.OutcomeUnknown {
				t.Fatalf("unsafe redirect=%+v err=%v outcome=%d", delivery, err, s.Outcome())
			}
		})
	}
}

func TestMalformedResponseOutcome(t *testing.T) {
	for _, body := range []string{"", "ok", "null", "[]", "{", `{"redirect_uri":null}`} {
		t.Run(body, func(t *testing.T) {
			f := newExchangeFixture(t)
			e := approvedExchange(t, f)
			f.body.Store(body)
			_, err := e.Send(t.Context())
			s, sessionErr := e.Session()
			if sessionErr != nil {
				t.Fatal(sessionErr)
			}
			if !errors.Is(err, presentation.ErrMalformed) || s.Outcome() != presentation.OutcomeUnknown || f.posts.Load() != 1 {
				t.Fatalf("bad response: err=%v outcome=%d posts=%d", err, s.Outcome(), f.posts.Load())
			}
		})
	}
}

func TestResponseWithoutRedirect(t *testing.T) {
	for _, body := range []string{`{}`, `{"extension":true}`} {
		f := newExchangeFixture(t)
		e := approvedExchange(t, f)
		f.body.Store(body)
		delivery, err := e.Send(t.Context())
		s, sessionErr := e.Session()
		if err != nil || sessionErr != nil || delivery.RedirectURI != "" || s.Outcome() != presentation.OutcomeDelivered {
			t.Fatalf("valid response without redirect: %+v err=%v", delivery, err)
		}
	}
}

func TestStaleRestoreKeepsCause(t *testing.T) {
	f := newExchangeFixture(t)
	raw := checkpointBytes(t, approvedExchange(t, f))
	raw = editCheckpoint(t, raw, func(fields map[string]any) {
		input := fixture.As[map[string]any](fields["request"])
		u, err := url.Parse(fixture.As[string](input["invocation"]))
		if err != nil {
			t.Fatal(err)
		}
		params := u.Query()
		params.Del("nonce")
		u.RawQuery = params.Encode()
		input["invocation"] = u.String()
	})
	restored, err := f.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); !errors.Is(err, presentation.ErrStale) || !errors.Is(err, presentation.ErrMalformed) {
		t.Fatalf("stale restore cause lost: %v", err)
	}
}
