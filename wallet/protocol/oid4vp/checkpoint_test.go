package oid4vp_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

func checkpointBytes(t *testing.T, e *oid4vp.Exchange) []byte {
	t.Helper()
	raw, err := e.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCheckpointNumericDisclosure(t *testing.T) {
	f := newExchangeFixture(t)
	path := credential.ClaimPath{"people", 0, "name"}
	fields := credential.ParsedCredential{Format: "test", KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}}, Claims: credential.Claims{"people": []any{map[string]any{"name": "Ada"}}}, Disclosure: credential.Disclosure{Selectable: true, Items: []credential.DisclosableClaim{{Path: path}}}}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := f.format.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	policy := credential.Policy{Formats: []string{"test"}, SigningAlgorithms: []string{"ES256"}, Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}}}
	c, err := credential.Accept(parsed, credential.Verification{RawDigest: parsed.Digest(), Issuer: credential.IssuerID{Kind: credential.IssuerKindURL, Value: "https://issuer.example"}, KeyResolution: credential.KeyResolutionX5C, Algorithm: "ES256", At: fixture.Now}, nil, policy, credential.Expectation{Dataset: "numeric"}, fixture.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.repo.Add(t.Context(), []credential.Record{c.Record()}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	v := f.values(t, "direct_post")
	v.Set("dcql_query", `{"credentials":[{"id":"identity","format":"test","require_cryptographic_holder_binding":false,"claims":[{"path":["people",0,"name"]}]}]}`)
	e := receiveExchange(t, f, v)
	s, err := e.Session()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Select([]presentation.Selection{{QueryID: "identity", CredentialID: c.ID(), Disclose: []credential.ClaimPath{path}}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
	restored, err := f.client.Restore(checkpointBytes(t, e))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); err != nil {
		t.Fatalf("numeric disclosure lost across checkpoint: %v", err)
	}
	if _, err := restored.Send(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func editCheckpoint(t *testing.T, raw []byte, edit func(map[string]any)) []byte {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	edit(fields)
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func approvedExchange(t *testing.T, f *exchangeFixture) *oid4vp.Exchange {
	t.Helper()
	e := receiveExchange(t, f, f.values(t, "direct_post"))
	s := selectExchange(t, e, f.id)
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestResumeReauthenticates(t *testing.T) {
	f := newExchangeFixture(t)
	a, roots, input := attestationRequest(t, f, fixture.Now.Add(time.Hour))
	client, err := oid4vp.New(f.wallet, f.http, oid4vp.Options{Authenticators: []oid4vp.VerifierAuthenticator{a}, Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	e, err := client.ReceiveRequest(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	s := selectExchange(t, e, f.id)
	if err := s.Approve(s.Snapshot().Version); err != nil {
		t.Fatal(err)
	}
	raw := checkpointBytes(t, e)
	reads := f.repo.reads
	restored, err := client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if f.repo.reads != reads || f.posts.Load() != 0 {
		t.Fatal("Restore performed I/O")
	}
	if _, err := restored.Session(); !errors.Is(err, presentation.ErrUnauthenticated) {
		t.Fatalf("unverified session: %v", err)
	}
	if _, err := restored.Send(t.Context()); !errors.Is(err, presentation.ErrUnauthenticated) {
		t.Fatalf("unverified send: %v", err)
	}
	trusted := roots.roots
	roots.roots = nil
	reads = f.repo.reads
	if _, err := restored.Authenticate(t.Context()); err == nil {
		t.Fatal("revoked root was not re-authenticated")
	}
	if _, err := restored.Session(); !errors.Is(err, presentation.ErrUnauthenticated) {
		t.Fatalf("revoked identity exposed: %v", err)
	}
	if f.repo.reads != reads || f.posts.Load() != 0 {
		t.Fatal("failed authentication read credentials or sent a response")
	}
	roots.roots = trusted
	if _, err := restored.Authenticate(t.Context()); err != nil {
		t.Fatal(err)
	}
	restoredSession, err := restored.Session()
	if err != nil || restoredSession.ID() != s.ID() || restoredSession.State() != presentation.StateApproved {
		t.Fatalf("restored session=%v err=%v", restoredSession, err)
	}
}

func TestCheckpointRefusesTampering(t *testing.T) {
	f := newExchangeFixture(t)
	a, _, input := attestationRequest(t, f, fixture.Now.Add(time.Hour))
	client, err := oid4vp.New(f.wallet, f.http, oid4vp.Options{Authenticators: []oid4vp.VerifierAuthenticator{a}, Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	e, err := client.ReceiveRequest(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	raw := checkpointBytes(t, e)
	for _, name := range []string{"client_id", "signed nonce"} {
		t.Run(name, func(t *testing.T) {
			tampered := editCheckpoint(t, raw, func(fields map[string]any) {
				request := fixture.As[map[string]any](fields["request"])
				u, err := url.Parse(fixture.As[string](request["invocation"]))
				if err != nil {
					t.Fatal(err)
				}
				params := u.Query()
				if name == "client_id" {
					params.Set("client_id", "verifier_attestation:other.example")
				} else {
					params.Set("request", tamperRequestNonce(t, params.Get("request")))
				}
				u.RawQuery = params.Encode()
				request["invocation"] = u.String()
			})
			restored, err := client.Restore(tampered)
			if err != nil {
				t.Fatal(err)
			}
			reads := f.repo.reads
			if _, err := restored.Authenticate(t.Context()); err == nil {
				t.Fatal("tampered request authenticated")
			}
			if f.repo.reads != reads || f.posts.Load() != 0 {
				t.Fatal("tampered request caused effects")
			}
		})
	}
	for _, raw := range [][]byte{[]byte(`null`), []byte(`{"version":1,"version":1}`), editCheckpoint(t, raw, func(v map[string]any) {
		fixture.As[map[string]any](v["request"])["response_uri"] = "https://attacker.example"
	}), editCheckpoint(t, raw, func(v map[string]any) { v["version"] = 999 })} {
		if e, err := client.Restore(raw); err == nil || e != nil || !(errors.Is(err, credential.ErrSchema) || errors.Is(err, presentation.ErrMalformed)) {
			t.Fatalf("bad checkpoint accepted: %v %v", e, err)
		}
	}
}

func TestCheckpointRevalidatesHolderChoices(t *testing.T) {
	f := newExchangeFixture(t)
	e := approvedExchange(t, f)
	raw := checkpointBytes(t, e)
	legacy := editCheckpoint(t, raw, func(fields map[string]any) { delete(fields, "consent_digest") })
	old, err := f.client.Restore(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Authenticate(t.Context()); !errors.Is(err, presentation.ErrStale) {
		t.Fatalf("legacy approval restored: %v", err)
	}
	stale := editCheckpoint(t, raw, func(fields map[string]any) { fields["approved_version"] = 17 })
	restored, err := f.client.Restore(stale)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); !errors.Is(err, presentation.ErrStale) {
		t.Fatalf("stale approval restored: %v", err)
	}
	record, err := f.repo.Get(t.Context(), f.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.repo.Delete(t.Context(), f.id, record.AddedVersion); err != nil {
		t.Fatal(err)
	}
	restored, err = f.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); !errors.Is(err, presentation.ErrStale) {
		t.Fatalf("missing credential restored: %v", err)
	}
	if _, err := restored.Send(t.Context()); !errors.Is(err, presentation.ErrUnauthenticated) || f.posts.Load() != 0 {
		t.Fatalf("stale consent sent: %v", err)
	}
}

func TestCheckpointSnapshotGeneration(t *testing.T) {
	f := newExchangeFixture(t)
	e := receiveExchange(t, f, f.values(t, "direct_post"))
	s := selectExchange(t, e, f.id)
	selectExchange(t, e, f.id)
	oldVersion := s.Snapshot().Version
	restored, err := f.client.Restore(checkpointBytes(t, e))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); err != nil {
		t.Fatal(err)
	}
	restoredSession := selectExchange(t, restored, f.id)
	if err := restoredSession.Approve(oldVersion); !errors.Is(err, presentation.ErrStale) {
		t.Fatalf("old screen approved a new selection after restore: %v", err)
	}
}

func TestCheckpointWalletNonce(t *testing.T) {
	f := newExchangeFixture(t)
	a, _, input := attestationRequest(t, f, fixture.Now.Add(time.Hour))
	u, err := url.Parse(input)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(u.Query().Get("request"), ".")
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var header, claims map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	delete(header, "alg")
	var fetches atomic.Int32
	server, httpClient := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if r.Method != http.MethodPost || r.Form.Get("wallet_nonce") == "" {
			t.Error("missing request_uri POST nonce")
		}
		claims["wallet_nonce"] = r.Form.Get("wallet_nonce")
		w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
		if _, err := w.Write([]byte(signedJWT(t, f.key, jose.ES256, header, claims))); err != nil {
			t.Error(err)
		}
	}))
	httpClient.Timeout = time.Second
	client, err := oid4vp.New(f.wallet, httpClient, oid4vp.Options{Authenticators: []oid4vp.VerifierAuthenticator{a}, Now: func() time.Time { return fixture.Now }})
	if err != nil {
		t.Fatal(err)
	}
	e, err := client.ReceiveRequest(t.Context(), invocationURL(url.Values{"client_id": {"verifier_attestation:verifier.example"}, "request_uri": {server.URL}, "request_uri_method": {"post"}}))
	if err != nil {
		t.Fatal(err)
	}
	raw := checkpointBytes(t, e)
	restored, err := client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if fetches.Load() != 1 {
		t.Fatalf("checkpoint fetched a new request: %d", fetches.Load())
	}
	objectTampered := editCheckpoint(t, raw, func(fields map[string]any) {
		input := fixture.As[map[string]any](fields["request"])
		input["request_object"] = tamperRequestNonce(t, fixture.As[string](input["request_object"]))
	})
	altered, err := client.Restore(objectTampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := altered.Authenticate(t.Context()); err == nil {
		t.Fatal("tampered stored request object authenticated")
	}

	tampered := editCheckpoint(t, raw, func(fields map[string]any) { fixture.As[map[string]any](fields["request"])["wallet_nonce"] = "other" })
	restored, err = client.Restore(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); !errors.Is(err, presentation.ErrUnauthenticated) {
		t.Fatalf("changed wallet_nonce accepted: %v", err)
	}
}

func tamperRequestNonce(t *testing.T, compact string) string {
	t.Helper()
	parts := strings.Split(compact, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(payload), `"nonce":"nonce"`, `"nonce":"changed"`, 1)
	if changed == string(payload) {
		t.Fatal("fixture has no nonce to tamper")
	}
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(changed))
	return strings.Join(parts, ".")
}

func TestCheckpointGolden(t *testing.T) {
	f := newExchangeFixture(t)
	raw, err := os.ReadFile("testdata/checkpoint.json")
	if err != nil {
		t.Fatal(err)
	}
	restored, err := f.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Authenticate(t.Context()); err != nil {
		t.Fatal(err)
	}
	session, err := restored.Session()
	if err != nil {
		t.Fatal(err)
	}
	decision, err := session.Declined()
	if err != nil || decision.Reason != presentation.DeclineReasonDenied || session.ID() != "checkpoint-session" {
		t.Fatalf("restored decline = %+v, %v", decision, err)
	}
	if got := checkpointBytes(t, restored); !bytes.Equal(got, raw) {
		t.Fatalf("checkpoint golden changed:\ngot %s\nwant %s", got, raw)
	}
}
