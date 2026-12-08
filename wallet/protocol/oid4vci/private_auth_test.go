package oid4vci

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
)

type privateStore struct {
	key.AllocatingStore
	sign       func(context.Context, string, key.Algorithm, []byte) ([]byte, error)
	deleted    []string
	deleteErr  error
	calls      int
	panicCalls bool
	algorithms []key.Algorithm
	generated  []key.Spec
}

func (s *privateStore) Algorithms(ctx context.Context) ([]key.Algorithm, error) {
	if s.panicCalls {
		panic("restore called Algorithms")
	}
	s.calls++
	if s.algorithms != nil {
		return s.algorithms, nil
	}
	return s.AllocatingStore.Algorithms(ctx)
}

func (s *privateStore) Generate(ctx context.Context, spec key.Spec) ([]key.Ref, error) {
	if s.panicCalls {
		panic("Restore called Generate")
	}
	s.generated = append(s.generated, spec)
	return s.AllocatingStore.Generate(ctx, spec)
}

func (s *privateStore) Sign(ctx context.Context, id string, alg key.Algorithm, msg []byte) ([]byte, error) {
	if s.panicCalls {
		panic("restore called Sign")
	}
	s.calls++
	if s.sign != nil {
		return s.sign(ctx, id, alg, msg)
	}
	return s.AllocatingStore.Sign(ctx, id, alg, msg)
}

func (s *privateStore) Allocate(ctx context.Context, id key.AllocationID, spec key.Spec) ([]key.Ref, error) {
	if s.panicCalls {
		panic("Restore called Allocate")
	}
	s.generated = append(s.generated, spec)
	return s.AllocatingStore.Allocate(ctx, id, spec)
}

// Release and Retire count the grant keys they remove as deleted.
func (s *privateStore) Release(ctx context.Context, id key.AllocationID) error {
	if !isGrantKeyAllocation(id) {
		return s.AllocatingStore.Release(ctx, id)
	}
	if s.panicCalls {
		panic("restore called Release")
	}
	s.calls++
	s.deleted = append(s.deleted, "allocation:"+string(id))
	if s.deleteErr != nil {
		return s.deleteErr
	}
	return s.AllocatingStore.Release(ctx, id)
}

func (s *privateStore) Retire(ctx context.Context, id key.AllocationID, keyID string) error {
	if !isGrantKeyAllocation(id) {
		return s.AllocatingStore.Retire(ctx, id, keyID)
	}
	if s.panicCalls {
		panic("restore called Retire")
	}
	s.calls++
	s.deleted = append(s.deleted, keyID)
	if s.deleteErr != nil {
		return s.deleteErr
	}
	return s.AllocatingStore.Retire(ctx, id, keyID)
}

func (s *privateStore) Delete(ctx context.Context, ids ...string) error {
	if s.panicCalls {
		panic("restore called Delete")
	}
	s.calls++
	s.deleted = append(s.deleted, ids...)
	if s.deleteErr != nil {
		return s.deleteErr
	}
	return s.AllocatingStore.Delete(ctx, ids...)
}

type privateFixture struct {
	*issuanceFixture
	config     PrivateKeyJWTConfig
	store      *privateStore
	assertions []string
	transport  http.RoundTripper
}

func newPrivateFixture(t *testing.T) *privateFixture {
	t.Helper()
	x := newIssuanceFixture(t)
	refs, err := x.keys.AllocatingStore.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Use: key.UseClientInstance, Count: 1})
	if err != nil {
		t.Fatal(err)
	}
	p := &privateFixture{issuanceFixture: x, store: &privateStore{AllocatingStore: x.keys.AllocatingStore}, config: PrivateKeyJWTConfig{AuthorizationServer: x.server.URL, Key: refs[0], KeyID: "registered-key", Audience: "https://registered.example/audience"}}
	x.authorization["token_endpoint_auth_methods_supported"] = []string{privateKeyJWTMethod}
	x.authorization["token_endpoint_auth_signing_alg_values_supported"] = []string{"ES256"}
	x.authorization["grant_types_supported"] = []string{preAuthorizedCode, authorizationCode, refreshToken}
	x.token["token_type"] = "DPoP"
	o := x.client.options
	o.Keys = p.store
	x.useGrantKeyStore(p.store)
	o.ClientID = "registered-client"
	o.PrivateKeyJWT = &p.config
	o.RequireClientAuthentication = true
	o.DPoP = DPoPPolicyRequired
	o.DPoPAlgorithm = key.AlgorithmES256
	p.client = p.newClient(t, o)
	base := p.client.options.HTTPClient.Transport
	p.transport = base
	p.client.options.HTTPClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Body == nil {
			return base.RoundTrip(r)
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		form, parseErr := url.ParseQuery(string(raw))
		if r.URL.Path == "/token" || r.URL.Path == "/par" {
			if parseErr != nil {
				return nil, parseErr
			}
			p.verifyAssertion(t, form)
		} else if form.Has("client_assertion") || bytes.Contains(raw, []byte("client_assertion")) || r.Header.Get("client_assertion") != "" {
			t.Error("assertion leaked to resource endpoint")
		}
		return base.RoundTrip(r)
	})
	return p
}

func (p *privateFixture) newClient(t *testing.T, o Options) *Client {
	t.Helper()
	c, err := NewWithIssuances(p.client.issuances, o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (p *privateFixture) verifyAssertion(t *testing.T, form url.Values) {
	t.Helper()
	if len(form["client_id"]) != 1 || form.Get("client_id") != "registered-client" || len(form["client_assertion_type"]) != 1 || form.Get("client_assertion_type") != clientAssertionType || len(form["client_assertion"]) != 1 {
		t.Fatal("private assertion form missing or duplicated")
	}
	compact := form.Get("client_assertion")
	for _, old := range p.assertions {
		if old == compact {
			t.Fatal("assertion reused across attempts")
		}
	}
	p.assertions = append(p.assertions, compact)
	m, err := jws.Parse(compact, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := p.client.options.PrivateKeyJWT.Key.Public.CryptoKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := m.Verify(pub)
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	if m.Header.KeyID != "registered-key" || m.Header.ExtraHeaders["typ"] != "JWT" || m.Header.JSONWebKey != nil || len(m.Header.ExtraHeaders) != 1 || len(claims) != 6 || claims["iss"] != "registered-client" || claims["sub"] != "registered-client" || claims["aud"] != p.client.options.PrivateKeyJWT.Audience || claims["iat"] != float64(fixture.Now.Unix()) || claims["exp"] != float64(fixture.Now.Unix()+60) || claims["jti"] == "" {
		t.Fatalf("assertion identity/header/lifetime violated")
	}
}

func (p *privateFixture) offered(t *testing.T) *Flow {
	t.Helper()
	f, err := p.receive()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func privateRoundtrip(t *testing.T, c *Client, f *Flow) *Flow {
	t.Helper()
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := c.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	again, err := restored.Checkpoint()
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatalf("checkpoint changed: %v", err)
	}
	return restored
}

func TestPrivateKeyJWTNonceResumeAndRefresh(t *testing.T) {
	p := newPrivateFixture(t)
	n := enableNotifications(p.issuanceFixture)
	p.tokenNonce = true
	p.token["refresh_token"] = "RT0"
	f := privateRoundtrip(t, p.client, p.offered(t))
	if err := f.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if len(p.assertions) != 2 || len(p.dpopClaims) != 2 || p.dpopClaims[0]["jti"] == p.dpopClaims[1]["jti"] {
		t.Fatal("nonce retry lacks distinct assertions/proofs")
	}
	if len(p.store.generated) != 1 || p.store.generated[0].Use != key.UseDPoP {
		t.Fatal("DPoP was not a fresh key with its own use")
	}
	authThumb, err := p.config.Key.Public.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	dpopThumb, err := f.dpop.Public.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	if authThumb == dpopThumb {
		t.Fatal("authentication key reused for DPoP")
	}
	f = privateRoundtrip(t, p.client, f)
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	for _, assertion := range p.assertions {
		if bytes.Contains(raw, []byte(assertion)) {
			t.Fatal("client assertion persisted in checkpoint")
		}
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	dataset := f.issuance.Dataset("dataset")
	before, ok, err := p.repo.LookupGrant(t.Context(), dataset)
	if err != nil || !ok {
		t.Fatal("grant not stored", err)
	}
	if before.KeyID != f.dpop.ID || before.KeyID == p.config.Key.ID {
		t.Fatal("wrong cleanup reference")
	}
	original, err := decodeRefreshGrant(before.Value)
	if err != nil || original.Registration == nil || original.Version != refreshGrantVersion ||
		original.Client == nil || *original.Client != (refreshClient{Method: privateKeyJWTMethod, ClientID: p.client.options.ClientID}) {
		t.Fatal("registration not stored", err)
	}
	p.token["refresh_token"] = "RT1"
	next, err := p.client.BeginRefresh(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	next = privateRoundtrip(t, p.client, next)
	if err := next.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	after, _, err := p.repo.LookupGrant(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := decodeRefreshGrant(after.Value)
	if err != nil || rotated.Token != "RT1" || !reflect.DeepEqual(original.Registration, rotated.Registration) || after.Version <= before.Version {
		t.Fatal("rotation lost binding", err)
	}
	if len(n.notices) != 2 {
		t.Fatal("private initial/refresh notifications not delivered")
	}
	if _, err := p.store.Sign(t.Context(), p.config.Key.ID, p.config.Key.Algorithm, []byte("still usable")); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateKeyJWTConfiguration(t *testing.T) {
	for _, name := range []string{"blank client", "spaced client", "blank kid", "spaced audience", "blank server", "bad server", "missing handle", "missing public", "wrong alg", "unsupported alg", "no store", "attester", "instance"} {
		t.Run(name, func(t *testing.T) {
			p := newPrivateFixture(t)
			o := p.client.options
			cfg := *o.PrivateKeyJWT
			o.PrivateKeyJWT = &cfg
			switch name {
			case "blank client":
				o.ClientID = ""
			case "spaced client":
				o.ClientID = " client"
			case "blank kid":
				cfg.KeyID = ""
			case "spaced audience":
				cfg.Audience = "aud "
			case "blank server":
				cfg.AuthorizationServer = ""
			case "bad server":
				cfg.AuthorizationServer = "https://example.com/#"
			case "missing handle":
				cfg.Key.ID = ""
			case "missing public":
				cfg.Key.Public = key.PublicKey{}
			case "wrong alg":
				cfg.Key.Algorithm = key.AlgorithmES384
			case "unsupported alg":
				cfg.Key.Algorithm = "HS256"
			case "no store":
				o.Keys = nil
			case "attester":
				o.WalletAttester = FixedWalletAttester{}
			case "instance":
				o.ClientInstanceKey = &cfg.Key
			}
			if _, err := NewWithIssuances(p.client.issuances, o); !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("New = %v", err)
			}
		})
	}
	p := newPrivateFixture(t)
	p.config.KeyID = "caller mutation"
	p.config.Key.ID = "caller mutation"
	p.config.Audience = "caller mutation"
	f := p.offered(t)
	if err := f.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateKeyJWTMetadataAndDPoPPin(t *testing.T) {
	for _, name := range []string{"missing methods", "empty methods", "none only", "missing signing", "empty signing", "wrong signing", "empty dpop", "null dpop", "wrong dpop", "absent unpinned", "absent nonES256", "advertised pinned", "advertised different pin", "AS binding", "empty grants", "contradictory grants", "default grants"} {
		t.Run(name, func(t *testing.T) {
			p := newPrivateFixture(t)
			switch name {
			case "AS binding":
				o := p.client.options
				cfg := *o.PrivateKeyJWT
				cfg.AuthorizationServer = "https://other.example"
				o.PrivateKeyJWT = &cfg
				p.client = p.newClient(t, o)
			case "empty grants":
				p.authorization["grant_types_supported"] = []string{}
			case "contradictory grants":
				p.authorization["grant_types_supported"] = []string{authorizationCode}
			case "default grants":
				delete(p.authorization, "grant_types_supported")
			case "missing methods":
				delete(p.authorization, "token_endpoint_auth_methods_supported")
			case "empty methods":
				p.authorization["token_endpoint_auth_methods_supported"] = []string{}
			case "none only":
				p.authorization["token_endpoint_auth_methods_supported"] = []string{"none"}
			case "missing signing":
				delete(p.authorization, "token_endpoint_auth_signing_alg_values_supported")
			case "empty signing":
				p.authorization["token_endpoint_auth_signing_alg_values_supported"] = []string{}
			case "wrong signing":
				p.authorization["token_endpoint_auth_signing_alg_values_supported"] = []string{"ES384"}
			case "null dpop":
				p.authorization["dpop_signing_alg_values_supported"] = nil
			case "empty dpop":
				p.authorization["dpop_signing_alg_values_supported"] = []string{}
			case "wrong dpop":
				p.authorization["dpop_signing_alg_values_supported"] = []string{"ES384"}
			case "absent unpinned":
				o := p.client.options
				o.DPoPAlgorithm = ""
				p.client = p.newClient(t, o)
			case "absent nonES256":
				o := p.client.options
				o.DPoPAlgorithm = key.AlgorithmES384
				p.client = p.newClient(t, o)
			case "advertised different pin":
				o := p.client.options
				o.DPoPAlgorithm = key.AlgorithmES384
				p.client = p.newClient(t, o)
				p.authorization["dpop_signing_alg_values_supported"] = []string{"ES384"}
			case "advertised pinned":
				p.authorization["dpop_signing_alg_values_supported"] = []string{"ES384", "ES256"}
			}
			f, err := p.receive()
			if err == nil {
				err = f.RequestToken(t.Context(), "")
			}
			if name == "advertised pinned" || name == "advertised different pin" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || len(p.tokenForms) != 0 {
				t.Fatalf("incompatible metadata transmitted: %v", err)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestPrivateKeyJWTBindingMismatchBeforeEffects(t *testing.T) {
	for _, field := range []string{"Method", "ClientID", "AuthorizationServer", "Audience", "KeyID", "Algorithm", "PublicKeyThumbprint", "missing", "null", "unknown"} {
		t.Run(field, func(t *testing.T) {
			p := newPrivateFixture(t)
			f := p.offered(t)
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			r := fixture.As[map[string]any](doc["Registration"])
			switch field {
			case "missing":
				delete(doc, "Registration")
			case "null":
				doc["Registration"] = nil
			case "unknown":
				r["Unknown"] = "x"
			case "PublicKeyThumbprint":
				r[field] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			case "Algorithm":
				r[field] = "ES384"
			case "AuthorizationServer":
				r[field] = "https://other.example"
			default:
				r[field] = "other"
			}
			changed, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			base := p.client.options.HTTPClient.Transport
			p.client.options.HTTPClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("forbidden HTTP") })
			p.store.panicCalls = true
			p.client.options.Now = func() time.Time { panic("restore called Now") }
			_, err = p.client.Restore(changed)
			if err == nil || calls != 0 {
				t.Fatal("changed tuple accepted or caused effects", err)
			}
			p.store.panicCalls = false
			p.client.options.HTTPClient.Transport = base
			if _, err := p.store.AllocatingStore.Sign(t.Context(), p.config.Key.ID, p.config.Key.Algorithm, []byte("retained")); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, field := range []string{"ClientID", "AuthorizationServer", "Audience", "KeyID", "Algorithm", "Public", "disabled"} {
		t.Run("config/"+field, func(t *testing.T) {
			p := newPrivateFixture(t)
			p.token["refresh_token"] = "RT0"
			f := p.authorized()
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			dataset := f.issuance.Dataset("dataset")
			before, _, err := p.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			o := p.client.options
			cfg := *o.PrivateKeyJWT
			o.PrivateKeyJWT = &cfg
			switch field {
			case "ClientID":
				o.ClientID = "other-client"
			case "AuthorizationServer":
				cfg.AuthorizationServer = "https://other.example"
			case "Audience":
				cfg.Audience = "other-audience"
			case "KeyID":
				cfg.KeyID = "other-kid"
			case "Algorithm", "Public":
				alg := key.AlgorithmES256
				if field == "Algorithm" {
					alg = key.AlgorithmES384
				}
				refs, err := p.store.AllocatingStore.Generate(t.Context(), key.Spec{Algorithm: alg, Use: key.UseClientInstance, Count: 1})
				if err != nil {
					t.Fatal(err)
				}
				cfg.Key = refs[0]
			case "disabled":
				o.PrivateKeyJWT = nil
				o.RequireClientAuthentication = false
			}
			c := p.newClient(t, o)
			count := 0
			c.options.HTTPClient = &http.Client{Timeout: time.Second, Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { count++; return nil, errors.New("forbidden") })}
			if _, err := c.Restore(raw); !errors.Is(err, wallet.ErrConfig) {
				t.Fatal("Restore did not reject config", err)
			}
			calls := p.store.calls
			if _, err := c.BeginRefresh(t.Context(), dataset); !errors.Is(err, wallet.ErrConfig) || count != 0 || p.store.calls != calls {
				t.Fatal("Refresh mismatch had effects", err)
			}
			after, _, err := p.repo.LookupGrant(t.Context(), dataset)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("mismatch changed grant", err)
			}
			if _, err := p.store.AllocatingStore.Sign(t.Context(), p.config.Key.ID, p.config.Key.Algorithm, []byte("retained")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPrivateKeyJWTKeyRelocationAndSubstitution(t *testing.T) {
	for _, relocated := range []bool{true, false} {
		t.Run(fmt.Sprint(relocated), func(t *testing.T) {
			p := newPrivateFixture(t)
			f := p.offered(t)
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			o := p.client.options
			cfg := *o.PrivateKeyJWT
			o.PrivateKeyJWT = &cfg
			oldID := cfg.Key.ID
			other, err := p.store.AllocatingStore.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseClientInstance})
			if err != nil {
				t.Fatal(err)
			}
			if relocated {
				cfg.Key.ID = "relocated-handle"
			}
			p.store.sign = func(ctx context.Context, id string, alg key.Algorithm, msg []byte) ([]byte, error) {
				if id == cfg.Key.ID {
					if relocated {
						id = oldID
					} else {
						id = other[0].ID
					}
				}
				return p.store.AllocatingStore.Sign(ctx, id, alg, msg)
			}
			p.client = p.newClient(t, o)
			requests := 0
			if !relocated {
				p.client.options.HTTPClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
					requests++
					if r.Body != nil && r.URL.Path == "/token" {
						body, err := io.ReadAll(r.Body)
						if err != nil {
							return nil, err
						}
						r.Body = io.NopCloser(bytes.NewReader(body))
						form, err := url.ParseQuery(string(body))
						if err != nil {
							return nil, err
						}
						message, err := jws.Parse(form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
						if err != nil {
							return nil, err
						}
						accepted := false
						for _, ref := range []key.Ref{p.config.Key, other[0]} {
							public, err := ref.Public.CryptoKey()
							if err != nil {
								return nil, err
							}
							if _, err := message.Verify(public); err == nil {
								accepted = true
							}
						}
						if !accepted {
							return nil, errors.New("fixture registration refused signature")
						}
					}
					return p.transport.RoundTrip(r)
				})
			}
			p.store.panicCalls = true
			pure := p.client.options.Now
			p.client.options.Now = func() time.Time { panic("Restore called Now") }
			restored, err := p.client.Restore(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restored.Checkpoint(); err != nil {
				t.Fatal(err)
			}
			p.store.panicCalls = false
			p.client.options.Now = pure
			err = restored.RequestToken(t.Context(), "")
			if relocated {
				if err != nil || len(p.tokenForms) != 1 {
					t.Fatal("same-public relocation failed", err)
				}
				return
			}
			if !errors.Is(err, signatureCause(p.config.Key)) || requests != 0 || restored.stage != offered {
				t.Fatalf("substituted signer: error=%v requests=%d stage=%v", err, requests, restored.stage)
			}
			p.store.sign = nil
			if err := restored.RequestToken(t.Context(), ""); err != nil || len(p.tokenForms) != 1 {
				t.Fatal("same-key retry failed", err)
			}
		})
	}
}

func TestPrivateKeyJWTSignerTimeAndUnknownOutcome(t *testing.T) {
	for _, name := range []string{"cancelled", "invalidated", "unsupported", "context", "algorithms", "zero time", "overflow time", "remote refusal", "lost response", "retry signer cancelled"} {
		t.Run(name, func(t *testing.T) {
			p := newPrivateFixture(t)
			f := p.offered(t)
			want := error(nil)
			switch name {
			case "cancelled":
				want = key.ErrCancelled
			case "invalidated":
				want = key.ErrInvalidated
			case "unsupported":
				want = key.ErrUnsupported
			case "context":
				want = context.Canceled
			case "algorithms":
				want = key.ErrUnsupported
				p.store.algorithms = []key.Algorithm{key.AlgorithmES384}
			case "zero time":
				want = ErrMalformed
				p.client.options.Now = func() time.Time { return time.Unix(0, 0) }
			case "overflow time":
				want = ErrMalformed
				p.client.options.Now = func() time.Time { return time.Unix(math.MaxInt64-10, 0) }
			case "remote refusal":
				want = ErrRefused
				p.tokenRefusal = "invalid_client"
			case "lost response":
				want = wallet.ErrUnavailable
				p.tokenDrop = true
			case "retry signer cancelled":
				want = key.ErrCancelled
				p.tokenNonce = true
			}
			if name == "cancelled" || name == "invalidated" || name == "unsupported" || name == "retry signer cancelled" {
				p.store.sign = func(ctx context.Context, id string, alg key.Algorithm, msg []byte) ([]byte, error) {
					if id == p.config.Key.ID && (name != "retry signer cancelled" || len(p.tokenForms) == 1) {
						return nil, want
					}
					return p.store.AllocatingStore.Sign(ctx, id, alg, msg)
				}
			}
			ctx := t.Context()
			if name == "context" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err := f.RequestToken(ctx, "")
			if !errors.Is(err, want) {
				t.Fatalf("error=%v want=%v", err, want)
			}
			if name == "lost response" || name == "retry signer cancelled" {
				if f.stage != outcomeUnknown {
					t.Fatal("possible transmission became reusable")
				}
				f = privateRoundtrip(t, p.client, f)
				if err := f.RequestToken(t.Context(), ""); !errors.Is(err, ErrState) {
					t.Fatal("unknown code resent", err)
				}
			} else if name != "remote refusal" && len(p.tokenForms) != 0 {
				t.Fatal("local failure transmitted")
			}
			if slices.Contains(p.store.deleted, p.config.Key.ID) {
				t.Fatal("refusal deleted authentication key")
			}
			if _, err := p.store.AllocatingStore.Sign(t.Context(), p.config.Key.ID, p.config.Key.Algorithm, []byte("retained")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPrivateKeyJWTRefreshPendingAndTerminalRecovery(t *testing.T) {
	for _, name := range []string{"pending CAS", "lost CAS reply", "malformed response", "expired response", "lost terminal reply", "narrowed response", "omitted details"} {
		t.Run(name, func(t *testing.T) {
			p := newPrivateFixture(t)
			p.token["refresh_token"] = "RT0"
			p.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a", "b"}}}
			f := p.authorized()
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			dataset := f.issuance.Dataset("b")
			original, _, err := p.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			opts := p.walletOptions
			fault := &refreshWriteFault{Repository: p.repo, fail: name == "pending CAS" || name == "lost CAS reply", commit: name == "lost CAS reply"}
			terminal := &terminalReplyRepository{Repository: fault, loseEnd: name == "lost terminal reply"}
			opts.Repository = terminal
			w, err := wallet.New(opts)
			if err != nil {
				t.Fatal(err)
			}
			replaceIssuances(p.client, w.Issuances())
			p.token["refresh_token"] = "RT1"
			if name == "narrowed response" {
				p.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a"}}}
			}
			if name == "omitted details" {
				delete(p.token, "authorization_details")
			}
			if name == "malformed response" {
				p.tokenBody = []byte(`{"refresh_token":"RT1","access_token":null}`)
			}
			if name == "expired response" {
				p.token["expires_in"] = 0
			}
			next, err := p.client.BeginRefresh(t.Context(), dataset)
			if name == "pending CAS" || name == "malformed response" || name == "narrowed response" {
				if err == nil || next == nil || next.pendingToken == nil {
					t.Fatal("received evidence lost", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			next = privateRoundtrip(t, p.client, next)
			calls := len(p.tokenForms)
			fault.fail = false
			err = next.RequestCredentials(t.Context())
			if name == "narrowed response" {
				if !errors.Is(err, ErrRefused) {
					t.Fatal(err)
				}
			} else if name == "malformed response" {
				if !errors.Is(err, ErrMalformed) {
					t.Fatal(err)
				}
			} else if name == "expired response" {
				if !errors.Is(err, ErrState) {
					t.Fatal(err)
				}
			} else {
				if name == "pending CAS" {
					if err != nil {
						t.Fatal(err)
					}
					err = next.RequestCredentials(t.Context())
				}
				if name == "lost terminal reply" {
					if !errors.Is(err, wallet.ErrUnavailable) {
						t.Fatal(err)
					}
					next = privateRoundtrip(t, p.client, next)
					err = next.RequestCredentials(t.Context())
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if len(p.tokenForms) != calls {
				t.Fatal("recovery resent refresh token")
			}
			after, _, err := p.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			binding, err := decodeRefreshGrant(after.Value)
			if err != nil {
				t.Fatal(err)
			}
			if binding.Registration == nil || *binding.Registration != *p.client.registration || !slices.Equal(after.Datasets, original.Datasets) {
				t.Fatal("recovery lost binding or shared authority")
			}
		})
	}
}

func TestPrivateKeyJWTNestedBindingAndLegacyRefusal(t *testing.T) {
	p := newPrivateFixture(t)
	p.token["refresh_token"] = "RT0"
	first := p.authorized()
	if err := first.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	dataset := first.issuance.Dataset("dataset")
	fault := &refreshWriteFault{Repository: p.repo, fail: true}
	opts := p.walletOptions
	opts.Repository = fault
	w, err := wallet.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	replaceIssuances(p.client, w.Issuances())
	p.token["refresh_token"] = "RT1"
	f, err := p.client.BeginRefresh(t.Context(), dataset)
	if !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	for _, location := range []string{"refresh", "original", "candidate", "captured metadata", "captured DPoP"} {
		t.Run(location, func(t *testing.T) {
			var saved checkpointV5
			if err := jsonv1.Unmarshal(raw, &saved); err != nil {
				t.Fatal(err)
			}
			switch location {
			case "refresh":
				saved.Refresh.Registration.KeyID = "changed"
			case "original", "candidate":
				value := saved.PendingToken.Original.Grant.Value
				if location == "candidate" {
					value = saved.PendingToken.Candidate.Value
				}
				grant, err := decodeRefreshGrant(value)
				if err != nil {
					t.Fatal(err)
				}
				grant.Registration.Audience = "changed"
				value, err = json.Marshal(grant, json.Deterministic(true))
				if err != nil {
					t.Fatal(err)
				}
				if location == "candidate" {
					saved.PendingToken.Candidate.Value = value
				} else {
					saved.PendingToken.Original.Grant.Value = value
				}
			case "captured metadata":
				saved.Authorization.AuthSigningAlgorithms = []string{"ES384"}
			case "captured DPoP":
				saved.DPoP.Algorithm = key.AlgorithmES384
			}
			changed, err := jsonv1.Marshal(saved)
			if err != nil {
				t.Fatal(err)
			}
			p.store.panicCalls = true
			_, err = p.client.Restore(changed)
			p.store.panicCalls = false
			if err == nil {
				t.Fatal("inconsistent nested binding accepted")
			}
		})
	}
	public := newIssuanceFixture(t)
	normal := public.authorized()
	legacy, err := normal.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{1, 2, 3, 4, 5} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(legacy, &doc); err != nil {
				t.Fatal(err)
			}
			doc["Version"] = version
			for _, name := range []string{"FlowID", "RequestedKeys", "LegacyKeys"} {
				delete(doc, name)
			}
			if version < 4 {
				delete(doc, "TerminalRecovery")
			}
			if version < 3 {
				for _, name := range []string{"RequestContext", "TokenExpiry", "GrantVersion", "PendingToken"} {
					delete(doc, name)
				}
				tok := fixture.As[map[string]any](doc["Token"])
				tok["expires_in"] = 0
				delete(tok, "scope")
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := public.client.Restore(raw); err != nil {
				t.Fatal("legacy nonprivate control failed", err)
			}
			if _, err := p.client.Restore(raw); !errors.Is(err, wallet.ErrConfig) {
				t.Fatal("unbound legacy adopted private mode", err)
			}
		})
	}
}

func TestPrivateKeyJWTAuthorizationPARAndEndpointAliases(t *testing.T) {
	p := newPrivateFixture(t)
	p.authorization["authorization_endpoint"] = p.server.URL + "/authorize"
	p.authorization["pushed_authorization_request_endpoint"] = p.server.URL + "/par"
	o := p.client.options
	o.RedirectURI = "wallet://callback/credential"
	p.client = p.newClient(t, o)
	parCalls := 0
	base := p.server.Config.Handler
	p.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/par" {
			base.ServeHTTP(w, r)
			return
		}
		parCalls++
		w.Header().Set("Content-Type", "application/json")
		if parCalls == 1 {
			w.Header().Set("DPoP-Nonce", "par-nonce")
			w.WriteHeader(400)
			p.write(w, map[string]any{"error": "use_dpop_nonce"})
			return
		}
		w.WriteHeader(201)
		p.write(w, map[string]any{"request_uri": "urn:example:par", "expires_in": 60})
	})
	f, err := p.client.BeginIssuance(t.Context(), IssuanceRequest{CredentialIssuer: p.server.URL, ConfigurationIDs: []string{"degree"}})
	if err != nil {
		t.Fatal(err)
	}
	location, err := f.BeginAuthorization(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(location, "client_assertion") || parCalls != 2 || len(p.assertions) != 2 {
		t.Fatal("PAR authentication or browser isolation failed")
	}
	f = privateRoundtrip(t, p.client, f)
	callback := "wallet://callback/credential?" + url.Values{"state": {f.authorizationState.State}, "iss": {p.server.URL}, "code": {"code"}}.Encode()
	if err := f.ReceiveAuthorizationResponse(t.Context(), callback); err != nil {
		t.Fatal(err)
	}
	if len(p.assertions) != 3 || p.tokenForms[0].Get("code_verifier") == "" || p.tokenForms[0].Get("grant_type") != authorizationCode {
		t.Fatal("code exchange lost authentication or PKCE")
	}
	// Resource requests may share either AS URL; intent alone controls client assertions.
	for _, purpose := range []requestPurpose{unauthenticatedRequest, resourceRequest} {
		for _, endpoint := range []string{f.authorization.TokenEndpoint, f.authorization.PAREndpoint} {
			c := p.newClient(t, p.client.options)
			hc := *c.options.HTTPClient
			c.options.HTTPClient = &hc
			hc.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					return nil, err
				}
				if bytes.Contains(body, []byte("client_assertion")) || r.Header.Get("OAuth-Client-Attestation") != "" {
					t.Error("assertion leaked through endpoint alias")
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
			})
			copy := *f
			copy.client = c
			if _, err := copy.post(t.Context(), endpoint, "application/json", []byte(`{"credential":"request"}`), purpose); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestPrivateKeyJWTDeferredAndCleanup(t *testing.T) {
	p := newPrivateFixture(t)
	d := &deferredFixture{issuanceFixture: p.issuanceFixture, now: fixture.Now}
	p.metadata["deferred_credential_endpoint"] = p.server.URL + "/deferred"
	p.server.Config.Handler = http.HandlerFunc(d.serve)
	p.client.options.Now = func() time.Time { return d.now }
	p.walletOptions.Now = p.client.options.Now
	w, err := wallet.New(p.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	replaceIssuances(p.client, w.Issuances())
	f := p.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	f = privateRoundtrip(t, p.client, f)
	p.store.sign = func(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
		if id == p.config.Key.ID {
			return nil, key.ErrInvalidated
		}
		return p.store.AllocatingStore.Sign(ctx, id, alg, message)
	}
	d.now = f.NextAttemptAt()
	if err := f.RequestDeferredCredential(t.Context()); err != nil || d.polls != 1 || p.stored() != 1 {
		t.Fatal("deferred resource incorrectly required auth signing key", err)
	}
	if len(p.assertions) != 1 {
		t.Fatal("deferred request generated client assertion")
	}
	p2 := newPrivateFixture(t)
	p2.tokenRefusal = "invalid_client"
	p2.store.deleteErr = wallet.ErrUnavailable
	f = p2.offered(t)
	if err := f.RequestToken(t.Context(), ""); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	if f.unusedDPoP == nil {
		t.Fatal("failed unused-key cleanup lost obligation")
	}
	f = privateRoundtrip(t, p2.client, f)
	before := len(p2.tokenForms)
	p2.store.deleteErr = nil
	if err := f.RequestCredentials(t.Context()); err != nil || len(p2.tokenForms) != before || f.unusedDPoP != nil {
		t.Fatal("cleanup-only retry sent token", err)
	}
	if slices.Contains(p2.store.deleted, p2.config.Key.ID) {
		t.Fatal("cleanup deleted authentication key")
	}
	if _, err := p2.store.AllocatingStore.Sign(t.Context(), p2.config.Key.ID, p2.config.Key.Algorithm, []byte("retained")); err != nil {
		t.Fatal(err)
	}
}

func FuzzPrivateKeyJWTCheckpoint(f *testing.F) {
	c := fuzzClient(f, func(r *http.Request) []byte {
		if strings.Contains(r.URL.Path, "openid-credential-issuer") {
			return []byte(fuzzIssuerMetadata)
		}
		return []byte(`{"issuer":"https://issuer.example","token_endpoint":"https://issuer.example/token","authorization_endpoint":"https://issuer.example/authorize","grant_types_supported":["authorization_code"],"token_endpoint_auth_methods_supported":["private_key_jwt"],"token_endpoint_auth_signing_alg_values_supported":["ES256"]}`)
	})
	store := &privateStore{AllocatingStore: &soft.Store{}}
	refs, err := store.AllocatingStore.Generate(f.Context(), key.Spec{Algorithm: key.AlgorithmES256, Use: key.UseClientInstance, Count: 1})
	if err != nil {
		f.Fatal(err)
	}
	o := c.options
	o.Keys = store
	o.ClientID = "fuzz-client"
	o.PrivateKeyJWT = &PrivateKeyJWTConfig{AuthorizationServer: "https://issuer.example", Audience: "exact-audience", KeyID: "registered-kid", Key: refs[0]}
	c, err = NewWithIssuances(c.issuances, o)
	if err != nil {
		f.Fatal(err)
	}
	flow, err := c.ReceiveOffer(f.Context(), "openid-credential-offer://?credential_offer="+url.QueryEscape(fuzzOffer))
	if err != nil {
		f.Fatal(err)
	}
	raw, err := flow.Checkpoint()
	if err != nil {
		f.Fatal(err)
	}
	store.panicCalls = true
	c.options.Now = func() time.Time { panic("Restore called Now") }
	c.options.HTTPClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { panic("Restore called HTTP") })
	f.Add(raw)
	f.Add([]byte(`{"Version":5,"Registration":null}`))
	f.Add([]byte(`{"Version":99}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		flow, err := c.Restore(raw)
		if err != nil {
			return
		}
		encoded, err := flow.Checkpoint()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Restore(encoded); err != nil {
			t.Fatal(err)
		}
	})
}

func TestPrivateKeyJWTNoRedirect(t *testing.T) {
	for _, code := range []int{307, 308} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			p := newPrivateFixture(t)
			leaks := 0
			target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaks++ }))
			defer target.Close()
			base := p.server.Config.Handler
			p.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					http.Redirect(w, r, target.URL, code)
					return
				}
				base.ServeHTTP(w, r)
			})
			f := p.offered(t)
			if err := f.RequestToken(t.Context(), ""); err == nil || leaks != 0 {
				t.Fatal("private token request followed redirect", err)
			}
		})
	}
}

func TestPrivateKeyJWTRefreshSchema(t *testing.T) {
	p := newPrivateFixture(t)
	p.token["refresh_token"] = "RT0"
	f := p.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	dataset := f.issuance.Dataset("dataset")
	for _, name := range []string{"Version", "RequestContext", "Targets", "Token", "AuthorizationServer", "Registration", "Client", "missing client ID", "wrong client method", "unknown", "future", "duplicate", "server mismatch"} {
		t.Run(name, func(t *testing.T) {
			stored, ok, err := p.repo.LookupGrant(t.Context(), dataset)
			if err != nil || !ok {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(stored.Value, &doc); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "unknown":
				doc["unknown"] = true
			case "future":
				doc["Version"] = 99
			case "server mismatch":
				doc["AuthorizationServer"] = "https://other.example"
			case "missing client ID":
				doc["Client"] = map[string]any{"Method": privateKeyJWTMethod}
			case "wrong client method":
				doc["Client"] = map[string]any{"Method": "none", "ClientID": p.client.options.ClientID}
			case "duplicate":
			default:
				doc[name] = nil
			}
			changed, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if name == "duplicate" {
				changed = append([]byte(`{"Version":2,`), changed[1:]...)
			}
			if _, err := p.repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: stored.ID, Expect: stored.Version, ExpectDatasets: stored.Datasets, Value: changed}); err != nil {
				t.Fatal(err)
			}
			calls := len(p.tokenForms)
			c := p.newClient(t, p.client.options)
			hc := *c.options.HTTPClient
			c.options.HTTPClient = &hc
			networkCalls := 0
			hc.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
				networkCalls++
				return nil, errors.New("invalid state attempted HTTP")
			})
			if _, err := c.BeginRefresh(t.Context(), dataset); err == nil || len(p.tokenForms) != calls || networkCalls != 0 {
				t.Fatal("invalid refresh schema accepted or transmitted", err)
			}
			current, _, err := p.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(current.Value, changed) {
				t.Fatal("refusal rewrote malformed evidence")
			}
			if _, err := p.repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: current.ID, Expect: current.Version, ExpectDatasets: current.Datasets, Value: stored.Value}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLegacyV4ReceivedRefreshCandidate(t *testing.T) {
	x := newIssuanceFixture(t)
	_, dataset := refreshDataset(t, x)
	original, _, err := x.repo.LookupGrant(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := decodeRefreshGrant(original.Value)
	if err != nil {
		t.Fatal(err)
	}
	grant.Version = 1
	value, err := json.Marshal(grant, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: original.ID, Expect: original.Version, ExpectDatasets: original.Datasets, Value: value}); err != nil {
		t.Fatal(err)
	}
	fault := &refreshWriteFault{Repository: x.repo, fail: true}
	o := x.walletOptions
	o.Repository = fault
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	replaceIssuances(x.client, w.Issuances())
	x.token["refresh_token"] = "legacy-received-rotation"
	f, err := x.client.BeginRefresh(t.Context(), dataset)
	if !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatal(err)
	}
	candidate, err := decodeRefreshGrant(f.pendingToken.Candidate.Value)
	if err != nil {
		t.Fatal(err)
	}
	candidate.Version = 1
	f.pendingToken.Candidate.Value, err = json.Marshal(candidate, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["Version"] = 4
	for _, name := range []string{"FlowID", "RequestedKeys", "LegacyKeys"} {
		delete(doc, name)
	}
	raw, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	retainedCandidate := bytes.Clone(f.pendingToken.Candidate.Value)
	retainedOriginal := bytes.Clone(f.pendingToken.Original.Grant.Value)
	f, err = x.client.Restore(raw)
	if err != nil {
		t.Fatal("legacy v4 candidate rejected", err)
	}
	again, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	f, err = x.client.Restore(again)
	if err != nil || !bytes.Equal(f.pendingToken.Candidate.Value, retainedCandidate) || !bytes.Equal(f.pendingToken.Original.Grant.Value, retainedOriginal) {
		t.Fatal("legacy checkpoint rewrote retained candidate or original", err)
	}
	calls := len(x.tokenForms)
	fault.fail = false
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	after, _, err := x.repo.LookupGrant(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := decodeRefreshGrant(after.Value)
	if err != nil || rotated.Token != "legacy-received-rotation" || len(x.tokenForms) != calls || !bytes.Equal(after.Value, retainedCandidate) {
		t.Fatal("legacy recovery lost received refresh or replayed token", err)
	}
	x.token["refresh_token"] = "fresh-rotation"
	next, err := x.client.BeginRefresh(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	if err := next.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	current, exists, err := x.repo.LookupGrant(t.Context(), dataset)
	if err != nil || !exists {
		t.Fatalf("lookup upgraded grant: %v", err)
	}
	upgraded, err := decodeRefreshGrant(current.Value)
	if err != nil || upgraded.Version != refreshGrantVersion || upgraded.Client == nil ||
		*upgraded.Client != (refreshClient{Method: "none", ClientID: x.client.options.ClientID}) {
		t.Fatalf("fresh refresh did not bind the legacy grant: %v", err)
	}
}

func TestPrivateKeyJWTUnusedChallengeEndpointAlias(t *testing.T) {
	p := newPrivateFixture(t)
	p.authorization["challenge_endpoint"] = p.server.URL + "/token"
	f := p.offered(t)
	if err := f.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if len(p.dpopClaims) != 1 {
		t.Fatal("private token omitted required DPoP because an unused attestation challenge endpoint aliases token")
	}
}

func TestUnpinnedPublicDPoPAdvertisementNull(t *testing.T) {
	for _, absent := range []bool{true, false} {
		t.Run(fmt.Sprint(absent), func(t *testing.T) {
			x := newIssuanceFixture(t)
			if !absent {
				x.authorization["dpop_signing_alg_values_supported"] = nil
			}
			_, err := x.receive()
			if absent && err != nil || !absent && !errors.Is(err, ErrMalformed) {
				t.Fatalf("explicit null/absence boundary: %v", err)
			}
		})
	}
}

func TestPrivateKeyJWTNonceKeepsDPoP(t *testing.T) {
	p := newPrivateFixture(t)
	p.authorization["challenge_endpoint"] = p.server.URL + "/nonce"
	nonces := 0
	interceptAttestationRequests(p.issuanceFixture, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/nonce" {
			nonces++
			if r.Header.Get("DPoP") == "" {
				t.Fatal("nonce request lost its DPoP proof")
			}
			p.verifyDPoP(r, false)
		}
		return false
	})
	f := p.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if nonces != 1 {
		t.Fatal("nonce request not reached")
	}
}
