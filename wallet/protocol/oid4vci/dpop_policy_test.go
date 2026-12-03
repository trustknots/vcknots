package oid4vci

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/key"
)

func TestDPoPPolicyConfiguration(t *testing.T) {
	x := newIssuanceFixture(t)
	store := &privateStore{Store: x.keys, panicCalls: true}
	for _, o := range []Options{
		{Keys: store, DPoP: DPoPPolicy(255)},
		{Keys: store, DPoP: DPoPPolicyDisabled, DPoPAlgorithm: key.AlgorithmES256},
	} {
		if _, err := NewWithIssuances(x.client.issuances, x.client.http, o); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("invalid policy: %v", err)
		}
	}
}

func TestNewWithIssuancesRejectsTypedNilGrantKeyStore(t *testing.T) {
	x := newIssuanceFixture(t)
	var store *privateStore
	operations := grantKeyStoreOverride{IssuanceOperations: x.client.issuances, store: store}
	client, err := NewWithIssuances(operations, x.client.http, Options{})
	if client != nil || !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("typed nil grant key store: client %v, error %v", client, err)
	}
}

func TestDPoPPolicyTokenMatrix(t *testing.T) {
	for _, policy := range []DPoPPolicy{DPoPPolicyIfSupported, DPoPPolicyRequired, DPoPPolicyDisabled} {
		for _, advertised := range []string{"absent", "empty", "ES256", "ES384"} {
			for _, pin := range []key.Algorithm{"", key.AlgorithmES256} {
				if policy == DPoPPolicyDisabled && pin != "" {
					continue
				}
				t.Run(fmt.Sprintf("%d/%s/%s", policy, advertised, pin), func(t *testing.T) {
					x := newIssuanceFixture(t)
					store := &privateStore{Store: x.keys.Store, algorithms: []key.Algorithm{key.AlgorithmES256}}
					o := x.client.options
					x.useGrantKeyStore(store)
					o.DPoP = policy
					o.DPoPAlgorithm = pin
					var err error
					x.client, err = NewWithIssuances(x.client.issuances, x.client.http, o)
					if err != nil {
						t.Fatal(err)
					}
					switch advertised {
					case "empty":
						x.authorization["dpop_signing_alg_values_supported"] = []string{}
					case "ES256", "ES384":
						x.authorization["dpop_signing_alg_values_supported"] = []string{advertised}
					}
					supported := advertised == "ES256" || advertised == "absent" && pin == key.AlgorithmES256
					refused := policy != DPoPPolicyDisabled && (pin != "" && !supported || advertised == "ES384" || policy == DPoPPolicyRequired && !supported)
					bound := policy != DPoPPolicyDisabled && supported
					if bound {
						x.token["token_type"] = "DPoP"
					}
					f, err := x.receive()
					if err != nil {
						t.Fatal(err)
					}
					err = f.RequestToken(t.Context(), "")
					if refused {
						if err == nil || len(x.tokenForms) != 0 || len(store.generated) != 0 {
							t.Fatalf("capability refusal: %v requests=%d generates=%v", err, len(x.tokenForms), store.generated)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if len(x.dpopClaims) != boolInt(bound) || len(store.generated) != boolInt(bound) {
						t.Fatalf("binding differs: proofs=%d generated=%v", len(x.dpopClaims), store.generated)
					}
					if bound && store.generated[0].Use != key.UseDPoP {
						t.Fatal("wrong key purpose")
					}
					if policy == DPoPPolicyDisabled && store.calls != 0 {
						t.Fatalf("disabled token invoked key store %d times", store.calls)
					}
				})
			}
		}
	}
}

func TestDPoPDisabledRegisteredProofAndRefresh(t *testing.T) {
	p := newPrivateFixture(t)
	p.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	p.token["token_type"] = "Bearer"
	p.token["refresh_token"] = "original"
	o := p.client.options
	o.DPoP = DPoPPolicyDisabled
	o.DPoPAlgorithm = ""
	p.client = p.newClient(t, o)
	signed := map[string]int{}
	p.store.sign = func(ctx context.Context, id string, alg key.Algorithm, msg []byte) ([]byte, error) {
		signed[id]++
		return p.store.Store.Sign(ctx, id, alg, msg)
	}
	base := p.client.http.Transport
	p.client.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("DPoP") != "" {
			t.Error("disabled sent DPoP header")
		}
		return base.RoundTrip(r)
	})
	f := p.offered(t)
	if err := f.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	// Registered authentication checks its own algorithm before signing.
	if p.store.calls != 2 || len(p.store.generated) != 0 || signed[p.config.Key.ID] != 1 {
		t.Fatal("disabled token must only sign registered assertion", p.store.calls, p.store.generated, signed)
	}
	f = privateRoundtrip(t, p.client, f)
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(p.proofs) == 0 || len(p.keys.specs) == 0 {
		t.Fatal("holder proof was suppressed")
	}
	for _, spec := range append(p.store.generated, p.keys.specs...) {
		if spec.Use == key.UseDPoP {
			t.Fatal("disabled generated DPoP")
		}
	}
	dataset := f.issuance.Dataset("dataset")
	original, ok, err := p.repo.LookupGrant(t.Context(), dataset)
	if err != nil || !ok || original.KeyID != "" {
		t.Fatal("bearer grant not retained", err)
	}
	p.token["refresh_token"] = "rotated"
	before := len(p.store.generated)
	next, err := p.client.Refresh(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.store.generated) != before || len(p.assertions) != 2 || signed[p.config.Key.ID] != 2 {
		t.Fatal("refresh changed binding or registered authentication")
	}
	next = privateRoundtrip(t, p.client, next)
	if err := next.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(p.dpopClaims) != 0 || len(p.store.deleted) != 0 || len(signed) != 1 || len(p.proofs) < 2 {
		t.Fatal("protocol key store was used for a holder proof or DPoP", signed, p.proofs)
	}
}

func TestDPoPDisabledBoundContinuationBeforeEffects(t *testing.T) {
	p := newPrivateFixture(t)
	p.token["refresh_token"] = "original"
	f := p.offered(t)
	if err := f.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	source := bytes.Clone(raw)
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	dataset := f.issuance.Dataset("dataset")
	original, _, err := p.repo.LookupGrant(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	// Queue a real, unrelated grant key for durable cleanup.
	details := p.token["authorization_details"]
	p.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"retired"}}}
	retired := p.offered(t)
	if err := retired.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if err := retired.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.token["authorization_details"] = details
	retiredDataset := retired.issuance.Dataset("retired")
	retiredGrant, _, err := p.repo.LookupGrant(t.Context(), retiredDataset)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.repo.DeleteGrant(t.Context(), retiredDataset, retiredGrant.Version); err != nil {
		t.Fatal(err)
	}
	pending, err := p.repo.ListGrantKeys(t.Context())
	if err != nil || !reflect.DeepEqual(pending, []string{retired.dpop.ID}) {
		t.Fatal("missing durable cleanup intent", pending, err)
	}
	records, err := p.repo.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	o := p.client.options
	o.DPoP = DPoPPolicyDisabled
	o.DPoPAlgorithm = ""
	c := p.newClient(t, o)
	root := p.walletOptions
	root.Keys = p.store
	root.Repository = refreshReadOnlyRepository{source: p.repo}
	w, err := wallet.New(root)
	if err != nil {
		t.Fatal(err)
	}
	c.issuances = w.Issuances()
	hc := *c.http
	c.http = &hc
	hc.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { panic("disabled bound continuation reached network") })
	p.store.panicCalls = true
	defer func() { p.store.panicCalls = false }()
	if _, err := c.Restore(raw); !errors.Is(err, wallet.ErrConfig) {
		t.Fatal("bound restore", err)
	}
	if _, err := c.Refresh(t.Context(), dataset); !errors.Is(err, wallet.ErrConfig) {
		t.Fatal("bound refresh", err)
	}
	after, _, err := p.repo.LookupGrant(t.Context(), dataset)
	if err != nil || !reflect.DeepEqual(original, after) || !bytes.Equal(raw, source) {
		t.Fatal("refusal mutated captured authority", err)
	}
	remaining, err := p.repo.ListGrantKeys(t.Context())
	if err != nil || !reflect.DeepEqual(remaining, pending) {
		t.Fatal("refusal consumed cleanup intent", remaining, err)
	}
	unchanged, err := p.repo.List(t.Context())
	if err != nil || !reflect.DeepEqual(records, unchanged) {
		t.Fatal("refusal changed credentials", err)
	}
	p.store.panicCalls = false
	if _, err := p.store.Store.Sign(t.Context(), retired.dpop.ID, retired.dpop.Algorithm, []byte("retained")); err != nil {
		t.Fatal("refusal deleted queued key", err)
	}
	root.Repository = p.repo
	w, err = wallet.New(root)
	if err != nil {
		t.Fatal(err)
	}
	p.client.issuances = w.Issuances()
	next, err := p.client.Refresh(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	remaining, err = p.repo.ListGrantKeys(t.Context())
	if err != nil || !reflect.DeepEqual(remaining, pending) {
		t.Fatal("refresh capture consumed cleanup intent", err)
	}
	if err := next.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	remaining, err = p.repo.ListGrantKeys(t.Context())
	if err != nil || len(remaining) != 0 {
		t.Fatal("successful receive did not finish cleanup", remaining, err)
	}
	if _, err := p.store.Store.Sign(t.Context(), retired.dpop.ID, retired.dpop.Algorithm, []byte("retired")); !errors.Is(err, key.ErrInvalidated) {
		t.Fatal("retired key survived cleanup", err)
	}
	if _, err := p.store.Store.Sign(t.Context(), f.dpop.ID, f.dpop.Algorithm, []byte("current")); err != nil {
		t.Fatal("current grant key was deleted", err)
	}
}

func TestDPoPPolicyAuthorizationContinuation(t *testing.T) {
	for _, par := range []bool{false, true} {
		for _, policy := range []DPoPPolicy{DPoPPolicyIfSupported, DPoPPolicyRequired, DPoPPolicyDisabled} {
			t.Run(fmt.Sprintf("par=%t/policy=%d", par, policy), func(t *testing.T) {
				x := newAuthorizationFixture(t)
				store := &privateStore{Store: x.keys.Store}
				o := x.client.options
				x.useGrantKeyStore(store)
				o.DPoP = policy
				var err error
				x.client, err = NewWithIssuances(x.client.issuances, x.client.http, o)
				if err != nil {
					t.Fatal(err)
				}
				x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
				if par {
					x.authorization["pushed_authorization_request_endpoint"] = x.par.URL + "/par"
				}
				bound := policy != DPoPPolicyDisabled
				if bound {
					x.token["token_type"] = "DPoP"
				}
				f := x.receiveAuthorization()
				if _, err := f.BeginAuthorization(t.Context()); err != nil {
					t.Fatal(err)
				}
				if len(x.parClaims) != boolInt(par && bound) || len(store.generated) != boolInt(bound) {
					t.Fatal("wrong PAR binding")
				}
				raw, err := f.Checkpoint()
				if err != nil {
					t.Fatal(err)
				}
				opposite := o
				opposite.DPoP = DPoPPolicyDisabled
				if !bound {
					opposite.DPoP = DPoPPolicyIfSupported
				}
				c, err := NewWithIssuances(x.client.issuances, x.client.http, opposite)
				if err != nil {
					t.Fatal(err)
				}
				store.panicCalls = true
				_, err = c.Restore(raw)
				store.panicCalls = false
				if !errors.Is(err, wallet.ErrConfig) {
					t.Fatal("authorization selection changed on restore", err)
				}
				f, err = x.client.Restore(raw)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.ReceiveAuthorizationResponse(t.Context(), x.callback(f)); err != nil {
					t.Fatal(err)
				}
				if len(x.dpopClaims) != boolInt(bound) || len(store.generated) != boolInt(bound) || !bound && store.calls != 0 {
					t.Fatal("token upgraded or lost authorization binding")
				}
			})
		}
	}
}

func TestDPoPPolicyLostPARPreservesNoKey(t *testing.T) {
	x := newAuthorizationFixture(t)
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.authorization["pushed_authorization_request_endpoint"] = x.par.URL + "/par"
	x.parDrop = true
	o := x.client.options
	o.DPoP = DPoPPolicyDisabled
	var err error
	x.client, err = NewWithIssuances(x.client.issuances, x.client.http, o)
	if err != nil {
		t.Fatal(err)
	}
	f := x.receiveAuthorization()
	if _, err := f.BeginAuthorization(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	o.DPoP = DPoPPolicyIfSupported
	c, err := NewWithIssuances(x.client.issuances, x.client.http, o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Restore(raw); !errors.Is(err, wallet.ErrConfig) {
		t.Fatal("lost PAR upgraded binding", err)
	}
	restored, err := x.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	x.parDrop = false
	if _, err := restored.BeginAuthorization(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := restored.ReceiveAuthorizationResponse(t.Context(), x.callback(restored)); err != nil {
		t.Fatal(err)
	}
	if len(x.parClaims) != 0 || len(x.dpopClaims) != 0 {
		t.Fatal("retry acquired DPoP")
	}
}

func TestDPoPDisabledHistoricalRefreshBeforeEffects(t *testing.T) {
	for _, version := range []int{0, 1, 2} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.authorization["token_endpoint_auth_methods_supported"] = []string{"none"}
			x.token["token_type"] = "DPoP"
			x.token["refresh_token"] = "original"
			f, err := x.receive()
			if err != nil {
				t.Fatal(err)
			}
			if err := f.RequestToken(t.Context(), ""); err != nil {
				t.Fatal(err)
			}
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			dataset := f.issuance.Dataset("dataset")
			original, _, err := x.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			grant, err := decodeRefreshGrant(original.Value)
			if err != nil {
				t.Fatal(err)
			}
			grant.Version = version
			raw, err := json.Marshal(grant)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := x.repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: original.ID, Expect: original.Version, ExpectDatasets: original.Datasets, Value: raw}); err != nil {
				t.Fatal(err)
			}
			before, _, err := x.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			root := x.walletOptions
			root.Repository = refreshReadOnlyRepository{source: x.repo}
			w, err := wallet.New(root)
			if err != nil {
				t.Fatal(err)
			}
			hc := *x.client.http
			hc.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { panic("historical bound grant reached HTTP") })
			o := x.client.options
			o.DPoP = DPoPPolicyDisabled
			store := &privateStore{Store: x.keys.Store, panicCalls: true}
			c, err := NewWithIssuances(grantKeyStoreOverride{w.Issuances(), store}, &hc, o)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Refresh(t.Context(), dataset); !errors.Is(err, wallet.ErrConfig) {
				t.Fatal("historical bound grant accepted", err)
			}
			after, _, err := x.repo.LookupGrant(t.Context(), dataset)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("historical grant was mutated", err)
			}
		})
	}
}

func TestDPoPDisabledPendingAndLostTokenBeforeEffects(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprint(lost), func(t *testing.T) {
			p := newPrivateFixture(t)
			p.tokenDrop = lost
			f := p.offered(t)
			err := f.RequestToken(t.Context(), "")
			if lost && !errors.Is(err, wallet.ErrUnavailable) || !lost && err != nil {
				t.Fatal(err)
			}
			if !lost && f.pendingToken == nil {
				t.Fatal("missing captured response")
			}
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			before := bytes.Clone(raw)
			o := p.client.options
			o.DPoP = DPoPPolicyDisabled
			o.DPoPAlgorithm = ""
			c := p.newClient(t, o)
			p.store.panicCalls = true
			defer func() { p.store.panicCalls = false }()
			if _, err := c.Restore(raw); !errors.Is(err, wallet.ErrConfig) {
				t.Fatal("bound unknown/pending restored", err)
			}
			if !bytes.Equal(before, raw) {
				t.Fatal("captured response changed")
			}
		})
	}
}

func TestDPoPRequiredTerminalCleanupRestore(t *testing.T) {
	p := newPrivateFixture(t)
	p.tokenRefusal = "invalid_grant"
	f := p.offered(t)
	if err := f.RequestToken(t.Context(), ""); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	if f.stage != ended || f.dpop != nil || len(p.store.deleted) != 1 {
		t.Fatal("unused DPoP cleanup did not finish")
	}
	p.store.panicCalls = true
	defer func() { p.store.panicCalls = false }()
	privateRoundtrip(t, p.client, f)
}

func TestDPoPPolicyHistoricalLostPAR(t *testing.T) {
	x := newAuthorizationFixture(t)
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.authorization["pushed_authorization_request_endpoint"] = x.par.URL + "/par"
	x.parDrop = true
	o := x.client.options
	x.useGrantKeyStore(nil)
	var err error
	x.client, err = NewWithIssuances(x.client.issuances, x.client.http, o)
	if err != nil {
		t.Fatal(err)
	}
	f := x.receiveAuthorization()
	if _, err := f.BeginAuthorization(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	var legacy checkpoint
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	legacy.Version = 1
	raw, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.client.Restore(raw); err != nil {
		t.Fatal("unchanged historical reader", err)
	}
	store := &privateStore{Store: x.keys.Store, panicCalls: true}
	c, err := NewWithIssuances(grantKeyStoreOverride{x.client.issuances, store}, x.client.http, o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Restore(raw); !errors.Is(err, wallet.ErrConfig) {
		t.Fatal("historical lost PAR upgraded binding", err)
	}
}
