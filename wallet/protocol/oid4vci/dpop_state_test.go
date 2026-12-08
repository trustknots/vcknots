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
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/key"
)

// Unimplemented writes panic; only BeginRefresh's input reads are allowed.
type refreshReadOnlyRepository struct {
	wallet.Repository
	source wallet.Repository
}

func (r refreshReadOnlyRepository) List(ctx context.Context) ([]credential.Record, error) {
	return r.source.List(ctx)
}

func (r refreshReadOnlyRepository) ListPendingKeyDeletions(ctx context.Context) ([]string, error) {
	return r.source.ListPendingKeyDeletions(ctx)
}

func (r refreshReadOnlyRepository) LookupGrant(ctx context.Context, dataset credential.DatasetID) (wallet.Grant, bool, error) {
	return r.source.LookupGrant(ctx, dataset)
}

func TestDPoPSavedSelectionBeforeEffects(t *testing.T) {
	for _, advertised := range []bool{false, true} {
		t.Run(fmt.Sprint(advertised), func(t *testing.T) {
			p := newPrivateFixture(t)
			if advertised {
				p.authorization["dpop_signing_alg_values_supported"] = []string{"ES256", "ES384"}
			}
			p.token["refresh_token"] = "saved-authority"
			f := p.offered(t)
			if err := f.RequestToken(t.Context(), ""); err != nil {
				t.Fatal(err)
			}
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			dataset := f.issuance.Dataset("dataset")
			stored, _, err := p.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			var envelope map[string]any
			if err := json.Unmarshal(stored.Value, &envelope); err != nil {
				t.Fatal(err)
			}
			value, exists := envelope["DPoPAlgorithms"]
			if !exists || !advertised && value != nil || advertised && !reflect.DeepEqual(value, []any{"ES256", "ES384"}) {
				t.Fatalf("grant stored effective pin instead of original advertisement: %v", value)
			}
			for _, pin := range []key.Algorithm{key.AlgorithmES256, "", key.AlgorithmES384} {
				t.Run(string(pin), func(t *testing.T) {
					o := p.client.options
					o.DPoPAlgorithm = pin
					o.Now = func() time.Time { panic("pure restore used clock") }
					c := p.newClient(t, o)
					rootOptions := p.walletOptions
					rootOptions.Repository = refreshReadOnlyRepository{source: p.repo}
					w, err := wallet.New(rootOptions)
					if err != nil {
						t.Fatal(err)
					}
					replaceIssuances(c, w.Issuances())
					networkCalls := 0
					hc := *c.options.HTTPClient
					c.options.HTTPClient = &hc
					hc.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
						networkCalls++
						return nil, wallet.ErrUnavailable
					})
					p.store.panicCalls = true
					defer func() { p.store.panicCalls = false }()
					compatible := pin == key.AlgorithmES256 || advertised && pin == ""
					restored, restoreErr := c.Restore(raw)
					if compatible {
						if restoreErr != nil {
							t.Fatal("compatible saved selection rejected", restoreErr)
						}
						again, err := restored.Checkpoint()
						if err != nil || !bytes.Equal(raw, again) {
							t.Fatal("pure restore changed captured evidence", err)
						}
					} else if !errors.Is(restoreErr, wallet.ErrConfig) || !errors.Is(restoreErr, key.ErrUnsupported) || errors.Is(restoreErr, ErrMalformed) {
						t.Fatalf("intact checkpoint local selection must be configuration error: %v", restoreErr)
					}
					_, refreshErr := c.BeginRefresh(t.Context(), dataset)
					if compatible {
						if !errors.Is(refreshErr, wallet.ErrUnavailable) || networkCalls != 1 {
							t.Fatal("compatible grant did not reach discovery", refreshErr, networkCalls)
						}
					} else if !errors.Is(refreshErr, wallet.ErrConfig) || !errors.Is(refreshErr, key.ErrUnsupported) || errors.Is(refreshErr, ErrMalformed) || networkCalls != 0 {
						t.Fatalf("intact grant local refusal must precede effects: %v HTTP=%d", refreshErr, networkCalls)
					}
					after, _, err := p.repo.LookupGrant(t.Context(), dataset)
					if err != nil || !reflect.DeepEqual(stored, after) {
						t.Fatal("local refusal changed original authority", err)
					}
				})
			}
			if _, err := p.store.Sign(t.Context(), p.config.Key.ID, p.config.Key.Algorithm, []byte("still usable")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDPoPSavedCorruptionBeforeEffects(t *testing.T) {
	p := newPrivateFixture(t)
	p.authorization["dpop_signing_alg_values_supported"] = []string{"ES256", "ES384"}
	p.token["refresh_token"] = "original"
	f := p.offered(t)
	if err := f.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	dataset := f.issuance.Dataset("dataset")
	stored, _, err := p.repo.LookupGrant(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	for _, corruption := range []string{"missing snapshot", "wrong type", "empty list", "excluded key", "absent non ES256", "missing ID", "wrong public", "wrong algorithm"} {
		t.Run(corruption, func(t *testing.T) {
			mutate := func(doc map[string]any, checkpoint bool) {
				snapshot := doc
				member := "DPoPAlgorithms"
				if checkpoint {
					snapshot = fixture.As[map[string]any](doc["Authorization"])
					member = "dpop_signing_alg_values_supported"
				}
				ref := fixture.As[map[string]any](doc["DPoP"])
				switch corruption {
				case "missing snapshot":
					delete(snapshot, member)
				case "wrong type":
					snapshot[member] = "ES256"
				case "empty list":
					snapshot[member] = []string{}
				case "excluded key":
					snapshot[member] = []string{"ES384"}
				case "absent non ES256":
					snapshot[member] = nil
					ref["Algorithm"] = "ES384"
				case "missing ID":
					ref["ID"] = ""
				case "wrong public":
					ref["Public"] = nil
				case "wrong algorithm":
					ref["Algorithm"] = "ES384"
				}
			}
			var checkpoint, grant map[string]any
			if err := json.Unmarshal(raw, &checkpoint); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(stored.Value, &grant); err != nil {
				t.Fatal(err)
			}
			mutate(checkpoint, true)
			mutate(grant, false)
			badCheckpoint, err := json.Marshal(checkpoint)
			if err != nil {
				t.Fatal(err)
			}
			badGrant, err := json.Marshal(grant)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: stored.ID, Expect: stored.Version, ExpectDatasets: stored.Datasets, Value: badGrant}); err != nil {
				t.Fatal(err)
			}
			c := p.newClient(t, p.client.options)
			hc := *c.options.HTTPClient
			c.options.HTTPClient = &hc
			hc.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { panic("corrupt state attempted HTTP") })
			rootOptions := p.walletOptions
			rootOptions.Repository = refreshReadOnlyRepository{source: p.repo}
			w, err := wallet.New(rootOptions)
			if err != nil {
				t.Fatal(err)
			}
			replaceIssuances(c, w.Issuances())
			p.store.panicCalls = true
			_, restoreErr := c.Restore(badCheckpoint)
			_, refreshErr := c.BeginRefresh(t.Context(), dataset)
			p.store.panicCalls = false
			// Only v2 grants require a snapshot member; legacy checkpoints allow omission.
			if corruption != "missing snapshot" && (!errors.Is(restoreErr, ErrMalformed) || errors.Is(restoreErr, wallet.ErrConfig)) {
				t.Fatalf("corrupt checkpoint must be malformed: %v", restoreErr)
			}
			if !errors.Is(refreshErr, ErrMalformed) || errors.Is(refreshErr, wallet.ErrConfig) {
				t.Fatalf("corrupt grant must be malformed: %v", refreshErr)
			}
			after, _, err := p.repo.LookupGrant(t.Context(), dataset)
			if err != nil || !bytes.Equal(after.Value, badGrant) {
				t.Fatal("corruption refusal rewrote evidence", err)
			}
			stored.Version, err = p.repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: stored.ID, Expect: after.Version, ExpectDatasets: stored.Datasets, Value: stored.Value})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDPoPRefreshRemoteSnapshot(t *testing.T) {
	for _, supported := range []bool{false, true} {
		t.Run(fmt.Sprint(supported), func(t *testing.T) {
			p := newPrivateFixture(t)
			p.token["refresh_token"] = "original"
			f := p.offered(t)
			if err := f.RequestToken(t.Context(), ""); err != nil {
				t.Fatal(err)
			}
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			dataset := f.issuance.Dataset("dataset")
			original, _, err := p.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			advertised := []string{"ES384"}
			if supported {
				advertised = []string{"ES256", "ES384"}
			}
			p.authorization["dpop_signing_alg_values_supported"] = advertised
			p.token["refresh_token"] = "rotated"
			calls, generates := len(p.tokenForms), len(p.store.generated)
			next, err := p.client.BeginRefresh(t.Context(), dataset)
			if !supported {
				if !errors.Is(err, key.ErrUnsupported) || errors.Is(err, wallet.ErrConfig) || errors.Is(err, ErrMalformed) || len(p.tokenForms) != calls || len(p.store.generated) != generates {
					t.Fatalf("remote incompatibility must retain its capability classification: %v", err)
				}
				after, _, err := p.repo.LookupGrant(t.Context(), dataset)
				if err != nil || !reflect.DeepEqual(original, after) {
					t.Fatal("remote refusal rewrote original evidence", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			next = privateRoundtrip(t, p.client, next)
			if next.refresh.DPoPAlgorithms != nil || next.pendingToken == nil || !bytes.Equal(next.pendingToken.Original.Grant.Value, original.Value) {
				t.Fatal("discovery replaced original captured authority")
			}
			rotated, _, err := p.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			grant, err := decodeRefreshGrant(rotated.Value)
			if err != nil || !reflect.DeepEqual(grant.DPoPAlgorithms, advertised) || grant.Token != "rotated" || grant.DPoP.ID != f.dpop.ID {
				t.Fatal("successful rotation did not capture new advertisement with same key", err)
			}
			if err := next.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDPoPRefreshUnpinnedRemoteRefusal(t *testing.T) {
	p := newPrivateFixture(t)
	p.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	o := p.client.options
	o.DPoPAlgorithm = ""
	p.client = p.newClient(t, o)
	p.token["refresh_token"] = "original"
	f := p.offered(t)
	if err := f.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.authorization["dpop_signing_alg_values_supported"] = []string{"ES384"}
	calls, generates := len(p.tokenForms), len(p.store.generated)
	_, err := p.client.BeginRefresh(t.Context(), f.issuance.Dataset("dataset"))
	if !errors.Is(err, key.ErrUnsupported) || errors.Is(err, wallet.ErrConfig) || errors.Is(err, ErrMalformed) || len(p.tokenForms) != calls || len(p.store.generated) != generates {
		t.Fatalf("remote incompatibility must retain its capability classification: %v", err)
	}
}

func TestRefreshGrantAdvertisementWire(t *testing.T) {
	for _, advertised := range [][]string{nil, {}, {"ES256", "ES384"}} {
		grant := refreshGrant{Version: 2, RequestContext: &tokenRequestContext{}, DPoPAlgorithms: advertised}
		raw, err := json.Marshal(grant)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := decodeRefreshGrant(raw)
		if err != nil || !reflect.DeepEqual(advertised, decoded.DPoPAlgorithms) {
			t.Fatal("snapshot lost absent/empty/list distinction", err)
		}
		var v2 map[string]any
		if err := json.Unmarshal(raw, &v2); err != nil {
			t.Fatal(err)
		}
		delete(v2, "DPoPAlgorithms")
		missing, err := json.Marshal(v2)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeRefreshGrant(missing); !errors.Is(err, ErrMalformed) {
			t.Fatal("v2 reader accepted missing snapshot", err)
		}
		for _, version := range []int{0, 1} {
			grant.Version = version
			raw, err := json.Marshal(grant)
			if err != nil || bytes.Contains(raw, []byte("DPoPAlgorithms")) {
				t.Fatal("legacy writer injected snapshot", err)
			}
			if _, err := decodeRefreshGrant(raw); err != nil {
				t.Fatal("legacy writer broke historical members", err)
			}
			var members map[string]any
			if err := json.Unmarshal(raw, &members); err != nil {
				t.Fatal(err)
			}
			members["DPoPAlgorithms"] = advertised
			injected, err := json.Marshal(members)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeRefreshGrant(injected); err == nil {
				t.Fatal("legacy reader accepted snapshot injection")
			}
		}
	}
}

func FuzzRefreshGrantAdvertisement(f *testing.F) {
	for _, version := range []int{0, 1, 2, refreshGrantVersion} {
		for _, advertised := range [][]string{nil, {}, {"ES256", "ES384"}} {
			grant := refreshGrant{Version: version, RequestContext: &tokenRequestContext{}, DPoPAlgorithms: advertised}
			if version == refreshGrantVersion {
				grant.Client = &refreshClient{Method: "none"}
			}
			value, err := json.Marshal(grant, json.Deterministic(true))
			if err != nil {
				f.Fatal(err)
			}
			f.Add(value)
		}
	}
	f.Add([]byte(`{"Version":2,"DPoPAlgorithms":"ES256"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		grant, err := decodeRefreshGrant(raw)
		if err != nil {
			return
		}
		encoded, err := json.Marshal(grant, json.Deterministic(true), json.FormatNilSliceAsNull(true), json.FormatNilMapAsNull(true))
		if err != nil {
			t.Fatal(err)
		}
		again, err := decodeRefreshGrant(encoded)
		if err != nil || !reflect.DeepEqual(grant, again) {
			t.Fatal("refresh schema changed captured state on round trip", err)
		}
	})
}
