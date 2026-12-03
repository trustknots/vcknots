package oid4vci

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

func refreshDataset(t *testing.T, x *issuanceFixture) (*Flow, credential.DatasetID) {
	t.Helper()
	x.authorization["grant_types_supported"] = []string{preAuthorizedCode, refreshToken}
	x.authorization["token_endpoint_auth_methods_supported"] = []string{"none"}
	x.token["refresh_token"] = "original-refresh-secret"
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	return f, f.issuance.Dataset(f.targets[0].Identifier)
}

func TestRefreshUsesStoredGrant(t *testing.T) {
	x := newIssuanceFixture(t)
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.token["token_type"] = "DPoP"
	var logs bytes.Buffer
	x.client.options.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	first, dataset := refreshDataset(t, x)
	stored, exists, err := x.repo.LookupGrant(t.Context(), dataset)
	if err != nil || !exists {
		t.Fatalf("initial grant missing: %v", err)
	}
	var grant refreshGrant
	if err := json.Unmarshal(stored.Value, &grant); err != nil {
		t.Fatal(err)
	}
	if grant.Token != "original-refresh-secret" || grant.DPoP == nil || grant.DPoP.ID != first.dpop.ID || grant.AuthorizationServer != x.server.URL || !reflect.DeepEqual(grant.Targets, []credentialTarget{{ConfigurationID: "degree", Identifier: "dataset"}}) {
		t.Fatal("initial grant lost refresh context")
	}
	x.token["refresh_token"] = "rotated-refresh-secret"
	f, err := x.client.Refresh(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	if f.dpop.ID != first.dpop.ID {
		t.Fatal("refresh replaced the DPoP key")
	}
	form := x.tokenForms[len(x.tokenForms)-1]
	if form.Get("grant_type") != refreshToken || form.Get("refresh_token") != grant.Token || form.Has("pre-authorized_code") {
		t.Fatalf("refresh used wrong grant: fields=%v", reflect.ValueOf(form).MapKeys())
	}
	if len(x.keys.specs) != 2 {
		t.Fatalf("refresh token generated another key: %d", len(x.keys.specs))
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	next, _, err := x.repo.LookupGrant(t.Context(), dataset)
	if err != nil || next.Version == stored.Version {
		t.Fatal("grant rotation did not commit")
	}
	if err := json.Unmarshal(next.Value, &grant); err != nil {
		t.Fatal(err)
	}
	if grant.Token != "rotated-refresh-secret" {
		t.Fatal("rotated token not stored")
	}
	for _, secret := range []string{"original-refresh-secret", "rotated-refresh-secret", string(stored.Value), string(next.Value)} {
		if bytes.Contains(logs.Bytes(), []byte(secret)) {
			t.Fatal("refresh grant leaked to slog")
		}
	}
}

func TestRefreshJoinsDataset(t *testing.T) {
	for _, name := range []string{"identifier", "no identifier", "checkpoint", "no rotation"} {
		t.Run(name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			if name == "no identifier" {
				delete(x.token, "authorization_details")
			}
			first, dataset := refreshDataset(t, x)
			if name == "no rotation" {
				delete(x.token, "refresh_token")
			} else {
				x.token["refresh_token"] = "rotated-refresh-secret"
			}
			delete(x.token, "authorization_details")
			f, err := x.client.Refresh(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			if name == "checkpoint" {
				raw, err := f.Checkpoint()
				if err != nil {
					t.Fatal(err)
				}
				f, err = x.client.Restore(raw)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			rows, err := x.repo.List(t.Context())
			if err != nil || len(rows) != 2 {
				t.Fatalf("refreshed records=%d: %v", len(rows), err)
			}
			for _, row := range rows {
				if row.Dataset != dataset {
					t.Fatal("refresh split the Dataset")
				}
			}
			oldKeys, freshKeys := first.issuance.BoundKeys(), f.issuance.BoundKeys()
			if len(freshKeys) != 1 || freshKeys[0].ID == oldKeys[0].ID || len(x.keys.specs) != 2 || x.keys.specs[1].Use != key.UseCredentialBinding {
				t.Fatal("refresh reused the stored holder key")
			}
			for _, ref := range append(oldKeys, freshKeys...) {
				if _, err := x.keys.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("still usable")); err != nil {
					t.Fatal(err)
				}
			}
			g, _, err := x.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			var grant refreshGrant
			if err := json.Unmarshal(g.Value, &grant); err != nil {
				t.Fatal(err)
			}
			want := "rotated-refresh-secret"
			if name == "no rotation" {
				want = "original-refresh-secret"
			}
			if grant.Token != want {
				t.Fatal("refresh discarded the usable token")
			}
		})
	}
}

func TestRefreshPreservesConcurrentGrant(t *testing.T) {
	for _, later := range []bool{false, true} {
		t.Run(fmt.Sprint(later), func(t *testing.T) {
			x := newIssuanceFixture(t)
			_, dataset := refreshDataset(t, x)
			original, found, err := x.repo.LookupGrant(t.Context(), dataset)
			if err != nil || !found {
				t.Fatalf("original grant: found=%t, err=%v", found, err)
			}
			fault := &refreshWriteFault{Repository: x.repo, fail: true, commit: later, supersede: later}
			options := x.walletOptions
			options.Repository = fault
			w, err := wallet.New(options)
			if err != nil {
				t.Fatal(err)
			}
			x.client.issuances = w.Issuances()
			x.token["refresh_token"] = "candidate-refresh"
			f, err := x.client.Refresh(t.Context(), dataset)
			if !errors.Is(err, wallet.ErrUnavailable) || !later && errors.Is(err, wallet.ErrConflict) || f == nil || f.pendingToken.Candidate == nil {
				t.Fatalf("uncertain CAS: %v", err)
			}
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			f, err = x.client.Restore(raw)
			if err != nil {
				t.Fatal(err)
			}
			fault.fail = false
			err = f.RequestCredentials(t.Context())
			if later {
				if !errors.Is(err, wallet.ErrConflict) || f.pendingToken.Candidate.Expect != original.Version {
					t.Fatalf("superseded candidate: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if len(x.tokenForms) != 2 || x.credentialCalls != 1 {
				t.Fatal("recovery retransmitted a token or resource")
			}
		})
	}
}

type refreshWriteFault struct {
	wallet.Repository
	fail, commit, supersede bool
}

func (r *refreshWriteFault) PutGrant(ctx context.Context, update wallet.GrantUpdate) (uint64, error) {
	if !r.fail {
		return r.Repository.PutGrant(ctx, update)
	}
	if r.commit {
		version, err := r.Repository.PutGrant(ctx, update)
		if err != nil {
			return 0, err
		}
		if r.supersede {
			update.Expect = version
			update.Value = []byte("later-state")
			if _, err := r.Repository.PutGrant(ctx, update); err != nil {
				return 0, err
			}
		}
	}
	return 999, wallet.ErrUnavailable
}

func TestFailedIssuanceWritesNoGrant(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		t.Run(map[bool]string{false: "initial", true: "refresh"}[refresh], func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"] = "DPoP"
			var f *Flow
			var original wallet.Grant
			var dataset credential.DatasetID
			if refresh {
				_, dataset = refreshDataset(t, x)
				var err error
				original, _, err = x.repo.LookupGrant(t.Context(), dataset)
				if err != nil {
					t.Fatal(err)
				}
				x.token["refresh_token"] = "must-not-be-stored"
				f, err = x.client.Refresh(t.Context(), dataset)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				x.token["refresh_token"] = "must-not-be-stored"
				f = x.authorized()
			}
			if refresh {
				var readErr error
				original, _, readErr = x.repo.LookupGrant(t.Context(), dataset)
				if readErr != nil {
					t.Fatal(readErr)
				}
			}
			dpop := f.dpop
			x.revoked = true
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, credential.ErrRefused) || f.issuance.State() != issuance.StateFailed {
				t.Fatalf("failed issuance=%v", err)
			}
			if !refresh {
				dataset = f.issuance.Dataset(f.targets[0].Identifier)
			}
			got, exists, err := x.repo.LookupGrant(t.Context(), dataset)
			if err != nil || exists != refresh || !reflect.DeepEqual(got, original) {
				t.Fatal("Failed issuance wrote a grant")
			}
			_, keyErr := x.keys.Sign(t.Context(), dpop.ID, dpop.Algorithm, []byte("key lifetime"))
			if refresh && keyErr != nil || !refresh && !errors.Is(keyErr, key.ErrInvalidated) {
				t.Fatal("failed issuance DPoP lifetime", keyErr)
			}
			if refresh {
				raw, err := f.Checkpoint()
				if err != nil {
					t.Fatal(err)
				}
				f, err = x.client.Restore(raw)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.RequestCredentials(t.Context()); !errors.Is(err, ErrState) {
					t.Fatal("stored grant admitted cleanup", err)
				}
				if _, err := x.keys.Sign(t.Context(), dpop.ID, dpop.Algorithm, []byte("stored")); err != nil {
					t.Fatal("stored grant key deleted on retry", err)
				}
			}
		})
	}
}

func TestRefreshRefusesChangedIdentifier(t *testing.T) {
	x := newIssuanceFixture(t)
	_, dataset := refreshDataset(t, x)
	x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"different"}}}
	f, err := x.client.Refresh(t.Context(), dataset)
	if !errors.Is(err, ErrMalformed) || f == nil || f.issuance.State() != issuance.StateStarted || x.credentialCalls != 1 {
		t.Fatalf("changed identifier accepted: %v", err)
	}
}

func TestRefreshTokenRefusal(t *testing.T) {
	for _, name := range []string{"invalid grant", "other refusal", "concurrent replacement"} {
		t.Run(name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"] = "DPoP"
			first, dataset := refreshDataset(t, x)
			original, _, err := x.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			x.tokenRefusal = "invalid_grant"
			if name == "other refusal" {
				x.tokenRefusal = "invalid_client"
			}
			transport := x.client.http.Transport
			var newer uint64
			x.client.http.Transport = attestationRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				if name == "concurrent replacement" && r.URL.Path == "/token" {
					var err error
					newer, err = x.repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: original.ID, Expect: original.Version, ExpectDatasets: original.Datasets, Value: original.Value})
					if err != nil {
						t.Fatal(err)
					}
				}
				return transport.RoundTrip(r)
			})
			f, err := x.client.Refresh(t.Context(), dataset)
			if !errors.Is(err, ErrRefused) || f == nil || f.issuance.State() != issuance.StateFailed {
				t.Fatalf("token refusal=%v", err)
			}
			grant, exists, getErr := x.repo.LookupGrant(t.Context(), dataset)
			if getErr != nil {
				t.Fatal(getErr)
			}
			_, keyErr := x.keys.Sign(t.Context(), first.dpop.ID, first.dpop.Algorithm, []byte("original grant"))
			if name == "invalid grant" {
				if exists || !errors.Is(keyErr, key.ErrInvalidated) {
					t.Fatalf("invalid_grant retained grant=%t,key=%v", exists, keyErr)
				}
			} else if !exists || keyErr != nil || name == "concurrent replacement" && (grant.Version != newer || !errors.Is(err, wallet.ErrConflict)) {
				t.Fatalf("refusal removed a usable grant or key: exists=%t,error=%v,key=%v", exists, err, keyErr)
			}
		})
	}
}

func TestRefreshUnavailableGrant(t *testing.T) {
	x := newIssuanceFixture(t)
	if _, err := x.client.Refresh(t.Context(), "missing"); !errors.Is(err, wallet.ErrNotFound) || len(x.tokenForms) != 0 {
		t.Fatalf("missing grant=%v", err)
	}
	_, dataset := refreshDataset(t, x)
	for _, raw := range []string{`{`, `{}`, `{"Token":"secret","AuthorizationServer":"https://other.example","ConfigurationID":"degree"}`} {
		grant, _, err := x.repo.LookupGrant(t.Context(), dataset)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: grant.ID, Expect: grant.Version, ExpectDatasets: grant.Datasets, Value: []byte(raw)}); err != nil {
			t.Fatal(err)
		}
		if _, err := x.client.Refresh(t.Context(), dataset); !errors.Is(err, ErrMalformed) || len(x.tokenForms) != 1 {
			t.Fatalf("invalid stored grant contacted token endpoint: %v", err)
		}
	}
}

func TestRefreshCheckpointContext(t *testing.T) {
	x := newIssuanceFixture(t)
	_, dataset := refreshDataset(t, x)
	f, err := x.client.Refresh(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	f.pendingToken = nil
	for _, name := range []string{"missing", "normal issuance", "identifier", "version", "grant kind"} {
		t.Run(name, func(t *testing.T) {
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			var rec checkpointV4
			if err := jsonv1.Unmarshal(raw, &rec); err != nil {
				t.Fatal(err)
			}
			baseline, err := jsonv1.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := x.client.Restore(baseline); err != nil {
				t.Fatal("valid counterpart", err)
			}
			switch name {
			case "missing":
				rec.Refresh = nil
			case "normal issuance":
				rec.Issuance.Refresh = nil
			case "identifier":
				rec.Targets[0].Identifier = "changed"
			case "version":
				rec.Issuance.Refresh.Version = 0
			case "grant kind":
				rec.View.Grant = preAuthorizedCode
			}
			raw, err = jsonv1.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]string{"missing": "missing refresh context", "normal issuance": "inconsistent shared refresh grant", "identifier": "inconsistent shared refresh grant", "version": "incomplete refresh context", "grant kind": "inconsistent refresh context"}[name]
			if _, err := x.client.Restore(raw); (!errors.Is(err, ErrMalformed) && !errors.Is(err, issuance.ErrMalformed)) || !strings.Contains(err.Error(), want) {
				t.Fatalf("inconsistent refresh checkpoint=%v", err)
			}
		})
	}
}

func TestMultipleIdentifiersShareGrant(t *testing.T) {
	for _, scenario := range []string{"completed", "later refused", "checkpoint"} {
		t.Run(scenario, func(t *testing.T) {
			refuseLater := scenario == "later refused"
			x := newIssuanceFixture(t)
			x.authorization["grant_types_supported"] = []string{preAuthorizedCode, refreshToken}
			x.authorization["token_endpoint_auth_methods_supported"] = []string{"none"}
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"] = "DPoP"
			x.token["refresh_token"] = "shared-refresh-token"
			x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"first", "second"}}}
			if scenario == "checkpoint" {
				x.walletOptions.Repository = &retryAddRepository{Repository: x.repo, fail: true}
				w, err := wallet.New(x.walletOptions)
				if err != nil {
					t.Fatal(err)
				}
				x.client.issuances = w.Issuances()
			}
			f := x.authorized()
			transport := x.client.http.Transport
			x.client.http.Transport = attestationRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				if refuseLater && r.URL.Path == "/credential" && x.credentialCalls == 1 {
					x.refusal = "invalid_credential_request"
				}
				return transport.RoundTrip(r)
			})
			err := f.RequestCredentials(t.Context())
			if scenario == "checkpoint" {
				if !errors.Is(err, wallet.ErrUnavailable) {
					t.Fatal(err)
				}
				var raw []byte
				raw, err = f.Checkpoint()
				if err != nil {
					t.Fatal(err)
				}
				f, err = x.client.Restore(raw)
				if err != nil {
					t.Fatal(err)
				}
				err = f.RequestCredentials(t.Context())
			}
			if refuseLater && !errors.Is(err, ErrRefused) || !refuseLater && err != nil {
				t.Fatal(err)
			}
			rows, err := x.repo.List(t.Context())
			if err != nil || len(rows) == 0 {
				t.Fatal("first Dataset not stored", err)
			}
			var grantID string
			for _, row := range rows {
				grant, exists, err := x.repo.LookupGrant(t.Context(), row.Dataset)
				if err != nil || !exists {
					t.Fatal("shared grant missing", err)
				}
				grantID = grant.ID
			}
			if _, err := x.keys.Sign(t.Context(), f.dpop.ID, f.dpop.Algorithm, []byte("retained")); err != nil {
				t.Fatal("shared grant key deleted", err)
			}
			if refuseLater {
				raw, err := f.Checkpoint()
				if err != nil {
					t.Fatal(err)
				}
				f, err = x.client.Restore(raw)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.RequestCredentials(t.Context()); !errors.Is(err, ErrState) {
					t.Fatal("shared grant admitted cleanup", err)
				}
				if _, err := x.keys.Sign(t.Context(), f.dpop.ID, f.dpop.Algorithm, []byte("shared")); err != nil {
					t.Fatal("shared grant key deleted on retry", err)
				}
				return
			}
			expected := "shared-refresh-token"
			for n, row := range rows {
				x.token["refresh_token"] = fmt.Sprintf("rotation-%d", n)
				refreshed, err := x.client.Refresh(t.Context(), row.Dataset)
				if err != nil {
					t.Fatal(err)
				}
				if got := x.tokenForms[len(x.tokenForms)-1].Get("refresh_token"); got != expected {
					t.Fatalf("refresh reused rotated token: got %q want %q", got, expected)
				}
				if len(refreshed.targets) != 1 || refreshed.issuance.Dataset(refreshed.targets[0].Identifier) != row.Dataset {
					t.Fatal("refresh requested another Dataset")
				}
				if err := refreshed.RequestCredentials(t.Context()); err != nil {
					t.Fatal(err)
				}
				expected = fmt.Sprintf("rotation-%d", n)
			}
			for _, sibling := range rows {
				grant, exists, err := x.repo.LookupGrant(t.Context(), sibling.Dataset)
				if err != nil || !exists || grant.ID != grantID {
					t.Fatal("rotation split the shared grant", err)
				}
				var stored refreshGrant
				if err := json.Unmarshal(grant.Value, &stored); err != nil || stored.Token != expected {
					t.Fatal("sibling retained rotated token", err)
				}
			}
		})
	}
}

type grantKeyDeletionFailure struct{ key.Store }

func (s grantKeyDeletionFailure) Delete(context.Context, ...string) error {
	return wallet.ErrUnavailable
}

func TestInvalidGrantKeyDeletionError(t *testing.T) {
	x := newIssuanceFixture(t)
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.token["token_type"] = "DPoP"
	_, dataset := refreshDataset(t, x)
	x.walletOptions.Keys = grantKeyDeletionFailure{Store: x.keys}
	w, err := wallet.New(x.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	x.client.issuances = w.Issuances()
	x.tokenRefusal = "invalid_grant"
	_, err = x.client.Refresh(t.Context(), dataset)
	if !errors.Is(err, ErrRefused) || !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("key deletion lost cause: %v", err)
	}
	if _, exists, err := x.repo.LookupGrant(t.Context(), dataset); err != nil || exists {
		t.Fatal("invalid grant survived key store failure", err)
	}
}

type sharedGrantRepository struct {
	wallet.Repository
	adds      int
	beforeAdd func(int, []credential.Record, wallet.GrantWrite)
}

func (r *sharedGrantRepository) Add(ctx context.Context, records []credential.Record, grant wallet.GrantWrite, id issuance.ID) (uint64, error) {
	r.adds++
	if r.beforeAdd != nil {
		r.beforeAdd(r.adds, records, grant)
	}
	return r.Repository.Add(ctx, records, grant, id)
}

func TestInitialJoinKeepsOriginalAddVersion(t *testing.T) {
	x := newIssuanceFixture(t)
	x.authorization["grant_types_supported"] = []string{preAuthorizedCode, refreshToken}
	x.authorization["token_endpoint_auth_methods_supported"] = []string{"none"}
	x.token["refresh_token"] = "original"
	x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a", "b"}}}
	repo := &sharedGrantRepository{Repository: x.repo}
	options := x.walletOptions
	options.Repository = repo
	w, err := wallet.New(options)
	if err != nil {
		t.Fatal(err)
	}
	x.client.issuances = w.Issuances()
	f := x.authorized()
	var original uint64
	repo.beforeAdd = func(n int, _ []credential.Record, _ wallet.GrantWrite) {
		if n != 2 {
			return
		}
		original = f.grantVersion
		x.token["refresh_token"] = "rotated"
		dataset := f.issuance.Dataset("a")
		if _, err := x.client.Refresh(t.Context(), dataset); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows, err := x.repo.List(t.Context())
	if err != nil || len(rows) != 2 {
		t.Fatal(err)
	}
	if f.grantVersion != original || original == 0 {
		t.Fatal("initial join guessed a later version")
	}
	var linked int
	for _, row := range rows {
		g, ok, err := x.repo.LookupGrant(t.Context(), row.Dataset)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			linked++
			if g.Version <= original || len(g.Datasets) != 1 {
				t.Fatal("stale join reattached a Dataset")
			}
		}
	}
	if linked != 1 {
		t.Fatalf("linked %d Datasets", linked)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := x.client.Restore(raw)
	if err != nil || restored.grantVersion != original {
		t.Fatalf("join evidence lost: %v", err)
	}
}

type unusedDPoPDeletionStore struct {
	key.Store
	fail, commit bool
	deletes      int
}

func (s *unusedDPoPDeletionStore) Delete(ctx context.Context, ids ...string) error {
	s.deletes++
	if !s.fail || s.commit {
		if err := s.Store.Delete(ctx, ids...); err != nil {
			return err
		}
	}
	if s.fail {
		return wallet.ErrUnavailable
	}
	return nil
}

func TestUnpersistedDPoPDeletionRetry(t *testing.T) {
	for _, endpoint := range []string{"token", "credential"} {
		for _, commit := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/commit=%t", endpoint, commit), func(t *testing.T) {
				x := newIssuanceFixture(t)
				x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
				x.token["token_type"], x.token["refresh_token"], x.token["expires_in"] = "DPoP", "unused-refresh", 1
				calls := 0
				transport := x.client.http.Transport
				x.client.http.Transport = attestationRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					calls++
					return transport.RoundTrip(r)
				})
				f, err := x.receive()
				if err != nil {
					t.Fatal(err)
				}
				store := &unusedDPoPDeletionStore{Store: x.keys, fail: true, commit: commit}
				x.useGrantKeyStore(store)
				if endpoint == "token" {
					x.tokenRefusal = "invalid_grant"
				}
				err = f.RequestToken(t.Context(), "")
				if endpoint == "credential" {
					if err != nil {
						t.Fatal(err)
					}
					x.refusal = "invalid_credential_request"
					err = f.RequestCredentials(t.Context())
				}
				var refusal *endpointError
				if !errors.Is(err, ErrRefused) || !errors.Is(err, wallet.ErrUnavailable) || !errors.As(err, &refusal) {
					t.Fatalf("originating causes lost: %v", err)
				}
				ref := *f.dpop
				before := calls
				x.client.options.Now = func() time.Time { return x.walletOptions.Now().Add(time.Hour) }
				for attempt := 0; attempt < 2; attempt++ {
					raw, err := f.Checkpoint()
					if err != nil {
						t.Fatal(err)
					}
					f, err = x.client.Restore(raw)
					if err != nil {
						t.Fatal(err)
					}
					store.fail = attempt == 0
					err = f.RequestCredentials(t.Context())
					if attempt == 0 && !errors.Is(err, wallet.ErrUnavailable) || attempt == 1 && err != nil {
						t.Fatalf("cleanup attempt %d: %v", attempt, err)
					}
				}
				if _, err := x.keys.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("unused")); !errors.Is(err, key.ErrInvalidated) {
					t.Fatalf("unused DPoP key can still sign: %v", err)
				}
				raw, err := f.Checkpoint()
				if err != nil {
					t.Fatal(err)
				}
				f, err = x.client.Restore(raw)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.RequestCredentials(t.Context()); !errors.Is(err, ErrState) {
					t.Fatalf("normal terminal admission changed: %v", err)
				}
				if calls != before || store.deletes != 3 || x.stored() != 0 {
					t.Fatalf("cleanup effects: HTTP=%d want=%d deletes=%d stored=%d", calls, before, store.deletes, x.stored())
				}
			})
		}
	}
}

type unknownGrantRepository struct {
	wallet.Repository
	commit, readFailure bool
}

func (r unknownGrantRepository) Add(ctx context.Context, records []credential.Record, grant wallet.GrantWrite, id issuance.ID) (uint64, error) {
	if r.commit {
		if _, err := r.Repository.Add(ctx, records, grant, id); err != nil {
			return 0, err
		}
	}
	return 0, wallet.ErrUnavailable
}

func (r unknownGrantRepository) List(ctx context.Context) ([]credential.Record, error) {
	if r.readFailure {
		return nil, wallet.ErrUnavailable
	}
	return r.Repository.List(ctx)
}

func TestUnknownGrantOutcomeKeepsDPoP(t *testing.T) {
	for _, scenario := range []string{"add failed", "add committed", "refusal read failed"} {
		t.Run(scenario, func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"], x.token["refresh_token"] = "DPoP", "possibly-stored"
			x.revoked = scenario == "refusal read failed"
			x.walletOptions.Repository = unknownGrantRepository{Repository: x.repo, commit: scenario == "add committed", readFailure: x.revoked}
			w, err := wallet.New(x.walletOptions)
			if err != nil {
				t.Fatal(err)
			}
			x.client.issuances = w.Issuances()
			f := x.authorized()
			ref := *f.dpop
			store := &unusedDPoPDeletionStore{Store: x.keys}
			x.useGrantKeyStore(store)
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
				t.Fatal(err)
			}
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			f, err = x.client.Restore(raw)
			if err != nil {
				t.Fatal(err)
			}
			if f.unusedDPoP != nil || store.deletes != 0 || f.issuance.State() != issuance.StateStarted {
				t.Fatal("unknown storage result classified as unused key")
			}
			if _, err := x.keys.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("unknown outcome")); err != nil {
				t.Fatal("possibly stored grant key deleted", err)
			}
		})
	}
}

func (r unknownGrantRepository) PutIssuanceEnd(ctx context.Context, request wallet.IssuanceEndRequest) (wallet.IssuanceEnd, error) {
	if r.readFailure {
		return wallet.IssuanceEnd{}, wallet.ErrUnavailable
	}
	return r.Repository.PutIssuanceEnd(ctx, request)
}

func TestCompletedInitialDPoPDeletionRetry(t *testing.T) {
	x := newIssuanceFixture(t)
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.token["token_type"] = "DPoP"
	x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"first", "second"}}}
	f := x.authorized()
	ref := *f.dpop
	store := &unusedDPoPDeletionStore{Store: x.keys, fail: true, commit: true}
	x.useGrantKeyStore(store)
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || x.stored() != 2 || store.deletes != 1 {
		t.Fatalf("completed issuance: stored=%d deletes=%d err=%v", x.stored(), store.deletes, err)
	}
	f = restoreTerminalFlow(t, f)
	store.fail = false
	if err := f.RequestCredentials(t.Context()); err != nil || x.credentialCalls != 2 || store.deletes != 2 {
		t.Fatalf("cleanup retry: requests=%d deletes=%d err=%v", x.credentialCalls, store.deletes, err)
	}
	if _, err := x.keys.Sign(t.Context(), ref.ID, ref.Algorithm, []byte("retired")); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("retired key: %v", err)
	}
	f = restoreTerminalFlow(t, f)
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, ErrState) || store.deletes != 2 {
		t.Fatalf("repeated terminal call: deletes=%d err=%v", store.deletes, err)
	}
}
