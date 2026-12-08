package oid4vci

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
)

func TestRefreshResponseRecovery(t *testing.T) {
	details := func(ids ...string) []any {
		return []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": ids}}
	}
	for _, row := range []struct {
		name      string
		change    func(*issuanceFixture)
		want      error
		persisted bool
	}{
		{"unchanged", func(x *issuanceFixture) {}, nil, true},
		{"narrowed", func(x *issuanceFixture) { x.token["authorization_details"] = details("b") }, ErrRefused, true},
		{"other type", func(x *issuanceFixture) { x.token["authorization_details"] = []any{map[string]any{"type": "other"}} }, ErrRefused, true},
		{"widened", func(x *issuanceFixture) { x.token["authorization_details"] = details("a", "b", "c") }, ErrMalformed, false},
		{"missing preauth", func(x *issuanceFixture) { delete(x.token, "authorization_details") }, nil, true},
		{"empty", func(x *issuanceFixture) { x.token["authorization_details"] = []any{} }, ErrMalformed, false},
		{"null", func(x *issuanceFixture) { x.token["authorization_details"] = nil }, ErrMalformed, false},
		{"malformed", func(x *issuanceFixture) { x.token["authorization_details"] = "invalid" }, ErrMalformed, false},
		{"duplicate", func(x *issuanceFixture) { x.token["authorization_details"] = details("a", "a") }, ErrMalformed, false},
		{"unsupported token", func(x *issuanceFixture) { x.token["token_type"] = "unsupported" }, ErrMalformed, false},
		{"zero expiry", func(x *issuanceFixture) { x.token["expires_in"] = 0 }, nil, true},
		{"null expiry", func(x *issuanceFixture) { x.token["expires_in"] = nil }, ErrMalformed, false},
		{"negative expiry", func(x *issuanceFixture) { x.token["expires_in"] = -1 }, ErrMalformed, false},
		{"null refresh token", func(x *issuanceFixture) { x.token["refresh_token"] = nil }, ErrMalformed, false},
		{"empty refresh token", func(x *issuanceFixture) { x.token["refresh_token"] = "" }, ErrMalformed, false},
		{"duplicate nonce", func(x *issuanceFixture) { x.tokenHeader = http.Header{"DPoP-Nonce": []string{"one", "two"}} }, ErrMalformed, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"] = "DPoP"
			x.token["authorization_details"] = details("a", "b")
			first, dataset := refreshDataset(t, x)
			before, err := x.repo.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			original, _, err := x.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			x.token["refresh_token"] = "rotated-refresh"
			row.change(x)
			x.tokenBody, err = json.Marshal(x.token, json.Deterministic(true))
			if err != nil {
				t.Fatal(err)
			}
			f, err := x.client.BeginRefresh(t.Context(), dataset)
			if row.want == nil && err != nil || row.want != nil && !errors.Is(err, row.want) {
				t.Fatalf("Refresh: %v", err)
			}
			if f == nil || f.pendingToken == nil || !bytes.Equal(f.pendingToken.Body, x.tokenBody) || f.pendingToken.StatusCode != 200 {
				t.Fatal("complete response not captured")
			}
			if row.name == "duplicate nonce" && len(http.Header(f.pendingToken.Header).Values("DPoP-Nonce")) != 2 {
				t.Fatal("headers were lost")
			}
			after, err := x.repo.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			slices.SortFunc(before, func(a, b credential.Record) int { return bytes.Compare(a.Raw, b.Raw) })
			slices.SortFunc(after, func(a, b credential.Record) int { return bytes.Compare(a.Raw, b.Raw) })
			if !reflect.DeepEqual(before, after) {
				t.Fatal("rotation changed original records")
			}
			for _, record := range before {
				current, ok, err := x.repo.LookupGrant(t.Context(), record.Dataset)
				if err != nil || !ok || !slices.Equal(current.Datasets, original.Datasets) || current.KeyID != original.KeyID {
					t.Fatalf("membership/key changed: %v", err)
				}
				if row.persisted {
					grant, err := decodeRefreshGrant(current.Value)
					if err != nil || grant.Token != "rotated-refresh" || !reflect.DeepEqual(grant.Targets, first.targets) {
						t.Fatal("rotation lost original authority", err)
					}
				} else if !reflect.DeepEqual(current, original) {
					t.Fatal("uninterpretable response changed stored grant")
				}
			}
			if keys, err := x.repo.ListPendingKeyDeletions(t.Context()); err != nil || len(keys) != 0 {
				t.Fatal("response retired a live DPoP key", err)
			}
			if _, err := x.keys.Sign(t.Context(), first.dpop.ID, first.dpop.Algorithm, []byte("retained")); err != nil {
				t.Fatal(err)
			}
			checkpoint, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			now := x.client.options.Now
			x.client.options.Now = func() time.Time { panic("pure restore called clock") }
			restored, err := x.client.Restore(checkpoint)
			if err != nil {
				t.Fatal(err)
			}
			if restored.pendingToken == nil || !bytes.Equal(restored.pendingToken.Body, x.tokenBody) {
				t.Fatal("checkpoint lost received token evidence")
			}
			again, err := restored.Checkpoint()
			if err != nil || !bytes.Equal(checkpoint, again) {
				t.Fatal("pending response did not round trip", err)
			}
			x.client.options.Now = now
			if row.want != nil || row.name == "zero expiry" {
				beforeCalls := len(x.tokenForms)
				err = restored.RequestCredentials(t.Context())
				want := row.want
				if row.name == "zero expiry" {
					want = ErrState
				}
				if !errors.Is(err, want) || len(x.tokenForms) != beforeCalls || x.credentialCalls != 2 {
					t.Fatalf("recovery sent spent token/resource: %v", err)
				}
			}
			if row.name == "narrowed" {
				x.token["authorization_details"] = details("a")
				x.tokenBody = nil
				next, err := x.client.BeginRefresh(t.Context(), dataset)
				if err != nil {
					t.Fatal(err)
				}
				if got := x.tokenForms[len(x.tokenForms)-1].Get("refresh_token"); got != "rotated-refresh" {
					t.Fatalf("later refresh sent %q", got)
				}
				if err := next.RequestCredentials(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestRefreshCommitReplyRecovery(t *testing.T) {
	x := newIssuanceFixture(t)
	_, dataset := refreshDataset(t, x)
	fault := &refreshWriteFault{Repository: x.repo, fail: true, commit: true}
	options := x.walletOptions
	options.Repository = fault
	w, err := wallet.New(options)
	if err != nil {
		t.Fatal(err)
	}
	replaceIssuances(x.client, w.Issuances())
	x.token["refresh_token"] = "committed"
	f, err := x.client.BeginRefresh(t.Context(), dataset)
	if err != nil || f.pendingToken.Version == 0 {
		t.Fatalf("exact-current reconciliation: %v", err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	f, err = x.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(x.tokenForms) != 2 || x.credentialCalls != 2 {
		t.Fatal("recovery repeated token transmission")
	}
}

func TestTokenDeadlineUsesRequestStart(t *testing.T) {
	for _, lifetime := range []any{nil, 0, 60} {
		t.Run(fmt.Sprint(lifetime), func(t *testing.T) {
			x := newIssuanceFixture(t)
			_, dataset := refreshDataset(t, x)
			if lifetime != nil {
				x.token["expires_in"] = lifetime
			}
			start := x.client.options.Now()
			current := start
			x.client.options.Now = func() time.Time { return current }
			transport := x.client.options.HTTPClient.Transport
			x.client.options.HTTPClient.Transport = attestationRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				response, err := transport.RoundTrip(r)
				if r.URL.Path == "/token" {
					current = start.Add(2 * time.Minute)
				}
				return response, err
			})
			f, err := x.client.BeginRefresh(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			deadline := f.tokenExpiresAt
			if lifetime == nil {
				if !deadline.IsZero() || f.tokenExpiry != "unknown" {
					t.Fatal("omitted expiry acquired a lifetime")
				}
			} else {
				if !deadline.Equal(start.Add(time.Duration(fixture.As[int](lifetime)) * time.Second)) {
					t.Fatal("deadline renewed on receipt")
				}
				if err := f.RequestCredentials(t.Context()); !errors.Is(err, ErrState) || x.credentialCalls != 1 {
					t.Fatal("expired token sent resource", err)
				}
			}
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			current = start.Add(24 * time.Hour)
			f, err = x.client.Restore(raw)
			if err != nil || !f.tokenExpiresAt.Equal(deadline) {
				t.Fatal("restore renewed expiry", err)
			}
		})
	}
}

func TestLegacyTokenExpiryProvenance(t *testing.T) {
	for _, version := range []int{1, 2} {
		for _, seconds := range []int64{0, 60} {
			t.Run(fmt.Sprintf("v%d/%d", version, seconds), func(t *testing.T) {
				x := newIssuanceFixture(t)
				f := x.authorized()
				raw, err := f.Checkpoint()
				if err != nil {
					t.Fatal(err)
				}
				var legacy checkpointV2
				if err := json.Unmarshal(raw, &legacy); err != nil {
					t.Fatal(err)
				}
				legacy.Version = version
				legacy.Token.ExpiresIn = seconds
				if seconds > 0 {
					legacy.TokenExpiresAt = x.client.options.Now().Add(time.Minute)
				}
				var value any = legacy
				if version == 1 {
					value = legacy.legacyCheckpoint
				}
				raw, err = jsonv1.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				f, err = x.client.Restore(raw)
				if err != nil {
					t.Fatal(err)
				}
				if f.requestContext.Known {
					t.Fatal("legacy request provenance invented")
				}
				if seconds == 0 {
					if f.tokenExpiry != "legacy_unknown" || !f.tokenExpiresAt.IsZero() {
						t.Fatal("legacy zero reclassified")
					}
					if err := f.RequestCredentials(context.Background()); !errors.Is(err, ErrState) {
						t.Fatal("ambiguous legacy access used", err)
					}
				} else if !f.tokenExpiresAt.Equal(legacy.TokenExpiresAt) {
					t.Fatal("legacy saved estimate changed")
				}
			})
		}
	}
}

func TestRefreshOmittedDetailsUseRequestContext(t *testing.T) {
	for _, route := range []string{"details required", "scope configuration", "unknown scope", "historical configuration"} {
		t.Run(route, func(t *testing.T) {
			x := newAuthorizationFixture(t)
			x.authorization["grant_types_supported"] = []string{authorizationCode, refreshToken}
			x.token["refresh_token"] = "original"
			if route != "details required" {
				fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["scope"] = "degree-scope"
			}
			if route == "historical configuration" {
				delete(x.token, "authorization_details")
			}
			f := x.receiveAuthorization()
			if _, err := f.BeginAuthorization(t.Context()); err != nil {
				t.Fatal(err)
			}
			saved, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			f, err = x.client.Restore(saved)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.ReceiveAuthorizationResponse(t.Context(), x.callback(f)); err != nil {
				t.Fatal(err)
			}
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			dataset := f.issuance.Dataset(f.targets[0].Identifier)
			original, _, err := x.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			x.token["refresh_token"] = "rotated"
			delete(x.token, "authorization_details")
			if route == "unknown scope" {
				x.token["scope"] = "unrequested"
			}
			if route == "historical configuration" {
				x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"new-identifier"}}}
			}
			refreshed, err := x.client.BeginRefresh(t.Context(), dataset)
			if route == "scope configuration" {
				if err != nil {
					t.Fatal(err)
				}
				if err := refreshed.RequestCredentials(t.Context()); err != nil {
					t.Fatal(err)
				}
				body := x.credentialBodies[len(x.credentialBodies)-1]
				if body["identifier"] != "" || body["configuration"] != "degree" || refreshed.issuance.Dataset("") != dataset {
					t.Fatal("scope route reused identifier or changed Dataset")
				}
			} else {
				if !errors.Is(err, ErrMalformed) || refreshed == nil || refreshed.pendingToken.Candidate != nil || x.credentialCalls != 1 {
					t.Fatalf("unsupported addressing used: %v", err)
				}
				current, _, err := x.repo.LookupGrant(t.Context(), dataset)
				if err != nil || !reflect.DeepEqual(current, original) {
					t.Fatal("unsupported mapping changed refresh authority", err)
				}
			}
		})
	}
}

func TestInitialMalformedTokenResponseIsRecoverable(t *testing.T) {
	for _, grant := range []string{preAuthorizedCode, authorizationCode} {
		t.Run(grant, func(t *testing.T) {
			x := newAuthorizationFixture(t)
			x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
			x.token["token_type"], x.token["refresh_token"] = "unsupported", "received-refresh"
			var f *Flow
			var err error
			if grant == authorizationCode {
				f = x.receiveAuthorization()
				if _, err := f.BeginAuthorization(t.Context()); err != nil {
					t.Fatal(err)
				}
				err = f.ReceiveAuthorizationResponse(t.Context(), x.callback(f))
			} else {
				x.authorization["grant_types_supported"] = []string{preAuthorizedCode}
				f, err = x.receive()
				if err != nil {
					t.Fatal(err)
				}
				err = f.RequestToken(t.Context(), "")
			}
			if !errors.Is(err, ErrMalformed) || f.pendingToken == nil || f.pendingToken.Origin != "initial" || !bytes.Contains(f.pendingToken.Body, []byte("received-refresh")) {
				t.Fatal("initial response lost", err)
			}
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			f, err = x.client.Restore(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, ErrMalformed) {
				t.Fatal(err)
			}
			if err := f.RequestToken(t.Context(), ""); !errors.Is(err, ErrState) {
				t.Fatal("code retransmitted", err)
			}
			if len(x.tokenForms) != 1 || x.credentialCalls != 0 || f.unusedDPoP != nil {
				t.Fatal("unresolved initial response had effects")
			}
			if _, err := x.keys.Sign(t.Context(), f.dpop.ID, f.dpop.Algorithm, []byte("protected")); err != nil {
				t.Fatal("received response key deleted", err)
			}
		})
	}
}

func TestReceivedTokenCheckpointRejectsChangedFacts(t *testing.T) {
	x := newIssuanceFixture(t)
	x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a", "b"}}}
	_, dataset := refreshDataset(t, x)
	x.token["expires_in"] = 60
	f, err := x.client.BeginRefresh(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"missing provenance", func(r map[string]any) { delete(r, "RequestContext") }},
		{"missing known flag", func(r map[string]any) { delete(fixture.As[map[string]any](r["RequestContext"]), "Known") }},
		{"unknown context field", func(r map[string]any) { fixture.As[map[string]any](r["RequestContext"])["Future"] = true }},
		{"missing pending context", func(r map[string]any) { delete(fixture.As[map[string]any](r["PendingToken"]), "RequestContext") }},
		{"changed candidate", func(r map[string]any) {
			fixture.As[map[string]any](fixture.As[map[string]any](r["PendingToken"])["Candidate"])["Value"] = "Y2hhbmdlZA=="
		}},
		{"changed selection", func(r map[string]any) {
			fixture.As[map[string]any](fixture.As[[]any](r["Targets"])[0])["Identifier"] = "b"
		}},
		{"renewed deadline", func(r map[string]any) {
			r["TokenExpiresAt"] = x.client.options.Now().Add(time.Hour).Format(time.RFC3339)
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			var rec map[string]any
			if err := jsonv1.Unmarshal(raw, &rec); err != nil {
				t.Fatal(err)
			}
			row.change(rec)
			changed, err := jsonv1.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := x.client.Restore(changed); !errors.Is(err, ErrMalformed) {
				t.Fatalf("changed evidence accepted: %v", err)
			}
		})
	}
}

func TestAmbiguousAuthorizationScopeIsRefused(t *testing.T) {
	x := newAuthorizationFixture(t)
	configs := fixture.As[map[string]any](x.metadata["credential_configurations_supported"])
	fixture.As[map[string]any](configs["degree"])["scope"] = "shared-scope"
	configs["other"] = configs["degree"]
	f, err := x.client.BeginIssuance(t.Context(), IssuanceRequest{CredentialIssuer: x.server.URL, ConfigurationIDs: []string{"degree", "other"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.BeginAuthorization(t.Context()); !errors.Is(err, ErrMalformed) || len(x.tokenForms) != 0 {
		t.Fatal("ambiguous scope authorization accepted", err)
	}
}

func TestRefreshCheckpointEnvelope(t *testing.T) {
	x := newIssuanceFixture(t)
	_, dataset := refreshDataset(t, x)
	f, err := x.client.BeginRefresh(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	f.pendingToken = nil
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name    string
		version int
		context bool
		want    error
	}{
		{"legacy", 0, false, nil}, {"legacy context version", 1, true, nil}, {"legacy DPoP snapshot", 2, true, nil}, {"current", refreshGrantVersion, true, nil}, {"future", 99, true, credential.ErrSchema}, {"legacy context", 0, true, ErrMalformed}, {"missing context", 1, false, ErrMalformed},
	} {
		t.Run(row.name, func(t *testing.T) {
			var saved checkpointV4
			if err := jsonv1.Unmarshal(raw, &saved); err != nil {
				t.Fatal(err)
			}
			var envelope map[string]any
			if err := jsonv1.Unmarshal(raw, &envelope); err != nil {
				t.Fatal(err)
			}
			refresh := fixture.As[map[string]any](envelope["Refresh"])
			refresh["Version"] = row.version
			if row.version == 0 {
				delete(refresh, "Version")
			}
			if row.version < 2 {
				delete(refresh, "DPoPAlgorithms")
				saved.Refresh.DPoPAlgorithms = nil
			}
			if row.version < refreshGrantVersion {
				delete(refresh, "Client")
				saved.Refresh.Client = nil
			}
			saved.Refresh.Version = row.version
			if !row.context {
				delete(refresh, "RequestContext")
				saved.Refresh.RequestContext = nil
			}
			candidate, err := jsonv1.Marshal(envelope)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := x.client.Restore(candidate)
			if row.want != nil {
				if !errors.Is(err, row.want) {
					t.Fatalf("Restore = %v, want %v", err, row.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			again, err := restored.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(candidate, again) {
				var roundtrip checkpointV4
				if err := jsonv1.Unmarshal(again, &roundtrip); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(saved.Refresh, roundtrip.Refresh) {
					t.Fatal("refresh envelope changed")
				}
			}
		})
	}
}

type siblingProofFormat struct{ proofFormat }

func (siblingProofFormat) ID() string { return "sibling-signed" }
func (f siblingProofFormat) Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
	parsed, err := f.proofFormat.Parse(ctx, raw)
	if err != nil {
		return parsed, err
	}
	parsed.Format = f.ID()
	return credential.NewParsedCredential(raw, parsed)
}

func TestRefreshPreservesSiblingMetadataWithoutFormat(t *testing.T) {
	x := newIssuanceFixture(t)
	configs := fixture.As[map[string]any](x.metadata["credential_configurations_supported"])
	other := map[string]any{}
	for k, v := range fixture.As[map[string]any](configs["degree"]) {
		other[k] = v
	}
	other["format"] = "sibling-signed"
	configs["other"] = other
	x.walletOptions.Formats = append(x.walletOptions.Formats, siblingProofFormat{})
	x.walletOptions.CredentialPolicy.Formats = append(x.walletOptions.CredentialPolicy.Formats, "sibling-signed")
	w, err := wallet.New(x.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	replaceIssuances(x.client, w.Issuances())
	x.authorization["grant_types_supported"] = []string{preAuthorizedCode, refreshToken}
	x.authorization["token_endpoint_auth_methods_supported"] = []string{"none"}
	x.token["refresh_token"] = "original"
	x.token["authorization_details"] = []any{
		map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a"}},
		map[string]any{"type": "openid_credential", "credential_configuration_id": "other", "credential_identifiers": []string{"b"}},
	}
	offer := fmt.Sprintf(`{"credential_issuer":%q,"credential_configuration_ids":["degree","other"],"grants":{%q:{"pre-authorized_code":"one-use"}}}`, x.server.URL, preAuthorizedCode)
	f, err := x.client.ReceiveOffer(t.Context(), "openid-credential-offer://?credential_offer="+url.QueryEscape(offer))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	dataset := f.issuance.Dataset("a")
	before, err := x.repo.List(t.Context())
	if err != nil || len(before) != 2 {
		t.Fatal(err)
	}
	x.walletOptions.Formats = []wallet.Format{proofFormat{}}
	x.walletOptions.CredentialPolicy.Formats = []string{"test-signed"}
	w, err = wallet.New(x.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	replaceIssuances(x.client, w.Issuances())
	x.token["refresh_token"] = "rotated"
	x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a"}}}
	refreshed, err := x.client.BeginRefresh(t.Context(), dataset)
	if err != nil {
		t.Fatal(err)
	}
	if len(refreshed.pendingToken.Original.Datasets) != 2 || len(refreshed.pendingToken.Mapping) != 2 {
		t.Fatal("sibling omitted from original mapping")
	}
	current, ok, err := x.repo.LookupGrant(t.Context(), dataset)
	if err != nil || !ok || len(current.Datasets) != 2 {
		t.Fatal("sibling detached", err)
	}
	after, err := x.repo.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range before {
		if !slices.ContainsFunc(after, func(got credential.Record) bool { return reflect.DeepEqual(r, got) }) {
			t.Fatal("original record changed")
		}
	}
	if err := refreshed.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if x.credentialCalls != 3 || x.credentialBodies[2]["identifier"] != "a" {
		t.Fatal("wrong current permission")
	}
}

func TestPreAuthorizedOmittedDetailsProvenance(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprint(legacy), func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.authorization["grant_types_supported"] = []string{preAuthorizedCode, refreshToken}
			x.authorization["token_endpoint_auth_methods_supported"] = []string{"none"}
			x.token["refresh_token"] = "original"
			delete(x.token, "authorization_details")
			f := x.authorized()
			if !slices.Equal(f.requestContext.PreAuthorizedConfigurations, []string{"degree"}) || len(f.requestContext.ScopeConfigurations) != 0 {
				t.Fatal("preauth provenance replaced by scope")
			}
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			f, err = x.client.Restore(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			dataset := f.issuance.Dataset("")
			original, _, err := x.repo.LookupGrant(t.Context(), dataset)
			if err != nil {
				t.Fatal(err)
			}
			if legacy {
				var envelope map[string]any
				if err := jsonv1.Unmarshal(original.Value, &envelope); err != nil {
					t.Fatal(err)
				}
				delete(envelope, "Version")
				delete(envelope, "RequestContext")
				delete(envelope, "DPoPAlgorithms")
				delete(envelope, "Client")
				value, err := jsonv1.Marshal(envelope)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := x.repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: original.ID, Expect: original.Version, ExpectDatasets: original.Datasets, Value: value}); err != nil {
					t.Fatal(err)
				}
				original, _, err = x.repo.LookupGrant(t.Context(), dataset)
				if err != nil {
					t.Fatal(err)
				}
			}
			x.token["refresh_token"] = "rotated"
			refreshed, err := x.client.BeginRefresh(t.Context(), dataset)
			if legacy {
				if !errors.Is(err, ErrMalformed) || refreshed == nil || refreshed.pendingToken == nil || refreshed.pendingToken.Candidate != nil {
					t.Fatalf("legacy inferred authority: %v", err)
				}
				current, _, err := x.repo.LookupGrant(t.Context(), dataset)
				if err != nil || !reflect.DeepEqual(original, current) {
					t.Fatal("legacy grant changed", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			raw, err = refreshed.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			refreshed, err = x.client.Restore(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := refreshed.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			body := x.credentialBodies[len(x.credentialBodies)-1]
			if body["identifier"] != "" || body["configuration"] != "degree" {
				t.Fatal("preauth reused an identifier")
			}
		})
	}
}
