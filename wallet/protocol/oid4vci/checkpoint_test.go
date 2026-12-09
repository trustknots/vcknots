package oid4vci

import (
	"context"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/fixture"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

func TestFlowCheckpointResume(t *testing.T) {
	for _, s := range []stage{offered, authorizing, authorized, outcomeUnknown, ended} {
		for _, is := range []issuance.State{0, issuance.StateStarted, issuance.StateDeferred, issuance.StateCompleted, issuance.StateFailed} {
			t.Run(fmt.Sprintf("stage=%d/issuance=%d", s, is), func(t *testing.T) {
				x := newIssuanceFixture(t)
				f := x.authorized()
				if s == authorizing {
					a := newAuthorizationFixture(t)
					x = a.issuanceFixture
					f = a.receiveAuthorization()
					if _, err := f.BeginAuthorization(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				f.stage = s
				f.issuance = flowIssuance(t, is)
				if is == issuance.StateDeferred && s == authorized {
					f.transactionID = "deferred-transaction"
					f.metadata.DeferredEndpoint = x.server.URL + "/deferred"
				}
				if f.issuance != nil {
					rec := f.issuance.Record()
					rec.CredentialIssuer = x.server.URL
					var err error
					f.issuance, err = issuance.Restore(rec)
					if err != nil {
						t.Fatal(err)
					}
				}
				raw, err := f.Checkpoint()
				if err != nil {
					t.Fatal(err)
				}
				restored, err := x.client.Restore(raw)
				if err != nil {
					t.Fatal(err)
				}
				again, err := restored.Checkpoint()
				if err != nil {
					t.Fatal(err)
				}
				if string(raw) != string(again) {
					t.Fatalf("checkpoint changed:\n%s\n%s", raw, again)
				}
				if restored.stage != s || (restored.issuance != nil && restored.issuance.State() != is) {
					t.Fatal("state lost")
				}
				var rec map[string]any
				if err := json.Unmarshal(raw, &rec); err != nil {
					t.Fatal(err)
				}
				rec["Version"] = float64(checkpointVersion + 1)
				rec["NewVersionField"] = "new"
				unknown, err := json.Marshal(rec)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := x.client.Restore(unknown); !errors.Is(err, credential.ErrSchema) {
					t.Fatalf("unknown version: %v", err)
				}
			})
		}
	}
}

func TestDevelopmentFlowCheckpointsAreRefused(t *testing.T) {
	x := newIssuanceFixture(t)
	f := x.authorized()
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]jsonv1.RawMessage
	if err := jsonv1.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}
	if string(members["Version"]) != "1" {
		t.Fatalf("checkpoint revision = %s, want 1", members["Version"])
	}
	for version := range 9 {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			doc := make(map[string]jsonv1.RawMessage, len(members))
			for name, value := range members {
				doc[name] = value
			}
			doc["Version"] = jsonv1.RawMessage(fmt.Sprint(version))
			want := credential.ErrSchema
			if version == 1 {
				// The earliest development format had the same number but no
				// identity or evidence of the captured request.
				for _, name := range []string{"FlowID", "RequestContext", "TokenExpiry", "GrantVersion", "TerminalRecovery"} {
					delete(doc, name)
				}
				want = ErrMalformed
			}
			candidate, err := jsonv1.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := x.client.Restore(candidate); !errors.Is(err, want) {
				t.Fatalf("Restore = %v, want %v", err, want)
			}
		})
	}
}

func TestUnusedDPoPCheckpointValidation(t *testing.T) {
	x := newIssuanceFixture(t)
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.token["token_type"], x.token["refresh_token"] = "DPoP", "unused-refresh"
	f := x.authorized()
	x.useGrantKeyStore(grantKeyDeletionFailure{AllocatingStore: x.keys.AllocatingStore})
	x.refusal = "invalid_credential_request"
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*checkpoint)
	}{
		{"offered", func(r *checkpoint) { r.Stage = offered }},
		{"authorized", func(r *checkpoint) { r.Stage = authorized }},
		{"ended", func(r *checkpoint) { r.Stage = ended }},
		{"started issuance", func(r *checkpoint) {
			rec := flowIssuance(t, issuance.StateStarted).Record()
			rec.CredentialIssuer = x.server.URL
			r.Issuance = &rec
		}},
		{"missing key", func(r *checkpoint) { r.DPoP = nil }},
		{"different key", func(r *checkpoint) { r.UnusedDPoP.ID = "another-key" }},
		{"empty key", func(r *checkpoint) { r.UnusedDPoP.ID = "" }},
		{"unknown algorithm", func(r *checkpoint) { r.DPoP.Algorithm = "unknown" }},
		{"shared grant", func(r *checkpoint) { r.TargetIndex = 1; r.Token.RefreshToken = "shared" }},
		{"refresh kind", func(r *checkpoint) { r.View.Grant = refreshToken }},
		{"deferred transaction", func(r *checkpoint) { r.TransactionID = "transaction" }},
		{"pending batch", func(r *checkpoint) { r.PendingBatch = &wallet.Batch{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			var rec checkpoint
			if err := jsonv1.Unmarshal(raw, &rec); err != nil {
				t.Fatal(err)
			}
			test.mutate(&rec)
			invalid, err := jsonv1.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := x.client.Restore(invalid); !errors.Is(err, ErrMalformed) {
				t.Fatalf("inconsistent cleanup accepted: %v", err)
			}
		})
	}
	var withoutMarker checkpoint
	if err := jsonv1.Unmarshal(raw, &withoutMarker); err != nil {
		t.Fatal(err)
	}
	withoutMarker.UnusedDPoP = nil
	unmarked, err := jsonv1.Marshal(withoutMarker)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := x.client.Restore(unmarked)
	if err != nil {
		t.Fatal(err)
	}
	x.useGrantKeyStore(x.keys)
	if err := restored.RequestCredentials(t.Context()); !errors.Is(err, ErrState) {
		t.Fatalf("terminal state inferred cleanup: %v", err)
	}
	if _, err := x.keys.Sign(t.Context(), f.dpop.ID, f.dpop.Algorithm, []byte("no marker")); err != nil {
		t.Fatal("unclassified key deleted", err)
	}

	o := x.walletOptions
	o.Repository, o.Keys = struct{ wallet.Repository }{}, struct{ key.AllocatingStore }{}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	x.client.issuances, x.client.options.Keys = w.Issuances(), struct{ key.Store }{}
	x.client.options.Now = func() time.Time { panic("checkpoint called clock") }
	x.client.options.HTTPClient.Transport = attestationRoundTripFunc(func(*http.Request) (*http.Response, error) {
		panic("checkpoint made HTTP request")
	})
	pure, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored, err = x.client.Restore(pure)
	if err != nil {
		t.Fatal(err)
	}
	again, err := restored.Checkpoint()
	if err != nil || string(pure) != string(again) {
		t.Fatalf("pure checkpoint changed: %v", err)
	}
}

func TestAuthorizedCheckpointContinues(t *testing.T) {
	x := newIssuanceFixture(t)
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.token["token_type"] = "DPoP"
	f := x.authorized()
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := x.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if x.stored() != 1 || len(x.tokenForms) != 1 {
		t.Fatalf("stored=%d tokens=%d", x.stored(), len(x.tokenForms))
	}
	if err := restored.RequestCredentials(t.Context()); !errors.Is(err, ErrState) {
		t.Fatalf("terminal resend: %v", err)
	}
}

func TestCheckpointKeepsTokenIdentityAndExpiry(t *testing.T) {
	x := newIssuanceFixture(t)
	x.client.options.ClientID = " client:id "
	x.authorization["token_endpoint_auth_methods_supported"] = []string{"none"}
	x.token["expires_in"] = 60
	f := x.authorized()
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	x.client.options.ClientID = "different"
	restored, err := x.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if x.proofs[0]["iss"] != " client:id " {
		t.Fatalf("proof identity changed: %v", x.proofs[0])
	}
	expired, err := x.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	x.client.options.Now = func() time.Time { return fixture.Now.Add(time.Minute) }
	calls := x.credentialCalls
	if err := expired.RequestCredentials(t.Context()); !errors.Is(err, ErrState) || x.credentialCalls != calls {
		t.Fatalf("expired token sent: err=%v calls=%d", err, x.credentialCalls)
	}
}

func TestOfferedCheckpointContinues(t *testing.T) {
	x := newIssuanceFixture(t)
	f, err := x.receive()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	var changed checkpoint
	if err := jsonv1.Unmarshal(raw, &changed); err != nil {
		t.Fatal(err)
	}
	changed.View.Configurations[0].Format = "mso_mdoc"
	inconsistent, err := jsonv1.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.client.Restore(inconsistent); !errors.Is(err, ErrMalformed) {
		t.Fatalf("checkpoint described a format different from issuer metadata: %v", err)
	}
	restored, err := x.client.Restore(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.RequestToken(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if err := restored.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if x.stored() != 1 {
		t.Fatalf("stored=%d", x.stored())
	}
}

type retryAddRepository struct {
	wallet.Repository
	fail bool
}

func (r *retryAddRepository) Add(ctx context.Context, records []credential.Record, grant wallet.GrantWrite, id issuance.ID) (uint64, error) {
	if r.fail {
		r.fail = false
		return 0, wallet.ErrUnavailable
	}
	return r.Repository.Add(ctx, records, grant, id)
}

func TestReceivedBatchRetryDoesNotReissue(t *testing.T) {
	for _, restore := range []bool{false, true} {
		t.Run(fmt.Sprint(restore), func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.token["expires_in"] = 1
			repo := &retryAddRepository{Repository: x.repo, fail: true}
			x.walletOptions.Repository = repo
			w, err := wallet.New(x.walletOptions)
			if err != nil {
				t.Fatal(err)
			}
			replaceIssuances(x.client, w.Issuances())
			f := x.authorized()
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || f.issuance.State() != issuance.StateStarted || f.stage != authorized {
				t.Fatalf("err=%v state=%v stage=%v", err, f.issuance.State(), f.stage)
			}
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			var before struct{ PendingBatch *wallet.Batch }
			if err := json.Unmarshal(raw, &before); err != nil || before.PendingBatch == nil || len(before.PendingBatch.Credentials) != 1 {
				t.Fatalf("pending response lost: %v, %+v", err, before)
			}
			x.client.options.Now = func() time.Time { return fixture.Now.Add(time.Hour) }
			if restore {
				f, err = x.client.Restore(raw)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := f.RequestCredentials(t.Context()); err != nil {
				t.Fatal(err)
			}
			if x.stored() != 1 || x.credentialCalls != 1 || len(x.tokenForms) != 1 {
				t.Fatalf("stored=%d credential calls=%d tokens=%d", x.stored(), x.credentialCalls, len(x.tokenForms))
			}
			raw, err = f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			var after struct{ PendingBatch *wallet.Batch }
			if err := json.Unmarshal(raw, &after); err != nil || after.PendingBatch != nil {
				t.Fatalf("completed response retained: %v, %+v", err, after)
			}
		})
	}
}
