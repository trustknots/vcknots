package oid4vci

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage/bolt"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/issuance"
)

type terminalReplyRepository struct {
	wallet.Repository
	loseAdd, loseEnd, loseAck bool
	adds, ends, acks          int
	cause                     error
}

func (r *terminalReplyRepository) Add(ctx context.Context, records []credential.Record, grant wallet.GrantWrite, id issuance.ID) (uint64, error) {
	r.adds++
	version, err := r.Repository.Add(ctx, records, grant, id)
	if err == nil && r.loseAdd {
		r.loseAdd = false
		return 0, fmt.Errorf("%w: %w", wallet.ErrUnavailable, r.cause)
	}
	return version, err
}

func (r *terminalReplyRepository) PutIssuanceEnd(ctx context.Context, input wallet.IssuanceEndRequest) (wallet.IssuanceEnd, error) {
	r.ends++
	end, err := r.Repository.PutIssuanceEnd(ctx, input)
	if err == nil && r.loseEnd {
		r.loseEnd = false
		return end, fmt.Errorf("%w: %w", wallet.ErrUnavailable, r.cause)
	}
	return end, err
}

func (r *terminalReplyRepository) AcknowledgeIssuanceKeyDeletions(ctx context.Context, keys wallet.IssuanceKeyDeletions) error {
	r.acks++
	err := r.Repository.AcknowledgeIssuanceKeyDeletions(ctx, keys)
	if err == nil && r.loseAck {
		r.loseAck = false
		return fmt.Errorf("%w: %w", wallet.ErrUnavailable, r.cause)
	}
	return err
}

func restoreTerminalFlow(t *testing.T, f *Flow) *Flow {
	t.Helper()
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal("checkpoint after error", err)
	}
	now := f.client.options.Now
	f.client.options.Now = func() time.Time { panic("Restore called clock") }
	restored, err := f.client.Restore(raw)
	f.client.options.Now = now
	if err != nil {
		t.Fatal("restore after error", err)
	}
	again, err := restored.Checkpoint()
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("recovery evidence did not round trip", err)
	}
	return restored
}

func TestTerminalReplyRecoveryContinuesTargets(t *testing.T) {
	for _, backend := range []string{"mem", "bolt"} {
		t.Run(backend, func(t *testing.T) {
			for _, loss := range []string{"first Add", "first Add without terminal", "first Add without verified record", "decision", "decision live token", "key acknowledgment"} {
				t.Run(loss, func(t *testing.T) {
					x := newIssuanceFixture(t)
					var reopen func()
					if backend == "bolt" {
						path := filepath.Join(t.TempDir(), "wallet.db")
						db, err := bolt.Open(path)
						if err != nil {
							t.Fatal(err)
						}
						x.repo = db
						t.Cleanup(func() {
							if err := db.Close(); err != nil {
								t.Error(err)
							}
						})
						reopen = func() {
							if err := db.Close(); err != nil {
								t.Fatal(err)
							}
							db, err = bolt.Open(path)
							if err != nil {
								t.Fatal(err)
							}
							x.repo = db
						}
					}
					n := enableNotifications(x)
					x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
					x.token["token_type"] = "DPoP"
					x.token["expires_in"] = 1
					x.token["refresh_token"] = "original-refresh"
					x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a", "b"}}}
					repo := &terminalReplyRepository{Repository: x.repo, cause: errors.New("reply lost"), loseAdd: strings.HasPrefix(loss, "first Add"), loseEnd: strings.HasPrefix(loss, "decision"), loseAck: loss == "key acknowledgment"}
					x.walletOptions.Repository = repo
					if loss == "key acknowledgment" {
						x.client.options.BatchSize = 2
						base := x.server.Config.Handler
						x.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							if r.URL.Path != "/credential" {
								base.ServeHTTP(w, r)
								return
							}
							recorder := httptest.NewRecorder()
							base.ServeHTTP(recorder, r)
							var body map[string]any
							if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
								t.Error(err)
								return
							}
							body["credentials"] = fixture.As[[]any](body["credentials"])[:1]
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(recorder.Code)
							x.write(w, body)
						})
					}
					w, err := wallet.New(x.walletOptions)
					if err != nil {
						t.Fatal(err)
					}
					replaceIssuances(x.client, w.Issuances())
					f := x.authorized()
					dpop := *f.dpop
					token := bytes.Clone(f.pendingToken.Body)
					if err := f.RequestCredentials(t.Context()); !errors.Is(err, repo.cause) || f.pendingBatch == nil || f.issuance.State() != issuance.StateStarted || f.targetIndex != 0 || len(f.targets) != 2 {
						t.Fatal("lost reply discarded continuation", err)
					}
					if strings.HasPrefix(loss, "first Add") && loss != "first Add without terminal" {
						assertLegacyStartedPending(t, f)
						copy, err := issuance.Restore(f.issuance.Record())
						if err != nil {
							t.Fatal(err)
						}
						if _, err := w.Issuances().Complete(t.Context(), copy); err != nil {
							t.Fatal(err)
						}
						if loss == "first Add without verified record" {
							beforeVerification := f.issuance.Record()
							beforeVerification.Issued, beforeVerification.CredentialIdentifier = nil, ""
							f.issuance, err = issuance.Restore(beforeVerification)
							if err != nil {
								t.Fatal(err)
							}
						}
					}
					if loss == "first Add without terminal" {
						if _, ok, err := x.repo.LookupIssuanceEnd(t.Context(), f.issuance.ID()); err != nil || ok {
							t.Fatal("first Add loss created a terminal decision", err)
						}
					}
					if loss == "key acknowledgment" {
						refs := f.issuance.BoundKeys()
						if len(refs) != 2 {
							t.Fatal("missing unused holder key")
						}
						if _, err := x.keys.Sign(t.Context(), refs[1].ID, refs[1].Algorithm, []byte("unused")); !errors.Is(err, key.ErrInvalidated) {
							t.Fatal("acknowledgment preceded external key deletion", err)
						}
					}
					if reopen != nil {
						reopen()
						repo.Repository = x.repo
					}
					f = restoreTerminalFlow(t, f)
					beforeCalls, beforeAdds := x.credentialCalls, repo.adds
					expectedAdds := beforeAdds
					if loss == "first Add without terminal" {
						expectedAdds++
					}
					if loss != "decision live token" && loss != "first Add without terminal" {
						x.client.options.Now = func() time.Time { return fixture.Now.Add(time.Hour) }
					}
					err = f.RequestCredentials(t.Context())
					if x.credentialCalls != beforeCalls || repo.adds != expectedAdds || len(n.notices) != 0 || f.pendingToken == nil || !bytes.Equal(token, f.pendingToken.Body) {
						t.Fatalf("recovery replayed effects or lost token evidence: credential calls=%d/%d Add=%d/%d notices=%d cursor=%d version=%d pending=%t token=%t", x.credentialCalls, beforeCalls, repo.adds, expectedAdds, len(n.notices), f.targetIndex, f.grantVersion, f.pendingBatch != nil, f.pendingToken != nil && bytes.Equal(token, f.pendingToken.Body))
					}
					if f.dpop == nil || f.dpop.ID != dpop.ID {
						t.Fatal("recovery changed the DPoP key reference")
					}
					if _, err := x.keys.Sign(t.Context(), dpop.ID, dpop.Algorithm, []byte("retained token authority")); err != nil {
						t.Fatal("recovery deleted the referenced DPoP key", err)
					}
					if loss == "first Add without verified record" {
						if !errors.Is(err, wallet.ErrUnavailable) || f.grantVersion != 0 || f.terminalRecovery != nil || f.pendingBatch == nil || f.issuance.State() != issuance.StateStarted || f.targetIndex != 0 || len(f.targets) != 2 {
							t.Fatal("missing verified record did not remain unresolved", err)
						}
						original := f.issuance.Record()
						f = restoreTerminalFlow(t, f)
						if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || !reflect.DeepEqual(original, f.issuance.Record()) || f.pendingBatch == nil || repo.adds != expectedAdds {
							t.Fatal("missing verified record lost saved evidence", err)
						}
						return
					}
					if strings.HasPrefix(loss, "first Add") {
						if !errors.Is(err, wallet.ErrUnavailable) || f.grantVersion != 0 || f.terminalRecovery == nil || f.pendingBatch == nil || f.targetIndex != 0 || len(f.targets) != 2 {
							t.Fatal("unknown original Add version became success", err)
						}
						assertTerminalCheckpointRelations(t, f)
						original := f.terminalRecovery.Record
						f = restoreTerminalFlow(t, f)
						if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || f.targetIndex != 0 || !reflect.DeepEqual(original, f.terminalRecovery.Record) || repo.adds != expectedAdds {
							t.Fatal("unresolved recovery changed evidence", err)
						}
						return
					}
					if err != nil || f.targetIndex != 1 || f.pendingBatch != nil || f.terminalRecovery != nil || f.issuance != nil || f.stage != authorized {
						t.Fatal("known completion did not advance exactly once", err)
					}
					f = restoreTerminalFlow(t, f)
					x.client.options.Now = func() time.Time { return fixture.Now }
					if err := f.RequestCredentials(t.Context()); err != nil || f.targetIndex != 2 || f.stage != ended || x.credentialCalls != beforeCalls+1 || len(n.notices) != 1 {
						t.Fatal("remaining target did not continue", err)
					}
					restoreTerminalFlow(t, f)
				})
			}
		})
	}
}

func TestFreshPendingRetryContinuesTargets(t *testing.T) {
	for _, shared := range []bool{false, true} {
		for _, expired := range []bool{false, true} {
			t.Run(fmt.Sprintf("shared=%t/expired=%t", shared, expired), func(t *testing.T) {
				x := newIssuanceFixture(t)
				x.token["expires_in"] = 1
				x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a", "b"}}}
				if shared {
					x.token["refresh_token"] = "original-refresh"
				}
				x.walletOptions.Repository = &retryAddRepository{Repository: x.repo, fail: true}
				w, err := wallet.New(x.walletOptions)
				if err != nil {
					t.Fatal(err)
				}
				replaceIssuances(x.client, w.Issuances())
				f := x.authorized()
				if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrUnavailable) || f.pendingBatch == nil || x.credentialCalls != 1 {
					t.Fatal("missing retryable received batch", err)
				}
				f = restoreTerminalFlow(t, f)
				if expired {
					x.client.options.Now = func() time.Time { return fixture.Now.Add(time.Hour) }
				}
				err = f.RequestCredentials(t.Context())
				if expired {
					if !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "access token expired") || x.credentialCalls != 1 || f.targetIndex != 1 || f.pendingBatch != nil {
						t.Fatal("fresh retry bypassed next-target expiry admission", err)
					}
				} else if err != nil || x.credentialCalls != 2 || f.targetIndex != 2 || f.stage != ended || x.stored() != 2 {
					t.Fatal("fresh pending retry stopped before remaining target", err)
				}
				if shared {
					records, err := x.repo.List(t.Context())
					if err != nil || len(records) == 0 {
						t.Fatal("missing stored first target", err)
					}
					grant, ok, err := x.repo.LookupGrant(t.Context(), records[0].Dataset)
					if err != nil || !ok || grant.Version != f.grantVersion || len(grant.Datasets) != f.targetIndex {
						t.Fatal("fresh retry lost original shared grant version or membership", grant, err)
					}
				}
				restoreTerminalFlow(t, f)
			})
		}
	}
}

func TestDeferredTerminalReplyRecovery(t *testing.T) {
	d := newDeferredFixture(t)
	repo := &terminalReplyRepository{Repository: d.repo, loseEnd: true, cause: errors.New("deferred reply lost")}
	d.walletOptions.Repository = repo
	w, err := wallet.New(d.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	replaceIssuances(d.client, w.Issuances())
	f := d.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.now = f.NextAttemptAt()
	if err := f.RequestDeferredCredential(t.Context()); !errors.Is(err, repo.cause) || f.pendingBatch == nil {
		t.Fatal(err)
	}
	f = restoreTerminalFlow(t, f)
	polls := d.polls
	d.now = d.now.Add(time.Hour)
	if err := f.RequestDeferredCredential(t.Context()); err != nil || f.stage != ended || d.polls != polls || repo.adds != 1 {
		t.Fatal("recovery polled consumed transaction", err)
	}
	restoreTerminalFlow(t, f)
}

func TestUnknownAddVersionWithoutFollowingGrant(t *testing.T) {
	for _, scenario := range []string{"last target", "no grant"} {
		t.Run(scenario, func(t *testing.T) {
			x := newIssuanceFixture(t)
			n := enableNotifications(x)
			ids := []string{"a", "b"}
			if scenario == "last target" {
				ids = ids[:1]
				x.token["refresh_token"] = "refresh"
			} else {
				delete(x.token, "refresh_token")
			}
			x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": ids}}
			repo := &terminalReplyRepository{Repository: x.repo, loseAdd: true, cause: errors.New("lost Add version")}
			x.walletOptions.Repository = repo
			w, err := wallet.New(x.walletOptions)
			if err != nil {
				t.Fatal(err)
			}
			replaceIssuances(x.client, w.Issuances())
			f := x.authorized()
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, repo.cause) {
				t.Fatal(err)
			}
			copy, err := issuance.Restore(f.issuance.Record())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Issuances().Complete(t.Context(), copy); err != nil {
				t.Fatal(err)
			}
			f = restoreTerminalFlow(t, f)
			if err := f.RequestCredentials(t.Context()); err != nil || f.targetIndex != 1 || repo.adds != 1 || x.credentialCalls != 1 || len(n.notices) != 0 {
				t.Fatal("unnecessary version blocked local completion", err)
			}
			f = restoreTerminalFlow(t, f)
			if scenario == "no grant" {
				if err := f.RequestCredentials(t.Context()); err != nil || f.targetIndex != 2 || x.credentialCalls != 2 {
					t.Fatal("unassociated remaining target blocked", err)
				}
			}
		})
	}
}

func TestOppositeTerminalKeepsPendingTargets(t *testing.T) {
	x := newIssuanceFixture(t)
	n := enableNotifications(x)
	x.token["refresh_token"] = "refresh"
	x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a", "b"}}}
	repo := &terminalReplyRepository{Repository: x.repo, loseAdd: true, cause: errors.New("reply lost")}
	x.walletOptions.Repository = repo
	w, err := wallet.New(x.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	replaceIssuances(x.client, w.Issuances())
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, repo.cause) {
		t.Fatal(err)
	}
	copy, err := issuance.Restore(f.issuance.Record())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Issuances().Fail(t.Context(), copy, errors.New("other terminal command")); err != nil {
		t.Fatal(err)
	}
	pending := f.issuance.Record()
	f = restoreTerminalFlow(t, f)
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, issuance.ErrTransition) || f.targetIndex != 0 || len(f.targets) != 2 || f.pendingBatch == nil || !reflect.DeepEqual(pending, f.issuance.Record()) || repo.adds != 1 || x.credentialCalls != 1 || len(n.notices) != 0 {
		t.Fatal("opposite decision discarded continuation or replayed effects", err)
	}
	restoreTerminalFlow(t, f)
}

func TestFailedReconciliationRetainsTargetEvidence(t *testing.T) {
	x := newIssuanceFixture(t)
	n := enableNotifications(x)
	x.token["refresh_token"] = "refresh"
	x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a", "b"}}}
	repo := &terminalReplyRepository{Repository: x.repo, loseAdd: true, cause: errors.New("reply lost")}
	x.walletOptions.Repository = repo
	w, err := wallet.New(x.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	replaceIssuances(x.client, w.Issuances())
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, repo.cause) {
		t.Fatal(err)
	}
	token := bytes.Clone(f.pendingToken.Body)
	copy, err := issuance.Restore(f.issuance.Record())
	if err != nil {
		t.Fatal(err)
	}
	for _, issued := range copy.Record().Issued {
		stored, err := x.repo.Get(t.Context(), issued.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := x.repo.Delete(t.Context(), issued.ID, stored.AddedVersion); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Issuances().Complete(t.Context(), copy); !errors.Is(err, wallet.ErrNotFound) {
		t.Fatal(err)
	}
	f = restoreTerminalFlow(t, f)
	x.client.options.Now = func() time.Time { return fixture.Now.Add(time.Hour) }
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, wallet.ErrNotFound) || f.stage != ended || f.issuance.State() != issuance.StateFailed || f.targetIndex != 0 || len(f.targets) != 2 || f.pendingBatch != nil || f.terminalRecovery != nil || f.pendingToken == nil || !bytes.Equal(token, f.pendingToken.Body) || repo.adds != 1 || x.credentialCalls != 1 || len(n.notices) != 0 {
		t.Fatal("failed reconciliation changed target evidence or replayed effects", err)
	}
	restoreTerminalFlow(t, f)
}

func TestFailedReplyBeforeBatchVerification(t *testing.T) {
	x := newIssuanceFixture(t)
	n := enableNotifications(x)
	x.authorization["dpop_signing_alg_values_supported"] = []string{"ES256"}
	x.token["token_type"] = "DPoP"
	x.token["refresh_token"] = "refresh"
	x.token["authorization_details"] = []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "degree", "credential_identifiers": []string{"a", "b"}}}
	x.revoked = true
	repo := &terminalReplyRepository{Repository: x.repo, loseEnd: true, cause: errors.New("failed decision reply lost")}
	x.walletOptions.Repository = repo
	w, err := wallet.New(x.walletOptions)
	if err != nil {
		t.Fatal(err)
	}
	replaceIssuances(x.client, w.Issuances())
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, repo.cause) || f.issuance.State() != issuance.StateStarted || len(f.issuance.Record().Issued) != 0 || f.pendingBatch == nil {
		t.Fatal("failed decision lost pending response", err)
	}
	token := bytes.Clone(f.pendingToken.Body)
	dpop := *f.dpop
	f = restoreTerminalFlow(t, f)
	x.client.options.Now = func() time.Time { return fixture.Now.Add(time.Hour) }
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, issuance.ErrTransition) || f.stage != ended || f.issuance.State() != issuance.StateFailed || f.targetIndex != 0 || len(f.targets) != 2 || f.pendingBatch != nil || f.terminalRecovery != nil || f.pendingToken == nil || !bytes.Equal(token, f.pendingToken.Body) || repo.adds != 0 || x.credentialCalls != 1 || len(n.notices) != 0 {
		t.Fatal("unverified failure did not resolve from terminal facts", err)
	}
	if f.dpop == nil || f.dpop.ID != dpop.ID {
		t.Fatal("failed recovery changed DPoP reference")
	}
	if _, err := x.keys.Sign(t.Context(), dpop.ID, dpop.Algorithm, []byte("unused key probe")); !errors.Is(err, key.ErrInvalidated) {
		t.Fatal("terminal decision did not retire the key of the uncommitted grant", err)
	}
	restoreTerminalFlow(t, f)
}

func assertTerminalCheckpointRelations(t *testing.T, f *Flow) {
	t.Helper()
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name   string
		want   error
		mutate func(*checkpointV4)
	}{
		{"cursor", ErrMalformed, func(r *checkpointV4) { r.TerminalRecovery.TargetIndex++ }},
		{"identity", ErrMalformed, func(r *checkpointV4) { r.TerminalRecovery.Record.ID += "other" }},
		{"batch bytes", wallet.ErrConflict, func(r *checkpointV4) { r.PendingBatch.Credentials[0] = []byte("different") }},
		{"missing batch", ErrMalformed, func(r *checkpointV4) { r.PendingBatch = nil }},
		{"wrong preterminal state", ErrMalformed, func(r *checkpointV4) { r.TerminalRecovery.Record.State = issuance.StateCompleted }},
		{"unknown version", credential.ErrSchema, func(r *checkpointV4) { r.Version = 99 }},
	} {
		t.Run(row.name, func(t *testing.T) {
			var saved checkpointV7
			if err := jsonv1.Unmarshal(raw, &saved); err != nil {
				t.Fatal(err)
			}
			valid, err := jsonv1.Marshal(saved)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.client.Restore(valid); err != nil {
				t.Fatal("valid counterpart", err)
			}
			row.mutate(&saved.checkpointV4)
			invalid, err := jsonv1.Marshal(saved)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.client.Restore(invalid); !errors.Is(err, row.want) {
				t.Fatalf("invalid terminal continuation %s: %v", row.name, err)
			}
		})
	}
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}
	delete(members, "TerminalRecovery")
	missing, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.Restore(missing); !errors.Is(err, ErrMalformed) {
		t.Fatal("v4 recovery slot presence ignored", err)
	}
	members["Version"] = []byte("3")
	for _, name := range []string{"FlowID", "RequestedKeys", "LegacyKeys"} {
		delete(members, name)
	}
	legacy, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.Restore(legacy); !errors.Is(err, ErrMalformed) {
		t.Fatal("legacy terminal plus pending was repaired by guessing", err)
	}
}

func assertLegacyStartedPending(t *testing.T, f *Flow) {
	t.Helper()
	raw, err := f.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}
	delete(members, "TerminalRecovery")
	members["Version"] = []byte("3")
	for _, name := range []string{"FlowID", "RequestedKeys", "LegacyKeys"} {
		delete(members, name)
	}
	legacy, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := f.client.Restore(legacy)
	if err != nil || restored.pendingBatch == nil || restored.targetIndex != f.targetIndex || !reflect.DeepEqual(restored.targets, f.targets) || !reflect.DeepEqual(restored.issuance.Record(), f.issuance.Record()) || restored.grantVersion != 0 {
		t.Fatal("valid v3 pending evidence was lost", err)
	}
}
