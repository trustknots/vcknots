package oid4vci

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

type notificationFixture struct {
	*issuanceFixture
	base      http.Handler
	status    int
	echoError bool
	id        string
	notices   []map[string]any
}

func enableNotifications(x *issuanceFixture) *notificationFixture {
	n := &notificationFixture{issuanceFixture: x, base: x.server.Config.Handler, status: http.StatusNoContent}
	x.metadata["notification_endpoint"] = x.server.URL + "/notification"
	x.server.Config.Handler = http.HandlerFunc(n.serve)
	return n
}

func (n *notificationFixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/notification":
		var body map[string]any
		if err := json.UnmarshalRead(r.Body, &body); err != nil {
			n.t.Error(err)
		}
		wantAuthorization := "Bearer secret"
		if n.token["token_type"] == "DPoP" {
			wantAuthorization = "DPoP secret"
			if r.Header.Get("DPoP") == "" {
				n.t.Error("notification omitted DPoP proof")
			}
			n.verifyDPoP(r, true)
		}
		if r.Header.Get("Authorization") != wantAuthorization {
			n.t.Errorf("notification Authorization = %q", r.Header.Get("Authorization"))
		}
		n.notices = append(n.notices, body)
		w.WriteHeader(n.status)
		if n.echoError {
			n.write(w, map[string]any{"error": "unknown-error-marker", "error_description": r.Header.Get("Authorization") + " dependency-marker"})
		}
	case "/credential", "/deferred":
		recorder := httptest.NewRecorder()
		n.base.ServeHTTP(recorder, r)
		var body map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
			n.t.Error(err)
		}
		body["notification_id"] = fmt.Sprintf("notice-%d", n.credentialCalls)
		if n.id != "" {
			body["notification_id"] = n.id
		}
		w.WriteHeader(recorder.Code)
		n.write(w, body)
	default:
		n.base.ServeHTTP(w, r)
	}
}

func TestNotificationEvent(t *testing.T) {
	for _, outcome := range []string{"accepted", "partial batch", "failure"} {
		t.Run(outcome, func(t *testing.T) {
			x := newIssuanceFixture(t)
			n := enableNotifications(x)
			x.client.options.BatchSize = 2
			x.partial, x.revoked = outcome == "partial batch", outcome == "failure"
			base := x.server.Config.Handler
			x.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/notification" {
					wantStored := 0
					if outcome == "accepted" {
						wantStored = 2
					}
					if x.stored() != wantStored {
						t.Errorf("notification before storage outcome: stored=%d want=%d", x.stored(), wantStored)
					}
				}
				base.ServeHTTP(w, r)
			})
			f := x.authorized()
			err := f.RequestCredentials(t.Context())
			want := "credential_accepted"
			if outcome != "accepted" {
				want = "credential_failure"
				if !errors.Is(err, credential.ErrRevoked) || f.issuance.State() != issuance.StateFailed {
					t.Fatalf("failed issuance: %v state=%v", err, f.issuance.State())
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if len(n.notices) != 1 || len(n.notices[0]) != 2 || n.notices[0]["notification_id"] != "notice-1" || n.notices[0]["event"] != want {
				t.Fatalf("notices=%v want one %s without error description", n.notices, want)
			}
			if outcome == "accepted" {
				w, err := wallet.New(x.walletOptions)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := w.Credentials().Delete(t.Context(), f.issuance.Record().Issued[0].ID); err != nil {
					t.Fatal(err)
				}
			}
			raw, err := f.Checkpoint()
			if err != nil {
				t.Fatal(err)
			}
			f, err = x.client.Restore(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.RequestCredentials(t.Context()); !errors.Is(err, ErrState) || len(n.notices) != 1 {
				t.Fatalf("restored terminal: %v notices=%v", err, n.notices)
			}
		})
	}
}

func TestNotificationFailureDoesNotRefuseIssuance(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusServiceUnavailable} {
		for _, count := range []int{1, 2} {
			t.Run(fmt.Sprintf("status=%d/targets=%d", status, count), func(t *testing.T) {
				x := newIssuanceFixture(t)
				n := enableNotifications(x)
				n.status = status
				n.echoError = true
				var logs bytes.Buffer
				x.client.options.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
				if count == 2 {
					fixture.As[map[string]any](fixture.As[[]any](x.token["authorization_details"])[0])["credential_identifiers"] = []string{"first", "second"}
				}
				f := x.authorized()
				if err := f.RequestCredentials(t.Context()); err != nil || x.stored() != count || x.credentialCalls != count || len(n.notices) != count {
					t.Fatalf("notification affected issuance: %v stored=%d requests=%d notices=%v", err, x.stored(), x.credentialCalls, n.notices)
				}
				for _, marker := range []string{"secret", "unknown-error-marker", "dependency-marker"} {
					if strings.Contains(logs.String(), marker) {
						t.Errorf("automatic notification log contains protected marker %q", marker)
					}
				}
				lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
				if len(lines) != count {
					t.Fatalf("notification failure logs = %s", logs.String())
				}
				for _, line := range lines {
					var record map[string]any
					if err := json.Unmarshal([]byte(line), &record); err != nil || record["count"] != float64(1) || record["level"] != "WARN" || record["error"] == nil {
						t.Fatalf("uncounted notification failure: %v %v", record, err)
					}
				}
			})
		}
	}
}

func TestRepeatedNotificationIDSentOnce(t *testing.T) {
	x := newIssuanceFixture(t)
	n := enableNotifications(x)
	n.id = "same-notification"
	fixture.As[map[string]any](fixture.As[[]any](x.token["authorization_details"])[0])["credential_identifiers"] = []string{"first", "second"}
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil || x.stored() != 2 || x.credentialCalls != 2 || len(n.notices) != 1 {
		t.Fatalf("repeated notification ID: %v stored=%d requests=%d notices=%v", err, x.stored(), x.credentialCalls, n.notices)
	}
}

func TestNotificationReturnedErrorRetainsRemoteCause(t *testing.T) {
	x := newIssuanceFixture(t)
	n := enableNotifications(x)
	n.status, n.echoError = http.StatusBadRequest, true
	f := x.authorized()
	f.notificationID = "synthetic-notification"
	err := f.sendNotification(t.Context(), issuance.Completed{})
	var endpoint *endpointError
	if !errors.As(err, &endpoint) || endpoint.Code != "unknown-error-marker" || endpoint.Description != "Bearer secret dependency-marker" {
		t.Fatalf("notification lost returned cause: %v", err)
	}
	if err := f.sendNotification(t.Context(), issuance.Completed{}); err != nil || len(n.notices) != 1 {
		t.Fatalf("notification retried: %v notices=%d", err, len(n.notices))
	}
}

func TestDeferredRefusalNotificationDoesNotChangeCause(t *testing.T) {
	d := newDeferredFixture(t)
	n := enableNotifications(d.issuanceFixture)
	n.status = http.StatusServiceUnavailable
	base := d.server.Config.Handler
	d.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/deferred" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			d.write(w, map[string]any{"error": "invalid_transaction_id"})
			return
		}
		base.ServeHTTP(w, r)
	})
	f := d.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.now = f.NextAttemptAt()
	err := f.RequestDeferredCredential(t.Context())
	var refusal *endpointError
	if !errors.As(err, &refusal) || refusal.Code != "invalid_transaction_id" || errors.Is(err, wallet.ErrUnavailable) || f.issuance.State() != issuance.StateFailed || d.stored() != 0 || len(n.notices) != 0 {
		t.Fatalf("deferred refusal: %v state=%v stored=%d notices=%v", err, f.issuance.State(), d.stored(), n.notices)
	}
}

func TestUserCancellationCanRetry(t *testing.T) {
	x := newIssuanceFixture(t)
	store := &lockedCapabilitiesStore{AllocatingStore: x.keys.AllocatingStore, signErr: key.ErrCancelled}
	x.keys.AllocatingStore = store
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, key.ErrCancelled) || f.stage != authorized || f.issuance.State() != issuance.StateStarted || x.stored() != 0 || x.credentialCalls != 0 {
		t.Fatalf("cancelled proof: %v stage=%v issuance=%v stored=%d requests=%d", err, f.stage, f.issuance.State(), x.stored(), x.credentialCalls)
	}
	store.signErr = nil
	if err := f.RequestCredentials(t.Context()); err != nil || x.stored() != 1 || len(x.keys.specs) != 1 {
		t.Fatalf("cancel retry: %v stored=%d key generations=%d", err, x.stored(), len(x.keys.specs))
	}
}
