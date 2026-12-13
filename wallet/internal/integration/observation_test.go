package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/status/tokenlist"
)

func observationWarning(t *testing.T, logs *bytes.Buffer, operation, marker string) {
	t.Helper()
	if strings.Contains(logs.String(), marker) {
		t.Error("automatic observation contains protected marker")
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	for _, line := range lines {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil || record["level"] != "WARN" || record["msg"] != operation {
			t.Fatalf("operation diagnostic missing: %s, %v", line, err)
		}
		if record["count"] != float64(1) {
			t.Error("failure count missing")
		}
		if record["error"] != "unavailable" {
			t.Error("unsafe error classification")
		}
	}
}

func TestStatusObservationSecrets(t *testing.T) {
	const marker = "status-private-marker"
	for _, mode := range []string{"port", "transport"} {
		for _, refuse := range []bool{false, true} {
			t.Run(mode+fmt.Sprint(refuse), func(t *testing.T) {
				o, f, _ := scenario.Options(t)
				o.CredentialPolicy.Status.RefuseUnchecked = refuse
				var logs bytes.Buffer
				o.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
				ref := credential.StatusReference{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example/list?token=" + marker, Index: 83179}
				cause := &url.Error{Op: "Get", URL: ref.URI, Err: errors.New(marker)}
				calls := 0
				o.Status = []wallet.StatusResolver{scenario.StatusResolver{ListMechanism: ref.Mechanism, ResolveFunc: func(_ context.Context, got credential.StatusReference, _ wallet.StatusListTrust) (credential.StatusCheck, error) {
					calls++
					if !got.Equal(ref) {
						t.Fatal("status query changed")
					}
					return credential.StatusCheck{}, fmt.Errorf("%w: %w", wallet.ErrUnavailable, cause)
				}}}
				if mode == "transport" {
					resolver, err := tokenlist.New(tokenlist.Options{Client: &http.Client{Timeout: time.Second, Transport: scenario.RoundTripFunc(func(r *http.Request) (*http.Response, error) {
						calls++
						if r.URL.String() != ref.URI {
							t.Fatal("transport query changed")
						}
						return nil, cause
					})}})
					if err != nil {
						t.Fatal(err)
					}
					o.Status = []wallet.StatusResolver{resolver}
				}
				w, err := wallet.New(o)
				if err != nil {
					t.Fatal(err)
				}
				_, err = w.Credentials().Import(t.Context(), scenario.Sign(t, scenario.Payload{Name: "Ada", Status: []credential.StatusReference{ref}}), f.ID())
				if refuse && !errors.Is(err, credential.ErrRefused) || !refuse && err != nil {
					t.Fatalf("status policy changed: %v", err)
				}
				records, listErr := o.Repository.List(t.Context())
				want := 1
				if refuse {
					want = 0
				}
				if listErr != nil || len(records) != want || calls != 1 {
					t.Fatalf("status outcome: records=%d calls=%d err=%v", len(records), calls, listErr)
				}
				observationWarning(t, &logs, "status reference unavailable", marker)
				if strings.Contains(logs.String(), "83179") {
					t.Error("status index entered observation")
				}
			})
		}
	}
}

type observationRepository struct {
	wallet.Repository
	fault string
	cause error
	calls int
}

func (r *observationRepository) ListPendingKeyDeletions(context.Context) ([]string, error) {
	r.calls++
	if r.fault == "list" {
		return nil, r.cause
	}
	return []string{"pending-synthetic-key"}, nil
}

func (r *observationRepository) AcknowledgeKeyDeletion(context.Context, string) error { return r.cause }

type observationKeys struct {
	key.AllocatingStore
	cause error
	calls int
}

func (k *observationKeys) Delete(context.Context, ...string) error { k.calls++; return k.cause }

// TestGrantCleanupObservationSecrets shows that a failing shared cleanup queue
// costs Receive no pass, warning or error, and that explicit reconciliation
// returns the failure to its caller without logging it.
func TestGrantCleanupObservationSecrets(t *testing.T) {
	for _, fault := range []string{"list", "key", "acknowledge"} {
		t.Run(fault, func(t *testing.T) {
			const marker = "grant-private-marker"
			o, _, _ := scenario.Options(t)
			cause := errors.New(marker)
			repo := &observationRepository{Repository: o.Repository, fault: fault, cause: cause}
			keys := &observationKeys{AllocatingStore: o.Keys}
			if fault == "key" {
				keys.cause = cause
			}
			o.Repository, o.Keys = repo, keys
			var logs bytes.Buffer
			o.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
			w, err := wallet.New(o)
			if err != nil {
				t.Fatal(err)
			}
			is, _, batch := issuanceBatch(t, w, 1)
			events, err := w.Issuances().ReceiveIssuedBatch(t.Context(), is, batch)
			if err != nil || len(events.Events) != 1 || is.State() != issuance.StateCompleted {
				t.Fatalf("queue fault changed issuance: %+v, %v", events, err)
			}
			if repo.calls != 0 || keys.calls != 0 {
				t.Fatalf("Receive listed the queue %d times and deleted keys %d times", repo.calls, keys.calls)
			}
			if err := w.ReconcileKeyCleanup(t.Context()); !errors.Is(err, cause) {
				t.Fatalf("reconciliation = %v", err)
			}
			if repo.calls == 0 || fault != "list" && keys.calls == 0 {
				t.Fatal("reconciliation skipped the queue")
			}
			if logs.Len() != 0 {
				t.Fatalf("cleanup failure logged: %s", logs.Bytes())
			}
		})
	}
}
