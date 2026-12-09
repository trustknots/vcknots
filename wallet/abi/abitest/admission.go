//go:build vcknots_admission_candidate

package abitest

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// admissionClock is the Repository clock of TestOpAdmission; the Wallet keeps
// its own.
type admissionClock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *admissionClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.offset)
}

func (c *admissionClock) skip(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset += d
}

// TestOpAdmission drives the candidate revision through bind: a Wallet opened
// at abi.CandidateRevision issues and refreshes a Dataset under admissions a
// Go host decides in the same mem store as its ordinary state, and refuses
// every mismatch of revision or capability. The binding must be built with
// the vcknots_admission_candidate tag.
func TestOpAdmission(t *testing.T, bind OpBindingFunc) {
	t.Helper()
	open := func(t *testing.T, version int, candidateHost bool) (scenario.OpClient, *scenario.RefreshHost, *mem.Repository, *admissionClock, uint64, error) {
		h := &scenario.RefreshHost{Host: scenario.NewHost(t), Signers: map[string]*ecdsa.PrivateKey{}, RefreshToken: "original", Identifiers: []string{"dataset"}}
		clock := &admissionClock{}
		repo := mem.New(mem.WithClock(clock.now))
		h.Repository = repo
		repository, err := abi.CandidateRepositoryHost(repo, func(r storage.Repository) func(context.Context, string, []byte) (any, error) {
			return func(ctx context.Context, method string, input []byte) (any, error) {
				return scenario.RepositoryOutput(ctx, r, method, input)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		host := func(ctx context.Context, method string, data []byte) ([]byte, error) {
			if candidateHost && strings.HasPrefix(method, "repository.") {
				h.Calls[method]++
				return repository(ctx, method, data)
			}
			if strings.HasPrefix(method, "repository.") {
				// An ordinary host refuses any other revision.
				var request abi.RepositoryRequest
				if err := abi.Unmarshal(data, &request); err != nil {
					return nil, err
				}
				if request.RepositoryVersion != abi.RepositoryWireVersion {
					return abi.Marshal(abi.Response{Error: abi.NewError(fmt.Errorf("%w: repository_version %d required", credential.ErrSchema, abi.RepositoryWireVersion))})
				}
			}
			return h.Call(ctx, method, data)
		}
		c := scenario.OpClient{T: t, Call: bind(t, map[string]abi.HostFunc{"host": host})}
		ports := map[string]string{"repository": "host", "keys": "host", "http": "host", "roots": "host", "wallet_attester": "host", "key_attester": "host", "log": "host"}
		out, err := c.Invoke(t.Context(), 0, "open", map[string]any{"repository_version": version, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": "host"}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"})
		if err != nil {
			return c, h, repo, clock, 0, err
		}
		walletRef := c.Handle(out)
		t.Cleanup(func() {
			if _, err := c.Invoke(context.Background(), walletRef, "release", struct{}{}); err != nil {
				t.Error(err)
			}
		})
		return c, h, repo, clock, walletRef, nil
	}
	offer := `openid-credential-offer://?credential_offer={"credential_issuer":"https://issuer.example","credential_configuration_ids":["degree"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"code"}}}`
	allocate := func(t *testing.T, c scenario.OpClient, walletRef uint64, request map[string]any) map[string]any {
		t.Helper()
		var result struct {
			Admission map[string]any `json:"admission"`
			Status    string         `json:"status"`
		}
		if err := abi.Unmarshal(c.Must(walletRef, "issuances.allocate_admission", map[string]any{"request": request})[0], &result); err != nil || result.Status != "active" {
			t.Fatalf("allocation = %+v, %v", result, err)
		}
		return result.Admission["ref"].(map[string]any) //nolint:errcheck // A decoded allocation carries its ref object.
	}
	creation := func(namespace, retry, kind string, dataset credential.DatasetID) map[string]any {
		return map[string]any{"namespace": namespace, "retry_id": retry, "not_after": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano), "kind": kind, "dataset": dataset}
	}

	t.Run("an admitted issuance and refresh share the host's store", func(t *testing.T) {
		c, h, repo, _, walletRef, err := open(t, abi.CandidateRevision, true)
		if err != nil {
			t.Fatal(err)
		}
		namespace, err := repo.AdmissionNamespace(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		ref := allocate(t, c, walletRef, creation(namespace, repotest.RetryID(1), "initial", ""))
		flow := c.Handle(c.Must(walletRef, "oid4vci.receive_offer_admitted", map[string]any{"offer_url": offer, "admission": ref}))
		var admitted bool
		if err := abi.Unmarshal(c.Must(flow, "flow.admission", struct{}{})[1], &admitted); err != nil || !admitted {
			t.Fatalf("flow admission = %t, %v", admitted, err)
		}
		c.Must(flow, "flow.request_token", map[string]any{"tx_code": ""})
		c.Must(flow, "flow.request_credentials", struct{}{})
		stored, err := repo.List(t.Context())
		if err != nil || len(stored) != 1 {
			t.Fatalf("stored = %d, %v", len(stored), err)
		}
		dataset := stored[0].Dataset
		before, ok, err := repo.LookupGrant(t.Context(), dataset)
		if err != nil || !ok {
			t.Fatalf("grant = %v, %v", ok, err)
		}
		for _, method := range []string{"repository.reserve_target", "repository.claim_target_dispatch", "repository.record_target_outcome", "repository.add_admitted", "repository.put_issuance_end_admitted"} {
			if h.Calls[method] == 0 {
				t.Errorf("%s never crossed the binding: %v", method, h.Calls)
			}
		}

		h.RefreshToken = "rotated"
		refresh := allocate(t, c, walletRef, creation(namespace, repotest.RetryID(2), "refresh", dataset))
		next := c.Handle(c.Must(walletRef, "oid4vci.begin_refresh_admitted", map[string]any{"admission": refresh}))
		c.Must(next, "flow.request_credentials", struct{}{})
		after, ok, err := repo.LookupGrant(t.Context(), dataset)
		if err != nil || !ok || after.Version <= before.Version || after.ID != before.ID {
			t.Fatalf("grant after the admitted refresh = %+v, %t, %v; before %+v", after, ok, err, before)
		}
		if h.Calls["repository.put_admitted_refresh_grant"] != 1 {
			t.Fatalf("refresh settlements = %d", h.Calls["repository.put_admitted_refresh_grant"])
		}
	})

	t.Run("an expired admission makes no request across the binding", func(t *testing.T) {
		c, h, repo, clock, walletRef, err := open(t, abi.CandidateRevision, true)
		if err != nil {
			t.Fatal(err)
		}
		namespace, err := repo.AdmissionNamespace(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		ref := allocate(t, c, walletRef, creation(namespace, repotest.RetryID(3), "initial", ""))
		clock.skip(storage.MaxAdmissionLifetime + time.Hour)
		requests := h.Calls["http.round_trip"]
		_, err = c.Invoke(t.Context(), walletRef, "oid4vci.receive_offer_admitted", map[string]any{"offer_url": offer, "admission": ref})
		var refusal *abi.Error
		if !errors.As(err, &refusal) || !slices.Contains(refusal.Codes, "admission_expired") || h.Calls["http.round_trip"] != requests {
			t.Fatalf("expired admission = %v after %d requests", err, h.Calls["http.round_trip"]-requests)
		}
	})

	// Each open binds its own ports: a binding may register them once per test.
	t.Run("an ordinary Wallet refuses a candidate host", func(t *testing.T) {
		if _, _, _, _, _, err := open(t, abi.RepositoryWireVersion, true); err == nil {
			t.Fatal("an ordinary open accepted a candidate host")
		}
	})
	t.Run("a candidate Wallet refuses an ordinary host", func(t *testing.T) {
		if _, _, _, _, _, err := open(t, abi.CandidateRevision, false); err == nil {
			t.Fatal("a candidate open accepted an ordinary host")
		}
	})
	t.Run("an unknown revision refuses", func(t *testing.T) {
		if _, _, _, _, _, err := open(t, abi.CandidateRevision+1, true); !errors.Is(err, credential.ErrSchema) {
			t.Fatalf("an unknown revision = %v", err)
		}
	})
	t.Run("an ordinary Wallet has no candidate operation", func(t *testing.T) {
		c, _, repo, _, walletRef, err := open(t, abi.RepositoryWireVersion, false)
		if err != nil {
			t.Fatal(err)
		}
		namespace, err := repo.AdmissionNamespace(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Invoke(t.Context(), walletRef, "issuances.allocate_admission", map[string]any{"request": creation(namespace, repotest.RetryID(4), "initial", "")}); !errors.Is(err, credential.ErrMalformed) {
			t.Fatalf("candidate op on an ordinary Wallet = %v", err)
		}
		if _, err := c.Invoke(t.Context(), walletRef, "oid4vci.begin_refresh_admitted", map[string]any{"admission": map[string]any{"namespace": namespace, "id": "a/1"}}); !errors.Is(err, credential.ErrMalformed) {
			t.Fatalf("candidate Flow op on an ordinary Wallet = %v", err)
		}
	})
}
