package oid4vci

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/issuance"
)

func TestBatchWalletCeiling(t *testing.T) {
	for _, count := range []int{1, 2, 3, 1 << 30} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			x := newIssuanceFixture(t)
			x.client.options.MaxBatchSize = 2
			x.client.options.BatchSize = count
			x.metadata["batch_credential_issuance"] = map[string]any{"batch_size": 1 << 30}
			f := x.authorized()
			err := f.RequestCredentials(t.Context())
			if count <= 2 {
				if err != nil || x.stored() != count || len(x.keys.specs) != 1 || x.keys.specs[0].Count != count {
					t.Fatalf("count=%d err=%v stored=%d keys=%v", count, err, x.stored(), x.keys.specs)
				}
			} else if !errors.Is(err, ErrMalformed) || len(x.keys.specs) != 0 || x.credentialCalls != 0 || x.nonceCalls != 0 {
				t.Fatalf("oversized count=%d err=%v keys=%v requests=%d nonces=%d", count, err, x.keys.specs, x.credentialCalls, x.nonceCalls)
			}
		})
	}
	x := newIssuanceFixture(t)
	if _, err := NewWithIssuances(x.client.issuances, Options{HTTPClient: x.client.options.HTTPClient, BatchSize: 1 << 30}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("constructor accepts unbounded batch: %v", err)
	}
	if _, err := NewWithIssuances(x.client.issuances, Options{HTTPClient: x.client.options.HTTPClient, MaxBatchSize: -1}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("constructor accepts negative ceiling: %v", err)
	}
}

func TestUnboundRequestIgnoresProofBatchSize(t *testing.T) {
	x := newIssuanceFixture(t)
	fixture.As[map[string]any](fixture.As[map[string]any](x.metadata["credential_configurations_supported"])["degree"])["cryptographic_binding_methods_supported"] = []string{}
	x.client.options.BatchSize = 1 << 30
	x.refusal = "credential_request_denied"
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); !errors.Is(err, ErrRefused) || errors.Is(err, ErrMalformed) || x.credentialCalls != 1 || len(x.keys.specs) != 0 {
		t.Fatalf("unbound request rejected locally: %v requests=%d generations=%v", err, x.credentialCalls, x.keys.specs)
	}
}

func TestBatchFewerCredentialsAccepted(t *testing.T) {
	x := newIssuanceFixture(t)
	x.client.options.BatchSize = 2
	x.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/credential" {
			x.serve(w, r)
			return
		}
		recorder := httptest.NewRecorder()
		x.serve(recorder, r)
		var response map[string]jsontext.Value
		var credentials []jsontext.Value
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
			t.Error(err)
		}
		if err := json.Unmarshal(response["credentials"], &credentials); err != nil || len(credentials) != 2 {
			t.Errorf("issued batch: %s %v", response["credentials"], err)
		}
		w.Header().Set("Content-Type", "application/json")
		x.write(w, map[string]any{"credentials": credentials[:1]})
	})
	f := x.authorized()
	if err := f.RequestCredentials(t.Context()); err != nil || x.stored() != 1 || f.issuance.State() != issuance.StateCompleted || len(x.proofs) != 2 {
		t.Fatalf("err=%v stored=%d state=%v proofs=%d", err, x.stored(), f.issuance.State(), len(x.proofs))
	}
}
