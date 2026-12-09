//go:build vcknots_admission_candidate

package abitest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// TestOpAdmittedCheckpoint saves an admitted Flow through flow.checkpoint and
// restores the bytes through oid4vci.restore in another binding over the same
// host. A Wallet opened at the candidate revision restores it without one host
// call, reports the same admission and continues it; a Wallet opened at
// RepositoryWireVersion refuses it before any handle names it, although the
// same Go Repository type serves both. The binding must be built with the
// vcknots_admission_candidate tag.
func TestOpAdmittedCheckpoint(t *testing.T, bind OpBindingFunc) {
	t.Helper()
	h := &scenario.RefreshHost{Host: scenario.NewHost(t), Signers: map[string]*ecdsa.PrivateKey{}, RefreshToken: "original", Identifiers: []string{"dataset"}}
	repo := mem.New()
	h.Repository = repo
	candidate, err := abi.CandidateRepositoryHost(repo, func(r storage.Repository) func(context.Context, string, []byte) (any, error) {
		return func(ctx context.Context, method string, input []byte) (any, error) {
			return scenario.RepositoryOutput(ctx, r, method, input)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	// calls counts every host call, whichever binding makes it.
	calls := map[string]int{}
	released := map[uint64]bool{}
	release := func(t *testing.T, c scenario.OpClient, walletRef uint64) {
		if released[walletRef] {
			return
		}
		released[walletRef] = true
		if _, err := c.Invoke(context.Background(), walletRef, "release", struct{}{}); err != nil {
			t.Error(err)
		}
	}
	// Each binding registers its own port name: a C binding keeps one
	// registry per process.
	bindings := 0
	open := func(t *testing.T, version string) (scenario.OpClient, uint64) {
		t.Helper()
		bindings++
		port := fmt.Sprintf("admitted-checkpoint-%d", bindings)
		host := func(ctx context.Context, method string, data []byte) ([]byte, error) {
			calls[method]++
			if strings.HasPrefix(method, "repository.") && version == abi.CandidateRevision {
				return candidate(ctx, method, data)
			}
			return h.Call(ctx, method, data)
		}
		c := scenario.OpClient{T: t, Call: bind(t, map[string]abi.HostFunc{port: host})}
		ports := map[string]string{"repository": port, "keys": port, "http": port, "roots": port, "wallet_attester": port, "key_attester": port, "log": port}
		walletRef := c.Handle(c.Must(0, "open", map[string]any{"repository_version": version, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": port}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
		t.Cleanup(func() { release(t, c, walletRef) })
		return c, walletRef
	}
	admission := func(c scenario.OpClient, flow uint64) jsontext.Value {
		t.Helper()
		out := c.Must(flow, "flow.admission", struct{}{})
		var admitted bool
		if err := abi.Unmarshal(out[1], &admitted); err != nil || !admitted {
			t.Fatalf("flow admission = %t, %v", admitted, err)
		}
		return out[0]
	}
	restore := func(c scenario.OpClient, walletRef uint64, raw []byte) ([]jsontext.Value, error) {
		t.Helper()
		before := maps.Clone(calls)
		out, err := c.Invoke(t.Context(), walletRef, "oid4vci.restore", map[string]any{"raw": raw})
		if !maps.Equal(before, calls) {
			t.Fatalf("restore made host calls: %v -> %v", before, calls)
		}
		return out, err
	}

	writer, writerWallet := open(t, abi.CandidateRevision)
	namespace, err := repo.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var allocated struct {
		Admission map[string]any `json:"admission"`
		Status    string         `json:"status"`
	}
	request := map[string]any{"namespace": namespace, "retry_id": repotest.RetryID(1), "not_after": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano), "kind": "initial", "dataset": ""}
	if err := abi.Unmarshal(writer.Must(writerWallet, "issuances.allocate_admission", map[string]any{"request": request})[0], &allocated); err != nil {
		t.Fatal(err)
	}
	offer := `openid-credential-offer://?credential_offer={"credential_issuer":"https://issuer.example","credential_configuration_ids":["degree"],"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"code"}}}`
	flow := writer.Handle(writer.Must(writerWallet, "oid4vci.receive_offer_admitted", map[string]any{"offer_url": offer, "admission": allocated.Admission["ref"]}))
	writer.Must(flow, "flow.request_token", map[string]any{"tx_code": ""})
	want := admission(writer, flow)
	var raw []byte
	if err := abi.Unmarshal(writer.Must(flow, "flow.checkpoint", struct{}{})[0], &raw); err != nil {
		t.Fatal(err)
	}
	var header struct {
		Version string `json:"version"`
		Mode    string
	}
	if err := json.Unmarshal(raw, &header); err != nil || header.Version != "1.0.0" || header.Mode != "admitted" {
		t.Fatalf("admitted checkpoint header = %+v, %v", header, err)
	}
	// A C binding holds one Wallet at a time; the writer's goes first.
	release(t, writer, writerWallet)

	t.Run("a candidate Wallet restores and continues the Flow", func(t *testing.T) {
		c, walletRef := open(t, abi.CandidateRevision)
		out, err := restore(c, walletRef, raw)
		if err != nil {
			t.Fatal(err)
		}
		restored := c.Handle(out)
		if got := admission(c, restored); !bytes.Equal(got, want) {
			t.Fatalf("restored admission %s; saved %s", got, want)
		}
		var again []byte
		if err := abi.Unmarshal(c.Must(restored, "flow.checkpoint", struct{}{})[0], &again); err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("re-saved bytes differ: %v", err)
		}
		before := calls["repository.add_admitted"]
		c.Must(restored, "flow.request_credentials", struct{}{})
		stored, err := repo.List(t.Context())
		if err != nil || len(stored) != 1 || calls["repository.add_admitted"] != before+1 {
			t.Fatalf("stored %d, %v; admitted Adds %d", len(stored), err, calls["repository.add_admitted"]-before)
		}
	})
	t.Run("an ordinary Wallet refuses the bytes without a handle", func(t *testing.T) {
		c, walletRef := open(t, abi.RepositoryWireVersion)
		requireOrdinaryRefusal(t, func(raw []byte) ([]jsontext.Value, error) { return restore(c, walletRef, raw) }, raw)
	})
	// The fixed checkpoint the build without the tag refuses is one a
	// candidate Wallet restores.
	t.Run("a candidate Wallet restores the fixed checkpoint", func(t *testing.T) {
		c, walletRef := open(t, abi.CandidateRevision)
		out, err := restore(c, walletRef, []byte(admittedCheckpoint))
		if err != nil {
			t.Fatal(err)
		}
		admission(c, c.Handle(out))
	})
}
