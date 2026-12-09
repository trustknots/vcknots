//go:build !vcknots_admission_candidate

package abitest

import (
	"context"
	"crypto/ecdsa"
	"encoding/json/jsontext"
	"fmt"
	"maps"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet/abi"
)

// A build without the candidate tag opens only RepositoryWireVersion, so its
// Wallet refuses an admitted checkpoint before any handle names it and
// without a host call.
func TestCandidateOffRefusesAdmittedCheckpoint(t *testing.T) {
	h := &scenario.RefreshHost{Host: scenario.NewHost(t), Signers: map[string]*ecdsa.PrivateKey{}, RefreshToken: "original", Identifiers: []string{"dataset"}}
	calls := map[string]int{}
	host := func(ctx context.Context, method string, data []byte) ([]byte, error) {
		calls[method]++
		return h.Call(ctx, method, data)
	}
	table := abi.NewOpTable(func(name string) (abi.HostFunc, error) {
		if name == "host" {
			return host, nil
		}
		return nil, fmt.Errorf("unregistered %s", name)
	})
	c := scenario.OpClient{T: t, Call: table.Call}
	ports := map[string]string{"repository": "host", "keys": "host", "http": "host", "roots": "host", "wallet_attester": "host", "key_attester": "host", "log": "host"}
	walletRef := c.Handle(c.Must(0, "open", map[string]any{"repository_version": abi.RepositoryWireVersion, "ports": ports, "formats": []any{map[string]any{"id": "dc+sd-jwt", "port": "host"}}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"}))
	before := maps.Clone(calls)
	requireOrdinaryRefusal(t, func(raw []byte) ([]jsontext.Value, error) {
		return c.Invoke(t.Context(), walletRef, "oid4vci.restore", map[string]any{"raw": raw})
	}, []byte(admittedCheckpoint))
	if !maps.Equal(before, calls) {
		t.Fatalf("restore made host calls: %v -> %v", before, calls)
	}
}
