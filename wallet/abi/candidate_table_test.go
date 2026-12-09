package abi

import (
	"context"
	"encoding/json/jsontext"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// candidateTable opens a table that may open revision against a mem
// Repository served at serving, and returns the table, the open error and
// the namespace.
func candidateTable(t *testing.T, candidate, open, serving string) (*OpTable, uint64, string, error) {
	t.Helper()
	repo := mem.New(mem.WithClock(func() time.Time { return repotest.AdmissionEpoch }))
	namespace, err := repo.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var repository HostFunc
	if serving == RepositoryWireVersion {
		repository = func(ctx context.Context, method string, data []byte) ([]byte, error) {
			return Marshal(Response{Output: []byte(`{"contract":"vcknots.wallet.repository","repository_version":"1.0.0"}`)})
		}
	} else {
		if repository, err = candidateHost(serving, repo, nil); err != nil {
			t.Fatal(err)
		}
	}
	keys := func(ctx context.Context, method string, data []byte) ([]byte, error) {
		return Marshal(Response{Output: []byte(`{"key_store_version":"1.0.0"}`)})
	}
	table := NewOpTable(func(name string) (HostFunc, error) {
		return map[string]HostFunc{"repository": repository, "keys": keys}[name], nil
	})
	table.candidate = candidate
	out, err := callOp(t, table, 0, "open", map[string]any{"repository_version": open, "ports": map[string]string{"repository": "repository", "keys": "keys"}, "client_id": "client", "redirect_uri": "https://wallet.example/callback"})
	var ref uint64
	if err == nil {
		if err := Unmarshal(out[0], &ref); err != nil {
			t.Fatal(err)
		}
	}
	return table, ref, namespace, err
}

func callOp(t *testing.T, table *OpTable, ref uint64, op string, input any) ([]jsontext.Value, error) {
	t.Helper()
	data, err := Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	request, err := Marshal(Request{Input: data})
	if err != nil {
		t.Fatal(err)
	}
	response, err := table.Call(t.Context(), ref, op, request)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Output []jsontext.Value `json:"output"`
		Error  *Error           `json:"error"`
	}
	if err := Unmarshal(response, &out); err != nil {
		t.Fatal(err)
	}
	if out.Error != nil {
		return nil, out.Error
	}
	return out.Output, nil
}
