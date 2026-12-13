//go:build vcknots_admission_candidate

package abi

import (
	"context"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

func TestCandidateRefreshHostWithoutCapture(t *testing.T) {
	// This host can decide admissions, but its port does not offer a one-state read.
	repo := struct{ hostRepository }{mem.New()}
	host, err := ReferenceHost(repo, CandidateRevision)
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	bound := func(ctx context.Context, method string, request []byte) ([]byte, error) {
		calls = append(calls, method)
		return host(ctx, method, request)
	}
	proxy, err := newAdmissionRepository(bound, CandidateRevision)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := proxy.LookupGrantMembers(t.Context(), "selected"); ok || !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("candidate without the capture capability returned ok=%v, %v", ok, err)
	}
	if len(calls) != 2 || calls[0] != "repository.capabilities" || calls[1] != refreshMembersMethod {
		t.Fatalf("capture without a capability made calls %v", calls)
	}
}

func TestCandidateRefreshRequestDataset(t *testing.T) {
	host, err := ReferenceHost(mem.New(), CandidateRevision)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{`{}`, `null`, `{"dataset":null}`, `{"dataset":"selected","extra":1}`} {
		body := []byte(`{"repository_version":"2.0.0-admission.1","input":` + input + `}`)
		output, err := host(t.Context(), refreshMembersMethod, body)
		if err != nil {
			t.Fatal(err)
		}
		var response Response
		if err := Unmarshal(output, &response); err != nil || response.Error == nil || !errors.Is(response.Error, credential.ErrMalformed) {
			t.Fatalf("request %s returned %s, %v", body, output, err)
		}
	}
	ordinary := NewRepository(host)
	if _, ok := any(ordinary).(interface {
		LookupGrantMembers(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)
	}); ok {
		t.Fatal("ordinary Repository proxy exposes the candidate read")
	}
}
