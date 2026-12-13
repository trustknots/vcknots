package abi

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

// pendingOverWire is the candidate proxy over a mem Repository; answer, when
// set, replaces the host's reply to the listing.
func pendingOverWire(t *testing.T, answer func() ([]byte, error)) (*admissionRepository, *int) {
	t.Helper()
	repo := mem.New()
	host, err := candidateHost(admissionFixtureVersion, repo, func(r storage.Repository) ordinaryOutput { return ordinaryFor(t, r) })
	if err != nil {
		t.Fatal(err)
	}
	calls := new(int)
	proxy, err := newAdmissionRepository(func(ctx context.Context, method string, data []byte) ([]byte, error) {
		if method == pendingEndsMethod {
			*calls++
			if answer != nil {
				return answer()
			}
		}
		return host(ctx, method, data)
	}, admissionFixtureVersion)
	if err != nil {
		t.Fatal(err)
	}
	return proxy, calls
}

// A reply that breaks the listing contract, or a refusal, is an error with
// no IDs; it never reads as an empty listing.
func TestPendingEndsProxyRefusesMalformedReplies(t *testing.T) {
	reply := func(output string) func() ([]byte, error) {
		return func() ([]byte, error) { return []byte(`{"output":` + output + `}`), nil }
	}
	for name, c := range map[string]struct {
		answer func() ([]byte, error)
		want   error
	}{
		"null":          {reply(`null`), credential.ErrMalformed},
		"object":        {reply(`{}`), credential.ErrMalformed},
		"unsorted":      {reply(`["b","a"]`), credential.ErrMalformed},
		"duplicate":     {reply(`["a","a"]`), credential.ErrMalformed},
		"empty ID":      {reply(`[""]`), credential.ErrMalformed},
		"NUL":           {reply(`["a\u0000"]`), credential.ErrMalformed},
		"unknown":       {func() ([]byte, error) { return Marshal(Response{Error: NewError(errors.New("abi: unknown method"))}) }, nil},
		"unavailable":   {func() ([]byte, error) { return Marshal(Response{Error: NewError(wallet.ErrUnavailable)}) }, wallet.ErrUnavailable},
		"transport":     {func() ([]byte, error) { return nil, errors.New("connection lost") }, nil},
		"missing reply": {reply(``), nil},
	} {
		t.Run(name, func(t *testing.T) {
			proxy, _ := pendingOverWire(t, c.answer)
			ids, err := proxy.ListPendingIssuanceEnds(t.Context())
			if err == nil || ids != nil || c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("ListPendingIssuanceEnds = %q, %v; want no IDs and %v", ids, err, c.want)
			}
		})
	}
	proxy, _ := pendingOverWire(t, reply(`[]`))
	if ids, err := proxy.ListPendingIssuanceEnds(t.Context()); err != nil || ids == nil || len(ids) != 0 {
		t.Fatalf("empty listing = %#v, %v; want a non-nil empty list", ids, err)
	}
	proxy, _ = pendingOverWire(t, reply(`["a","b"]`))
	if ids, err := proxy.ListPendingIssuanceEnds(t.Context()); err != nil || !slices.Equal(ids, []issuance.ID{"a", "b"}) {
		t.Fatalf("listing = %q, %v", ids, err)
	}
}

// The ordinary proxy has no listing, so a Wallet at the ordinary revision
// never asks a host for it, and the host refuses it at that revision.
func TestOrdinaryRepositoryHasNoPendingEnds(t *testing.T) {
	if _, ok := NewRepository(nil).(interface {
		ListPendingIssuanceEnds(context.Context) ([]issuance.ID, error)
	}); ok {
		t.Fatal("the ordinary Repository proxy lists terminal decisions")
	}
	if err := ValidateRepositoryRequest(pendingEndsMethod, RepositoryRequest{RepositoryVersion: RepositoryWireVersion, Request: Request{Input: []byte(`{}`)}}); err == nil {
		t.Fatalf("the ordinary revision accepts %s", pendingEndsMethod)
	}
}

// A candidate request carries exactly the empty input.
func TestPendingEndsRequestIsStrict(t *testing.T) {
	for input, ok := range map[string]bool{`{}`: true, `{"extra":1}`: false, `[]`: false, `""`: false, `null`: false} {
		data, err := Marshal(RepositoryRequest{RepositoryVersion: admissionFixtureVersion, Request: Request{Input: []byte(input)}})
		if err != nil {
			t.Fatal(err)
		}
		if err := validateAdmissionRequest(admissionFixtureVersion, pendingEndsMethod, data); (err == nil) != ok {
			t.Fatalf("input %s: %v; want accepted %t", input, err, ok)
		}
	}
	absent := []byte(`{"repository_version":"2.0.0-admission.1"}`)
	if err := validateAdmissionRequest(admissionFixtureVersion, pendingEndsMethod, absent); !errors.Is(err, credential.ErrMalformed) {
		t.Fatalf("request without input: %v; want ErrMalformed", err)
	}
	// The candidate host refuses a null input before its Repository answers.
	host, err := candidateHost(admissionFixtureVersion, mem.New(), func(r storage.Repository) ordinaryOutput { return ordinaryFor(t, r) })
	if err != nil {
		t.Fatal(err)
	}
	reply, err := host(t.Context(), pendingEndsMethod, []byte(`{"repository_version":"2.0.0-admission.1","input":null}`))
	var response Response
	if err != nil || Unmarshal(reply, &response) != nil || response.Error == nil || len(response.Output) != 0 {
		t.Fatalf("host reply to a null input = %s, %v; want a refusal with no output", reply, err)
	}
}
