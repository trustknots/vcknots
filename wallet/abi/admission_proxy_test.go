package abi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

// admissionFixtureVersion is the fixture revision; no product revision is assigned.
const admissionFixtureVersion = admissionCandidateWireVersion

// candidateOverWire serves a mem Repository through the candidate host and
// returns the proxy the Wallet would hold, so every call crosses the wire
// and reaches the same Go decision.
func candidateOverWire(t *testing.T, clock func() time.Time) storage.AdmissionRepository {
	t.Helper()
	host, err := candidateHost(admissionFixtureVersion, mem.New(mem.WithClock(clock)), func(repo storage.Repository) ordinaryOutput { return ordinaryFor(t, repo) })
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := newAdmissionRepository(host, admissionFixtureVersion)
	if err != nil {
		t.Fatal(err)
	}
	return proxy
}

// The candidate proxy keeps the shared admission contract over the wire.
func TestAdmissionProxyKeepsTheContract(t *testing.T) {
	repotest.TestAdmission(t, candidateOverWire)
}

type refusingAdmissionRepository struct {
	*mem.Repository
	cause error
}

func (r refusingAdmissionRepository) UpdateAdmissionStatus(context.Context, issuance.AdmissionRef) (storage.AdmissionResult, error) {
	return storage.AdmissionResult{}, r.cause
}

type matchingRefusal struct{ error }

func (matchingRefusal) Is(target error) bool {
	return target == wallet.ErrUnavailable || target == storage.ErrStaleWriter || target == storage.ErrAdmissionClosed
}

func TestAdmissionProxyRefusalOrder(t *testing.T) {
	stale, closed, unavailable := storage.ErrStaleWriter, storage.ErrAdmissionClosed, wallet.ErrUnavailable
	for _, tc := range []struct {
		name  string
		cause error
		peer  []string
		want  []string
		typed []error
	}{
		{
			"nested and repeated", fmt.Errorf("outer: %w", errors.Join(stale, fmt.Errorf("inner: %w", errors.Join(unavailable, closed, stale)))), nil,
			[]string{"stale_writer", "unavailable", "admission_closed"},
			[]error{stale, unavailable, closed},
		},
		{
			"reverse", errors.Join(closed, unavailable, stale), nil,
			[]string{"admission_closed", "unavailable", "stale_writer"},
			[]error{closed, unavailable, stale},
		},
		{
			"same node tie",
			matchingRefusal{errors.New("refused")},
			nil,
			[]string{"unavailable", "admission_closed", "stale_writer"},
			[]error{unavailable, closed, stale},
		},
		{
			"peer duplicates and unknown", nil,
			[]string{"future_candidate", "stale_writer", "unavailable", "stale_writer", "admission_closed"},
			[]string{"stale_writer", "unavailable", "admission_closed"},
			[]error{stale, unavailable, stale, closed},
		},
		{"peer unknown only", nil, []string{"future_candidate"}, []string{"internal"}, nil},
		{
			"ordinary only", errors.Join(wallet.ErrConflict, unavailable), nil,
			[]string{"conflict", "unavailable"},
			[]error{wallet.ErrConflict, unavailable},
		},
		{"transport priority", errors.Join(closed, &transportError{method: "store", cause: stale}), nil, []string{"internal"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, err := candidateHost(admissionFixtureVersion, refusingAdmissionRepository{mem.New(), tc.cause}, nil)
			if err != nil {
				t.Fatal(err)
			}
			proxy, err := newAdmissionRepository(func(ctx context.Context, method string, input []byte) ([]byte, error) {
				if method != admissionUpdateStatusMethod {
					return host(ctx, method, input)
				}
				if tc.peer != nil {
					return Marshal(Response{Error: &Error{Codes: tc.peer, Message: "peer refusal"}})
				}
				data, err := host(ctx, method, input)
				var response Response
				if err != nil {
					t.Fatal(err)
				}
				if err := Unmarshal(data, &response); err != nil {
					t.Fatal(err)
				}
				if response.Error == nil || !slices.Equal(response.Error.Codes, tc.want) {
					t.Fatalf("host response = %s, want codes %v", data, tc.want)
				}
				return data, nil
			}, admissionFixtureVersion)
			if err != nil {
				t.Fatal(err)
			}
			_, err = proxy.UpdateAdmissionStatus(t.Context(), issuance.AdmissionRef{Namespace: strings.Repeat("a", 32), ID: "a/1"})
			if err == nil {
				t.Fatal("expected refusal")
			}
			for _, cause := range []error{stale, closed, unavailable, wallet.ErrConflict} {
				if errors.Is(err, cause) != slices.Contains(tc.typed, cause) {
					t.Errorf("errors.Is(%v, %v) disagrees with %v", err, cause, tc.typed)
				}
			}
			var decoded interface{ Unwrap() []error }
			if !errors.As(err, &decoded) || !slices.Equal(decoded.Unwrap(), tc.typed) {
				t.Errorf("decoded refusal = %#v, want causes %v", err, tc.typed)
			}
			if tc.peer != nil && err.Error() != "peer refusal" {
				t.Errorf("decoded message = %q, want peer refusal", err.Error())
			}
			if got := candidateRefusal(err).Codes; !slices.Equal(got, tc.want) {
				t.Errorf("re-encoded codes = %v, want %v", got, tc.want)
			}
		})
	}
}

// A host answer about another admission is refused, not trusted: each
// decision is checked against the admission the Wallet asked about.
func TestAdmissionProxyRefusesAnotherAdmissionsAnswer(t *testing.T) {
	clock := func() time.Time { return repotest.AdmissionEpoch }
	repo := mem.New(mem.WithClock(clock))
	host, err := candidateHost(admissionFixtureVersion, repo, nil)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := repo.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	lying := map[string]bool{}
	foreign := func(ctx context.Context, method string, data []byte) ([]byte, error) {
		out, err := host(ctx, method, data)
		if lying[method] {
			out = bytes.ReplaceAll(out, []byte(`"namespace":"`+namespace+`"`), []byte(`"namespace":"`+strings.Repeat("e", 32)+`"`))
		}
		return out, err
	}
	proxy, err := newAdmissionRepository(foreign, admissionFixtureVersion)
	if err != nil {
		t.Fatal(err)
	}
	request := storage.CreationRequest{Namespace: namespace, RetryID: repotest.RetryID(1), NotAfter: repotest.AdmissionEpoch.Add(time.Minute), Kind: storage.AdmissionInitial}
	lying[admissionAllocateMethod] = true
	if _, err := proxy.AllocateAdmission(t.Context(), request, storage.AdmissionPolicy{Lifetime: time.Hour}); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("allocation for another namespace = %v", err)
	}
	lying[admissionAllocateMethod] = false
	result, err := proxy.AllocateAdmission(t.Context(), request, storage.AdmissionPolicy{Lifetime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ref := result.Admission.Ref
	for method, call := range map[string]func() error{
		admissionUpdateStatusMethod: func() error { _, err := proxy.UpdateAdmissionStatus(t.Context(), ref); return err },
		admissionGetMethod:          func() error { _, err := proxy.GetAdmission(t.Context(), ref); return err },
		targetReserveMethod: func() error {
			_, err := proxy.ReserveTarget(t.Context(), storage.TargetRequest{Ref: ref, Entry: storage.EntryRequest, FlowID: "flow"})
			return err
		},
	} {
		if err := call(); err != nil {
			t.Fatalf("%s from an honest host = %v", method, err)
		}
		lying[method] = true
		if err := call(); err == nil {
			t.Fatalf("%s accepted an answer about another admission", method)
		}
	}
}

// A record that names another admission never reaches the host.
func TestAdmissionProxyKeepsARecordUnderItsAdmission(t *testing.T) {
	calls := 0
	proxy, err := newAdmissionRepository(func(context.Context, string, []byte) ([]byte, error) {
		calls++
		return nil, errors.New("unreachable host")
	}, admissionFixtureVersion)
	if err != nil {
		t.Fatal(err)
	}
	is, err := issuance.Begin("child", "https://issuer.example", nil, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	ref := issuance.AdmissionRef{Namespace: strings.Repeat("a", 32), ID: "a/1"}
	rec := is.Record()
	rec.Admission = &issuance.Admitted{Ref: issuance.AdmissionRef{Namespace: ref.Namespace, ID: "a/2"}, Deadline: repotest.AdmissionEpoch}
	request := storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true}
	if _, err := proxy.wire.putEndAdmitted(t.Context(), proxy.host, ref, request, unfencedWriter); !errors.Is(err, credential.ErrMalformed) || calls != 0 {
		t.Fatalf("End of another admission's record = %v after %d calls", err, calls)
	}
	if _, err := proxy.wire.reserveTarget(t.Context(), proxy.host, storage.TargetRequest{Ref: ref, Entry: storage.EntryRequest, Candidate: &rec}, unfencedWriter); !errors.Is(err, credential.ErrMalformed) || calls != 0 {
		t.Fatalf("candidate of another admission = %v after %d calls", err, calls)
	}
}

// ordinaryFor answers the ordinary calls the shared admission contract makes
// from repo.
func ordinaryFor(t *testing.T, repo storage.Repository) ordinaryOutput {
	return func(ctx context.Context, method string, input []byte) (any, error) {
		switch method {
		case "repository.get":
			var in recordID
			if err := Unmarshal(input, &in); err != nil {
				return nil, err
			}
			return repo.Get(ctx, in.ID)
		case "repository.add":
			var in recordBatch
			if err := Unmarshal(input, &in); err != nil {
				return nil, err
			}
			return repo.Add(ctx, in.Records, in.Grant, in.IssuanceID)
		case "repository.lookup_grant":
			var in grantDataset
			if err := Unmarshal(input, &in); err != nil {
				return nil, err
			}
			grant, ok, err := repo.LookupGrant(ctx, in.Dataset)
			return grantLookup{Grant: grant, OK: ok}, err
		case "repository.lookup_issuance_end":
			var in issuanceID
			if err := Unmarshal(input, &in); err != nil {
				return nil, err
			}
			end, ok, err := repo.LookupIssuanceEnd(ctx, in.ID)
			out := issuanceEndLookup{OK: ok}
			if ok {
				out.End = &end
			}
			return out, err
		}
		t.Errorf("ordinary call %s outside the shared admission contract", method)
		return nil, nil
	}
}

func TestCandidateTargetOwnerCannotBeOmitted(t *testing.T) {
	base := mem.New(mem.WithClock(func() time.Time { return repotest.AdmissionEpoch }))
	host, err := candidateHost(admissionFixtureVersion, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	var mutate func([]byte) []byte
	proxy, err := newAdmissionRepository(func(ctx context.Context, method string, input []byte) ([]byte, error) {
		if method == targetReserveMethod && mutate != nil {
			input = mutate(input)
		}
		return host(ctx, method, input)
	}, admissionFixtureVersion)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := proxy.AdmissionNamespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := proxy.AllocateAdmission(t.Context(), storage.CreationRequest{
		Namespace: namespace, RetryID: repotest.RetryID(1), NotAfter: repotest.AdmissionEpoch.Add(time.Minute), Kind: storage.AdmissionInitial,
	}, storage.AdmissionPolicy{Lifetime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	policy := credential.Policy{}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	child, err := issuance.Begin("child", "https://issuer.example", nil, policy)
	if err != nil {
		t.Fatal(err)
	}
	record := child.Record()
	record.Admission = &issuance.Admitted{Ref: admitted.Admission.Ref, Deadline: admitted.Admission.Deadline}
	q := storage.TargetRequest{
		Ref: admitted.Admission.Ref, Entry: storage.EntryRequest, FlowID: "original", Candidate: &record,
		Plan: []storage.Target{{
			Issuer: child.CredentialIssuer(), Configuration: "pid", Kind: storage.SelectorConfiguration,
			Selector: "pid", Format: "dc+sd-jwt", PolicyDigest: digest,
		}},
	}
	if _, err := proxy.ReserveTarget(t.Context(), q); err != nil {
		t.Fatal(err)
	}
	q.Candidate, q.Plan, q.Observed.Child = nil, nil, child.ID()
	for _, c := range []struct {
		name, from, to string
		cause          error
	}{
		{"empty", `"flow_id":"original"`, `"flow_id":""`, storage.ErrConflict},
		{"omitted", `"flow_id":"original",`, "", credential.ErrMalformed},
	} {
		t.Run(c.name, func(t *testing.T) {
			mutate = func(input []byte) []byte {
				out := bytes.Replace(input, []byte(c.from), []byte(c.to), 1)
				if bytes.Equal(out, input) {
					t.Fatalf("wire request omitted the fixture's owner")
				}
				return out
			}
			if _, err := proxy.ReserveTarget(t.Context(), q); !errors.Is(err, c.cause) {
				t.Fatalf("resolution = %v, want %v", err, c.cause)
			}
		})
	}
	mutate = nil
	resolution, err := proxy.ReserveTarget(t.Context(), q)
	if err != nil || resolution.Action != storage.ActionRequest || resolution.Slot.Attempt != 0 {
		t.Fatalf("rejected observations changed the slot: %+v, %v", resolution, err)
	}
	calls := 0
	ordinary := NewRepository(func(context.Context, string, []byte) ([]byte, error) {
		calls++
		return nil, errors.New("unreachable host")
	})
	if _, err := ordinary.PutIssuanceEnd(t.Context(), storage.IssuanceEndRequest{Record: record, Mode: storage.EndModeRecoverTarget}); err == nil || calls != 0 {
		t.Fatalf("ordinary terminal boundary accepted candidate mode: %v after %d host calls", err, calls)
	}
}
