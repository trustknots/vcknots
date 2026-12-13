//go:build vcknots_admission_candidate && !wasip1

package integration_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

type captureRepository interface {
	storage.AdmissionRepository
	LookupGrantMembers(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)
}

type refreshReadProbe struct {
	captureRepository
	afterRead       func()
	captures, split int
}

func (p *refreshReadProbe) LookupGrant(ctx context.Context, dataset credential.DatasetID) (storage.Grant, bool, error) {
	p.split++
	defer p.afterRead()
	return p.captureRepository.LookupGrant(ctx, dataset)
}

func (p *refreshReadProbe) List(ctx context.Context) ([]credential.Record, error) {
	p.split++
	return p.captureRepository.List(ctx)
}

func (p *refreshReadProbe) LookupGrantMembers(ctx context.Context, dataset credential.DatasetID) (storage.Grant, []credential.Record, bool, error) {
	p.captures++
	defer p.afterRead()
	return p.captureRepository.LookupGrantMembers(ctx, dataset)
}

func TestWalletAtomicRefresh(t *testing.T) {
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	for name, open := range map[string]func(*testing.T) captureRepository{
		"memory": func(*testing.T) captureRepository { return mem.New(mem.WithClock(clock)) },
		"bolt": func(t *testing.T) captureRepository {
			repo, err := bolt.CreateCandidate(t.Context(), filepath.Join(t.TempDir(), "wallet.db"), clock)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := repo.Close(); err != nil {
					t.Error(err)
				}
			})
			return repo
		},
	} {
		t.Run(name, func(t *testing.T) { testWalletAtomicRefresh(t, open(t), now) })
	}
}

func testWalletAtomicRefresh(t *testing.T, repo captureRepository, now time.Time) {
	ctx := t.Context()
	opts, format, _ := scenario.Options(t)
	probe := &refreshReadProbe{captureRepository: repo, afterRead: func() {}}
	var trace []string
	format.Trace = &trace
	ids := 0
	opts.Repository = probe
	opts.NewID = func() string { ids++; return fmt.Sprintf("attempt-%d", ids) }
	w, err := wallet.New(opts)
	if err != nil {
		t.Fatal(err)
	}

	makeRecord := func(dataset, name string) credential.Record {
		row := repotest.Record(t, name)
		row.Raw = scenario.Sign(t, scenario.Payload{Name: name, Types: []string{name}})
		row.Verification.RawDigest = string(credential.IDFromRaw(row.Raw))
		row.Format, row.Dataset, row.BoundKey, row.StatusChecks = format.ID(), credential.DatasetID(dataset), "", nil
		row.Issuance.Display = []credential.Display{{Name: name}}
		return row
	}
	a, b := makeRecord("selected", "alpha"), makeRecord("selected", "beta")
	if cmp.Compare(credential.IDFromRaw(a.Raw), credential.IDFromRaw(b.Raw)) > 0 {
		a, b = b, a
	}
	if _, err := repo.Add(ctx, []credential.Record{makeRecord("unrelated", "unrelated")}, storage.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	version, err := repo.Add(ctx, []credential.Record{a}, storage.GrantWrite{ID: "old", Value: []byte("old")}, "")
	if err != nil {
		t.Fatal(err)
	}
	sibling := makeRecord("sibling", "sibling")
	if _, err := repo.Add(ctx, []credential.Record{sibling}, storage.GrantWrite{ID: "old", Value: []byte("old"), JoinVersion: version}, ""); err != nil {
		t.Fatal(err)
	}
	namespace, err := repo.AdmissionNamespace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	allocate := func(n byte) issuance.AdmissionRef {
		t.Helper()
		result, err := repo.AllocateAdmission(ctx, storage.CreationRequest{
			Namespace: namespace, RetryID: repotest.RetryID(n), Kind: storage.AdmissionRefresh, Dataset: "selected", NotAfter: now.Add(time.Hour),
		}, storage.AdmissionPolicy{})
		if err != nil {
			t.Fatal(err)
		}
		return result.Admission.Ref
	}
	stale := allocate(1)
	var next uint64
	probe.afterRead = func() {
		next, err = repo.Add(ctx, []credential.Record{b}, storage.GrantWrite{ID: "new", Value: []byte("new"), Expect: version}, "")
		if err != nil {
			t.Fatal(err)
		}
	}
	first, captured, err := w.Issuances().BeginRefresh(ctx, "selected")
	probe.afterRead = func() {}
	if err != nil || ids != 1 || probe.captures != 1 || probe.split != 0 || !slices.Equal(trace, []string{"Parse"}) {
		t.Fatalf("ordinary refresh = %v, IDs %d, captures %d, split %d, trace %v", err, ids, probe.captures, probe.split, trace)
	}
	if captured.Grant.ID != "old" || captured.Grant.Version != version || !slices.Equal(captured.Grant.Datasets, []credential.DatasetID{"selected", "sibling"}) ||
		!slices.Equal(first.Record().Types, []string{a.Issuance.Display[0].Name}) {
		t.Fatalf("mixed capture after write during read: %+v, %+v", captured, first.Record())
	}

	trace = nil
	if is, _, err := w.Issuances().BeginRefreshAdmitted(ctx, stale); !errors.Is(err, storage.ErrConflict) ||
		is != nil || ids != 1 || probe.captures != 2 || probe.split != 0 || len(trace) != 0 {
		t.Fatalf("stale refresh returned %v with IDs %d, captures %d, split %d, trace %v", err, ids, probe.captures, probe.split, trace)
	}
	exact := allocate(2)
	is, captured, err := w.Issuances().BeginRefreshAdmitted(ctx, exact)
	if err != nil || ids != 2 || probe.captures != 3 || probe.split != 0 || !slices.Equal(trace, []string{"Parse"}) {
		t.Fatalf("admitted refresh = %v, IDs %d, captures %d, split %d, trace %v", err, ids, probe.captures, probe.split, trace)
	}
	if attached, ok := is.Admission(); !ok || attached.Ref != exact || captured.Grant.ID != "new" || captured.Grant.Version != next ||
		!slices.Equal(captured.Grant.Datasets, []credential.DatasetID{"selected"}) || !slices.Equal(is.Record().Types, []string{b.Issuance.Display[0].Name}) {
		t.Fatalf("admitted capture = %+v, %+v", captured, is.Record())
	}

	opts.Repository = struct{ storage.AdmissionRepository }{probe}
	withoutCapture, err := wallet.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	trace = nil
	if is, _, err := withoutCapture.Issuances().BeginRefreshAdmitted(ctx, exact); !errors.Is(err, wallet.ErrConfig) ||
		is != nil || ids != 2 || probe.captures != 3 || probe.split != 0 || len(trace) != 0 {
		t.Fatalf("admitted refresh without capture returned %v with IDs %d, captures %d, split %d, trace %v", err, ids, probe.captures, probe.split, trace)
	}

	if err := repo.DeleteGrant(ctx, "selected", next); err != nil {
		t.Fatal(err)
	}
	legacy := is.Record()
	legacy.Refresh.Format = ""
	legacyIssuance, err := issuance.Restore(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Issuances().PinRefreshFormat(ctx, legacyIssuance); err != nil || legacyIssuance.Record().Refresh.Format != format.ID() {
		t.Fatalf("legacy pin without a grant failed: %v", err)
	}
	if probe.captures != 3 || probe.split != 1 {
		t.Fatalf("legacy pin read captures=%d split=%d", probe.captures, probe.split)
	}
}
