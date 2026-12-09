package issuance_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	issuanceusecase "github.com/trustknots/vcknots/wallet/internal/usecase/issuance"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/mem"
)

// snapshotRepository is a real adapter with its one-state refresh read.
type snapshotRepository interface {
	storage.Repository
	LookupGrantMembers(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)
}

// snapshotAdapters opens each real adapter available on this platform.
var snapshotAdapters = map[string]func(t *testing.T) snapshotRepository{
	"mem": func(*testing.T) snapshotRepository { return mem.New() },
}

func refreshRecord(t *testing.T, dataset credential.DatasetID, suffix string) credential.Record {
	t.Helper()
	raw := []byte("refresh:" + string(dataset) + suffix)
	parsed, err := credential.NewParsedCredential(raw, credential.ParsedCredential{Format: "refresh", KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}}})
	if err != nil {
		t.Fatal(err)
	}
	return credential.Record{
		Schema: credential.RecordSchema, Raw: raw, Format: "refresh", Dataset: dataset,
		Verification: credential.Verification{
			Issuer:    credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example", DNSNames: []string{"issuer.example"}},
			RawDigest: parsed.Digest(), KeyResolution: credential.KeyResolutionX5C, Root: "anchor", Algorithm: "ES256", KeyThumbprint: "thumbprint",
			At: time.Unix(10, 0).UTC(),
		},
		Issuance: credential.IssuanceSnapshot{CredentialIssuer: "https://issuer.example", ConfigurationID: "config", Display: []credential.Display{{Name: "Original title"}}},
	}
}

// refreshService restores each record with its Raw as its one type, so the
// Issuance names the record the capture selected.
func refreshService(repo issuanceusecase.Repository) issuanceusecase.Service {
	return issuanceusecase.Service{
		Repository: repo,
		NewID:      func() string { return "refresh" },
		RestoreCredential: func(_ context.Context, stored credential.Record) (credential.Credential, error) {
			parsed, err := credential.NewParsedCredential(stored.Raw, credential.ParsedCredential{
				Format: stored.Format, Types: []string{string(stored.Raw)}, KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}},
			})
			if err != nil {
				return credential.Credential{}, err
			}
			return credential.Restore(stored, parsed)
		},
	}
}

// A grant rotation and a member's new display commit around the capture's
// read, never between its parts: each capture pairs the grant and display of
// one committed state.
func TestRefreshCaptureFromOneCommittedState(t *testing.T) {
	for name, open := range snapshotAdapters {
		for _, writeFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/write first=%t", name, writeFirst), func(t *testing.T) {
				ctx := t.Context()
				repo := open(t)
				selected, sibling := refreshRecord(t, "selected", ""), refreshRecord(t, "sibling", "")
				write := storage.GrantWrite{ID: "grant", Value: []byte("original")}
				version, err := repo.Add(ctx, []credential.Record{selected}, write, "")
				if err != nil {
					t.Fatal(err)
				}
				write.JoinVersion = version
				if _, err := repo.Add(ctx, []credential.Record{sibling}, write, ""); err != nil {
					t.Fatal(err)
				}
				change := func() {
					if _, err := repo.PutGrant(ctx, storage.GrantUpdate{ID: "grant", Expect: version, ExpectDatasets: []credential.DatasetID{"selected", "sibling"}, Value: []byte("rotated")}); err != nil {
						t.Fatal(err)
					}
					stored, err := repo.Get(ctx, credential.ID(sibling.Verification.RawDigest))
					if err != nil {
						t.Fatal(err)
					}
					stored.Issuance.Display = []credential.Display{{Name: "Revised title"}}
					if _, err := repo.Put(ctx, stored, stored.Version); err != nil {
						t.Fatal(err)
					}
				}
				read := func(ctx context.Context, dataset credential.DatasetID) (storage.Grant, []credential.Record, bool, error) {
					if writeFirst {
						change()
					} else {
						defer change()
					}
					return repo.LookupGrantMembers(ctx, dataset)
				}
				service := refreshService(nil)
				service.GrantMembers = read
				_, captured, err := service.BeginRefresh(ctx, "selected")
				if err != nil {
					t.Fatal(err)
				}
				want := map[bool][2]string{true: {"rotated", "Revised title"}, false: {"original", "Original title"}}[writeFirst]
				got := [2]string{string(captured.Grant.Value), captured.Datasets[1].Issuance.Display[0].Name}
				if got != want || captured.Datasets[1].ID != "sibling" {
					t.Fatalf("capture with the write first=%t = grant %q, sibling display %q; want %q", writeFirst, got[0], got[1], want)
				}
			})
		}
	}
}

// With no concurrent write, the one-state read captures what the two reads
// capture, selecting the same record among the selected Dataset's records.
func TestRefreshCaptureFromSnapshotSelectsAsBefore(t *testing.T) {
	for name, open := range snapshotAdapters {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			repo := open(t)
			records := []credential.Record{refreshRecord(t, "selected", "/a"), refreshRecord(t, "selected", "/b"), refreshRecord(t, "selected", "/c")}
			if _, err := repo.Add(ctx, records, storage.GrantWrite{ID: "grant", Value: []byte("token")}, ""); err != nil {
				t.Fatal(err)
			}
			if _, err := repo.Add(ctx, []credential.Record{refreshRecord(t, "unrelated", "")}, storage.GrantWrite{}, ""); err != nil {
				t.Fatal(err)
			}
			service := refreshService(repo)
			before, beforeGrant, err := service.BeginRefresh(ctx, "selected")
			if err != nil {
				t.Fatal(err)
			}
			service.GrantMembers = repo.LookupGrantMembers
			after, afterGrant, err := service.BeginRefresh(ctx, "selected")
			if err != nil {
				t.Fatal(err)
			}
			last := slices.MaxFunc(records, func(x, y credential.Record) int {
				return strings.Compare(x.Verification.RawDigest, y.Verification.RawDigest)
			})
			if got := after.Record().Types; !slices.Equal(got, before.Record().Types) || !slices.Equal(got, []string{string(last.Raw)}) {
				t.Fatalf("selected %q, before %q; want the last record in credential ID order %q", got, before.Record().Types, last.Raw)
			}
			if after.Record().Refresh.Version != before.Record().Refresh.Version || string(afterGrant.Grant.Value) != string(beforeGrant.Grant.Value) || len(afterGrant.Datasets) != len(beforeGrant.Datasets) {
				t.Fatalf("captures differ: %+v and %+v", afterGrant, beforeGrant)
			}
		})
	}
}

func TestRefreshCaptureFromSnapshotNotFound(t *testing.T) {
	repo := mem.New()
	service := refreshService(nil)
	service.GrantMembers = repo.LookupGrantMembers
	_, _, err := service.BeginRefresh(t.Context(), "absent")
	if err == nil || !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("BeginRefresh(absent) = %v; want ErrNotFound", err)
	}
}

func TestRefreshCaptureRefusesInconsistentBatch(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*storage.Grant, *[]credential.Record)
		want error
	}{
		{"missing record", func(_ *storage.Grant, rows *[]credential.Record) { *rows = (*rows)[:2] }, storage.ErrConflict},
		{"unrelated record", func(_ *storage.Grant, rows *[]credential.Record) { (*rows)[2].Dataset = "unrelated" }, credential.ErrMalformed},
		{"duplicate member", func(grant *storage.Grant, _ *[]credential.Record) {
			grant.Datasets = append(grant.Datasets, "selected")
		}, credential.ErrMalformed},
		{"missing selected member", func(grant *storage.Grant, _ *[]credential.Record) { grant.Datasets = grant.Datasets[:1] }, credential.ErrMalformed},
		{"mixed issuers", func(_ *storage.Grant, rows *[]credential.Record) {
			(*rows)[2].Issuance.CredentialIssuer = "https://other.example"
		}, credential.ErrMalformed},
		{"conflicting configuration", func(_ *storage.Grant, rows *[]credential.Record) {
			(*rows)[1].Issuance.ConfigurationID = "other"
		}, credential.ErrMalformed},
		{"conflicting format", func(_ *storage.Grant, rows *[]credential.Record) { (*rows)[1].Format = "other" }, credential.ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grant := storage.Grant{ID: "grant", Version: 1, Datasets: []credential.DatasetID{"sibling", "selected"}}
			rows := []credential.Record{refreshRecord(t, "selected", "/a"), refreshRecord(t, "selected", "/b"), refreshRecord(t, "sibling", "")}
			tc.edit(&grant, &rows)
			// Only the snapshot reader is available. A second repository read,
			// credential restoration or ID allocation would fail the test.
			reads := 0
			service := issuanceusecase.Service{GrantMembers: func(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error) {
				reads++
				return grant, rows, true, nil
			}}
			is, _, err := service.BeginRefresh(t.Context(), "selected")
			if !errors.Is(err, tc.want) || is != nil || reads != 1 {
				t.Fatalf("BeginRefresh produced %v after %d reads with error %v; want no issuance, one read and %v", is, reads, err, tc.want)
			}
		})
	}
}

func TestBeginRefreshAdmittedChecksCaptureBeforeEffects(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1000, 0).UTC()
	repo := mem.New(mem.WithClock(func() time.Time { return now }))
	selected := refreshRecord(t, "selected", "")
	write := storage.GrantWrite{ID: "grant", Value: []byte("original")}
	version, err := repo.Add(ctx, []credential.Record{selected}, write, "")
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := repo.AdmissionNamespace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	service := refreshService(repo)
	admitted, err := service.AllocateAdmission(ctx, storage.CreationRequest{
		Namespace: namespace, RetryID: base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		NotAfter: now.Add(time.Second), Kind: storage.AdmissionRefresh, Dataset: selected.Dataset,
	}, storage.AdmissionPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	restores, ids, reads := 0, 0, 0
	restore := service.RestoreCredential
	service.RestoreCredential = func(ctx context.Context, row credential.Record) (credential.Credential, error) {
		restores++
		return restore(ctx, row)
	}
	service.NewID = func() string { ids++; return "refresh" }
	for _, tc := range []struct {
		name   string
		edit   func(*storage.Grant, *[]credential.Record)
		rotate bool
		want   error
	}{
		{name: "exact"},
		{name: "foreign ID", edit: func(grant *storage.Grant, _ *[]credential.Record) { grant.ID = "other" }},
		{name: "changed members", edit: func(grant *storage.Grant, rows *[]credential.Record) {
			grant.Datasets = append(grant.Datasets, "sibling")
			*rows = append(*rows, refreshRecord(t, "sibling", ""))
		}},
		{name: "empty issuer", edit: func(_ *storage.Grant, rows *[]credential.Record) {
			(*rows)[0].Issuance.CredentialIssuer = ""
		}, want: issuance.ErrMalformed},
		{name: "NUL in issuer", edit: func(_ *storage.Grant, rows *[]credential.Record) {
			(*rows)[0].Issuance.CredentialIssuer = "https://issuer.example\x00"
		}, want: issuance.ErrMalformed},
		{name: "rotated version", rotate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.rotate {
				_, err := repo.PutGrant(ctx, storage.GrantUpdate{
					ID: write.ID, Expect: version, ExpectDatasets: []credential.DatasetID{selected.Dataset}, Value: []byte("rotated"),
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			restores, ids, reads = 0, 0, 0
			service.GrantMembers = func(ctx context.Context, dataset credential.DatasetID) (storage.Grant, []credential.Record, bool, error) {
				reads++
				grant, rows, ok, err := repo.LookupGrantMembers(ctx, dataset)
				if tc.edit != nil {
					tc.edit(&grant, &rows)
				}
				return grant, rows, ok, err
			}
			if tc.want != nil {
				is, _, err := service.BeginRefresh(ctx, selected.Dataset)
				if !errors.Is(err, tc.want) || is != nil || reads != 1 || restores != 0 || ids != 0 {
					t.Fatalf("ordinary refresh produced %v, %v with reads=%d restores=%d ids=%d", is, err, reads, restores, ids)
				}
				reads = 0
			}
			is, captured, err := service.BeginRefreshAdmitted(ctx, admitted.Admission.Ref)
			if tc.edit != nil || tc.rotate {
				want := tc.want
				if want == nil {
					want = storage.ErrConflict
				}
				if !errors.Is(err, want) || is != nil || reads != 1 || restores != 0 || ids != 0 {
					t.Fatalf("stale capture produced %v, %v with reads=%d restores=%d ids=%d", is, err, reads, restores, ids)
				}
				return
			}
			if err != nil || is == nil || reads != 1 || restores != 1 || ids != 1 {
				t.Fatalf("exact capture failed: %v with reads=%d restores=%d ids=%d", err, reads, restores, ids)
			}
			got, ok := is.Admission()
			if !ok || got.Ref != admitted.Admission.Ref || captured.Grant.Version != version {
				t.Fatalf("wrong admission or grant on the issuance: %+v, %+v", got, captured.Grant)
			}
		})
	}
}
