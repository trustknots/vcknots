// Package repotest supplies the atomic Repository contract kit.
package repotest

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

func fixture(t *testing.T, suffix string) credential.Record {
	t.Helper()
	record, err := namedFixture(t.Name(), suffix)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// namedFixture builds the record fixture names, in the Dataset named name.
func namedFixture(name, suffix string) (credential.Record, error) {
	raw := []byte("repotest:" + name + suffix + "\x00\xff")
	parsed, err := credential.NewParsedCredential(raw, credential.ParsedCredential{Format: "repotest", KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}}})
	if err != nil {
		return credential.Record{}, err
	}
	id := credential.ID(parsed.Digest())
	dataset := credential.DatasetID(name)
	record := credential.Record{
		Schema: credential.RecordSchema, Raw: raw, Format: "repotest", Dataset: dataset,
		Verification: credential.Verification{
			Issuer:    credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example", DNSNames: []string{"issuer.example"}},
			RawDigest: parsed.Digest(), KeyResolution: credential.KeyResolutionX5C, Root: "anchor", Algorithm: "ES256", KeyThumbprint: "thumbprint",
			Authorities: map[string][]string{"etsi_tl": {"trusted-list"}}, Meta: map[string][][]string{"vct_values": {{"test"}}},
			Display: []credential.Display{{Locale: "en", Name: "Test"}}, ClaimDisplay: []credential.ClaimDisplay{{Path: credential.ClaimPath{"name"}, Label: "Name"}},
			At: time.Unix(10, 0).UTC(),
		},
		StatusChecks: []credential.StatusCheck{{Reference: credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://status.example", Index: 1, Purpose: "message", Size: 1, Messages: []credential.StatusMessage{{Value: 0, Message: "valid"}, {Value: 1, Message: "contact issuer"}}}, Meaning: credential.MeaningValid, Value: 0, CheckedAt: time.Unix(11, 0).UTC()}},
		Issuance:     credential.IssuanceSnapshot{CredentialIssuer: "https://issuer.example", ConfigurationID: "config", Display: []credential.Display{{Name: "Issued"}}},
		BoundKey:     "holder-key", LastPresentationPreparedAt: time.Unix(12, 0).UTC(), PolicyDigest: "initial-policy",
	}
	record.BoundKey = string(id)
	return record, nil
}

func id(record credential.Record) credential.ID { return credential.ID(record.Verification.RawDigest) }

func record(t *testing.T, repo storage.Repository, record credential.Record) credential.Record {
	t.Helper()
	stored, err := repo.Get(t.Context(), id(record))
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

func add(t *testing.T, repo storage.Repository, records []credential.Record, grant storage.GrantWrite) uint64 {
	t.Helper()
	version, err := repo.Add(t.Context(), records, grant, "")
	if err != nil {
		t.Fatal(err)
	}
	return version
}

func grant(t *testing.T, repo storage.Repository, dataset credential.DatasetID) storage.Grant {
	t.Helper()
	g, ok, err := repo.LookupGrant(t.Context(), dataset)
	if err != nil || !ok || g.Version == 0 {
		t.Fatalf("LookupGrant = %+v, %t, %v; want stored grant", g, ok, err)
	}
	return g
}

func noGrant(t *testing.T, repo storage.Repository, dataset credential.DatasetID) {
	t.Helper()
	if g, ok, err := repo.LookupGrant(t.Context(), dataset); err != nil || ok {
		t.Fatalf("orphan grant = %+v, %t, %v", g, ok, err)
	}
}

func assertError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v; want %v", err, want)
	}
}

// TestArgument tests that err is an argument fault rather than a classified repository error.
func TestArgument(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("argument error = nil")
	}
	for _, kind := range []error{storage.ErrNotFound, storage.ErrConflict, porterr.ErrUnavailable, issuance.ErrBoundKey, errconfig.ErrConfig, credential.ErrSchema} {
		if errors.Is(err, kind) {
			t.Fatalf("argument error = %v; matches %v", err, kind)
		}
	}
	var legacy *json.UnmarshalTypeError
	var wire *jsonv2.SemanticError
	if errors.As(err, &legacy) || errors.As(err, &wire) {
		t.Fatalf("argument error has a decode cause: %v", err)
	}
}

// TestAddValidation tests Add's state-independent refusals and empty-batch no-op, including on unreadable stores.
func TestAddValidation(t *testing.T, repo storage.Repository) {
	t.Helper()
	a := fixture(t, "validation")
	emptyDataset, otherDataset, oldSchema := a, a, a
	emptyDataset.Dataset = ""
	otherDataset.Dataset = "other"
	oldSchema.Schema = "3.0.0"
	for _, row := range []struct {
		name    string
		records []credential.Record
		grant   storage.GrantWrite
	}{
		{"empty Dataset", []credential.Record{emptyDataset}, storage.GrantWrite{}},
		{"mixed Dataset", []credential.Record{a, otherDataset}, storage.GrantWrite{}},
		{"development schema", []credential.Record{oldSchema}, storage.GrantWrite{}},
		{"version without value", []credential.Record{a}, storage.GrantWrite{Expect: 1}},
		{"empty batch with version without value", nil, storage.GrantWrite{Expect: 1}},
	} {
		t.Run(row.name, func(t *testing.T) {
			TestArgument(t, func() error { _, err := repo.Add(t.Context(), row.records, row.grant, ""); return err }())
		})
	}
	for _, grant := range []storage.GrantWrite{{}, {Value: []byte("ignored")}} {
		if _, err := repo.Add(t.Context(), nil, grant, ""); err != nil {
			t.Fatalf("empty Add = %v", err)
		}
	}
}

func assertRecord(t *testing.T, got, want credential.Record) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stored Record = %+v; want %+v", got, want)
	}
}

func race(n int, write func(int) error) []error {
	start := make(chan struct{})
	type result struct {
		index int
		err   error
	}
	results := make(chan result, n)
	for i := range n {
		go func() { <-start; results <- result{i, write(i)} }()
	}
	close(start)
	errors := make([]error, n)
	for range n {
		result := <-results
		errors[result.index] = result.err
	}
	return errors
}

// shortcut: two or more post-loop success polls can move this cut past iteration; replace the trigger for those adapters.
type pollCancelContext struct {
	context.Context
	polls  atomic.Int32
	limit  int32
	cancel context.CancelFunc
}

func (c *pollCancelContext) cancelAtLimit() {
	if c.polls.Add(1) == c.limit {
		c.cancel()
	}
}

func (c *pollCancelContext) Err() error {
	c.cancelAtLimit()
	return c.Context.Err()
}

func (c *pollCancelContext) Done() <-chan struct{} {
	c.cancelAtLimit()
	return c.Context.Done()
}

// TestRepository runs the storage.Repository contract suite against an empty,
// writable repository. It mutates the supplied repository; the caller owns
// its cleanup.
func TestRepository(t *testing.T, repo storage.Repository) {
	t.Helper()
	ctx := t.Context()
	t.Run("R-A0 validation before read", func(t *testing.T) { TestAddValidation(t, repo) })
	t.Run("client instance key ownership", func(t *testing.T) { testClientInstanceKeyOwnership(t, repo) })
	t.Run("R-E cancelled calls", func(t *testing.T) {
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		a := fixture(t, "a")
		_, getErr := repo.Get(stopped, id(a))
		_, listErr := repo.List(stopped)
		_, putErr := repo.Put(stopped, a, 0)
		_, _, lookupErr := repo.LookupGrant(stopped, a.Dataset)
		_, grantErr := repo.PutGrant(stopped, storage.GrantUpdate{ID: string(a.Dataset), Expect: 1, ExpectDatasets: []credential.DatasetID{a.Dataset}, Value: []byte("value")})
		_, pendingErr := repo.ListPendingKeyDeletions(stopped)
		for _, err := range []error{
			getErr, listErr, putErr, lookupErr, grantErr, pendingErr, repo.AcknowledgeKeyDeletion(stopped, "key"),
			func() error {
				_, err := repo.Add(stopped, []credential.Record{a}, storage.GrantWrite{ID: t.Name(), Value: []byte("grant")}, "")
				return err
			}(),
			repo.Delete(stopped, id(a), 0), repo.DeleteGrant(stopped, a.Dataset, 1),
		} {
			assertError(t, err, porterr.ErrUnavailable)
			assertError(t, err, context.Canceled)
		}
		_, err := repo.Get(ctx, id(a))
		assertError(t, err, storage.ErrNotFound)
		noGrant(t, repo, a.Dataset)
	})
	t.Run("R-E List cancellation during iteration", func(t *testing.T) {
		baseline := &pollCancelContext{Context: ctx}
		if records, err := repo.List(baseline); err != nil || len(records) != 0 {
			t.Fatalf("empty List = %v, %v", records, err)
		}
		t.Logf("empty List cancellation polls = %d", baseline.polls.Load())
		add(t, repo, []credential.Record{fixture(t, "a"), fixture(t, "b"), fixture(t, "c")}, storage.GrantWrite{})
		stopped, cancel := context.WithCancel(ctx)
		defer cancel()
		// Empty List calibrates adapter preflight checks before the per-record polls.
		iteration := &pollCancelContext{Context: stopped, limit: baseline.polls.Load() + 2, cancel: cancel}
		records, err := repo.List(iteration)
		if stopped.Err() == nil {
			t.Fatal("List never reached cancellation during iteration")
		}
		if records != nil {
			t.Fatalf("cancelled List returned %d records; want nil", len(records))
		}
		assertError(t, err, stopped.Err())
		assertError(t, err, porterr.ErrUnavailable)
	})
	t.Run("R-A batch refusals", func(t *testing.T) {
		a, b := fixture(t, "a"), fixture(t, "b")
		add(t, repo, []credential.Record{a}, storage.GrantWrite{ID: t.Name(), Value: []byte("original")})
		current := grant(t, repo, a.Dataset)
		before, err := repo.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		mixed := b
		mixed.Dataset = "other"
		empty := b
		empty.Dataset = ""
		taken := fixture(t, "taken")
		taken.BoundKey = a.BoundKey
		duplicateKey := fixture(t, "duplicate-key")
		duplicateKey.BoundKey = b.BoundKey
		bad := fixture(t, "unencodable")
		bad.LastPresentationPreparedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		unreadable := fixture(t, "unreadable")
		unreadable.Verification.ClaimDisplay = []credential.ClaimDisplay{{Path: credential.ClaimPath{json.Number("1e1000")}}}
		lossy := fixture(t, "lossy")
		lossy.Verification.Display[0].Name = "bad\xff"
		for _, row := range []struct {
			name      string
			batch     []credential.Record
			condition storage.GrantWrite
			want      error
		}{
			{"R-A1 two Datasets precedes duplicate ID", []credential.Record{a, mixed}, storage.GrantWrite{}, nil},
			{"R-A1 empty Dataset", []credential.Record{empty}, storage.GrantWrite{}, nil},
			{"R-A2 stored ID precedes BoundKey", []credential.Record{b, a}, storage.GrantWrite{}, storage.ErrConflict},
			{"R-A2 repeated ID", []credential.Record{b, b}, storage.GrantWrite{}, storage.ErrConflict},
			{"R-A2 grant mismatch precedes BoundKey", []credential.Record{taken}, storage.GrantWrite{ID: t.Name(), Expect: current.Version + 1, Value: []byte("replacement")}, storage.ErrConflict},
			{"R-P1a stored BoundKey", []credential.Record{b, taken}, storage.GrantWrite{ID: current.ID, Expect: current.Version, ReferenceOnly: true}, issuance.ErrBoundKey},
			{"R-P1b repeated BoundKey", []credential.Record{b, duplicateKey}, storage.GrantWrite{}, issuance.ErrBoundKey},
			{"R-A3 encoding failure leaves no partial batch", []credential.Record{b, bad}, storage.GrantWrite{ID: current.ID, Expect: current.Version, ReferenceOnly: true}, nil},
			{"R-A unreadable claim path", []credential.Record{b, unreadable}, storage.GrantWrite{ID: current.ID, Expect: current.Version, ReferenceOnly: true}, nil},
			{"R-A lossy record", []credential.Record{lossy}, storage.GrantWrite{}, nil},
		} {
			t.Run(row.name, func(t *testing.T) {
				_, err := repo.Add(ctx, row.batch, row.condition, "")
				if row.want == nil {
					TestArgument(t, err)
				} else {
					assertError(t, err, row.want)
				}
				after, err := repo.List(ctx)
				if err != nil || !reflect.DeepEqual(after, before) {
					t.Fatalf("refused Add changed records: %v", err)
				}
				if got := grant(t, repo, a.Dataset); !reflect.DeepEqual(got, current) {
					t.Fatalf("refused Add changed grant: %+v", got)
				}
			})
		}
		add(t, repo, nil, storage.GrantWrite{ID: t.Name(), Value: []byte("ignored")})
		after, err := repo.List(ctx)
		if err != nil || !reflect.DeepEqual(after, before) {
			t.Fatalf("empty Add changed records: %v", err)
		}
		if !reflect.DeepEqual(grant(t, repo, a.Dataset), current) {
			t.Fatal("empty Add changed grant")
		}
		unbound := []credential.Record{fixture(t, "unbound-a"), fixture(t, "unbound-b")}
		for i := range unbound {
			unbound[i].BoundKey = ""
		}
		add(t, repo, unbound, storage.GrantWrite{})
	})
	t.Run("R-U records and immutable identity", func(t *testing.T) {
		a, b := fixture(t, "a"), fixture(t, "b")
		if _, err := repo.Get(ctx, id(a)); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("Get missing = %v", err)
		}
		assertError(t, repo.Delete(ctx, id(a), 0), storage.ErrNotFound)
		_, err := repo.Put(ctx, a, 0)
		assertError(t, err, storage.ErrNotFound)
		a.Version, a.AddedVersion = 9999, 9999
		want := a
		want.Raw = bytes.Clone(a.Raw)
		want.StatusChecks = slices.Clone(a.StatusChecks)
		want.StatusChecks[0].Reference.Messages = slices.Clone(a.StatusChecks[0].Reference.Messages)
		add(t, repo, []credential.Record{a, b}, storage.GrantWrite{})
		got := record(t, repo, a)
		if got.Version == 0 || got.Version == 9999 || got.AddedVersion != got.Version {
			t.Fatalf("Add versions = %d/%d", got.Version, got.AddedVersion)
		}
		want.Version, want.AddedVersion = got.Version, got.AddedVersion
		assertRecord(t, got, want)
		a.Raw[0] ^= 1
		a.StatusChecks[0].Reference.Messages[0].Message = "input mutation"
		got.Raw[0] ^= 1
		got.StatusChecks[0].Reference.Messages[0].Message = "caller mutation"
		got.Verification.Display[0].Name = "caller mutation"
		assertRecord(t, record(t, repo, want), want)
		listed, err := repo.List(ctx)
		if err != nil || !slices.ContainsFunc(listed, func(r credential.Record) bool { return reflect.DeepEqual(r, want) }) ||
			!slices.ContainsFunc(listed, func(r credential.Record) bool { return reflect.DeepEqual(r, record(t, repo, b)) }) {
			t.Fatalf("List lost complete records: %v", err)
		}
		for i := range listed {
			if id(listed[i]) == id(want) {
				listed[i].Raw[0] ^= 1
				listed[i].Verification.Display[0].Name = "list mutation"
				listed[i].StatusChecks[0].Reference.Messages[0].Message = "list mutation"
			}
		}
		assertRecord(t, record(t, repo, want), want)
		for _, change := range []func(*credential.Record){func(r *credential.Record) { r.Dataset = "moved" }, func(r *credential.Record) { r.BoundKey = "moved" }} {
			next := want
			change(&next)
			_, err := repo.Put(ctx, next, want.Version+1)
			assertError(t, err, storage.ErrConflict)
			_, err = repo.Put(ctx, next, want.Version)
			TestArgument(t, err)
			assertRecord(t, record(t, repo, want), want)
		}
		next := want
		next.Verification.ClaimDisplay = []credential.ClaimDisplay{{Path: credential.ClaimPath{json.Number("1e1000")}}}
		_, err = repo.Put(ctx, next, want.Version)
		TestArgument(t, err)
		assertRecord(t, record(t, repo, want), want)
		next = want
		next.Verification.Display = []credential.Display{{Name: "bad\xff"}}
		_, err = repo.Put(ctx, next, want.Version)
		TestArgument(t, err)
		assertRecord(t, record(t, repo, want), want)
		next = want
		next.AddedVersion, next.Version = 12345, 12345
		next.PolicyDigest, next.LastPresentationPreparedAt = "updated", time.Unix(99, 0).UTC()
		next.StatusChecks[0].Meaning = credential.MeaningSuspended
		next.StatusChecks[0].Reference.Messages[1].Message = "updated message"
		version, err := repo.Put(ctx, next, want.Version)
		if err != nil || version == want.Version || version == 0 {
			t.Fatalf("Put = %d, %v", version, err)
		}
		next.Version, next.AddedVersion = version, want.AddedVersion
		assertRecord(t, record(t, repo, want), next)
		assertError(t, repo.Delete(ctx, id(want), version), storage.ErrConflict)
		if err := repo.Delete(ctx, id(want), want.AddedVersion); err != nil {
			t.Fatalf("Delete despite Put = %v", err)
		}
	})
	t.Run("R-U time instants", func(t *testing.T) {
		a := fixture(t, "local-time")
		// Now retains both Local and the monotonic reading, unlike a subsequent Local or UTC call.
		at := time.Now()
		a.Verification.At, a.LastPresentationPreparedAt = at, at
		a.StatusChecks[0].CheckedAt = at
		a.StatusChecks[0].ValidUntil = at.Add(time.Hour)
		a.StatusChecks[0].RecheckAfter = at.Add(time.Minute)
		add(t, repo, []credential.Record{a}, storage.GrantWrite{})
		got := record(t, repo, a)
		for name, pair := range map[string][2]time.Time{
			"Verification.At":            {a.Verification.At, got.Verification.At},
			"LastPresentationPreparedAt": {a.LastPresentationPreparedAt, got.LastPresentationPreparedAt},
			"CheckedAt":                  {a.StatusChecks[0].CheckedAt, got.StatusChecks[0].CheckedAt},
			"ValidUntil":                 {a.StatusChecks[0].ValidUntil, got.StatusChecks[0].ValidUntil},
			"RecheckAfter":               {a.StatusChecks[0].RecheckAfter, got.StatusChecks[0].RecheckAfter},
		} {
			if !pair[0].Equal(pair[1]) {
				t.Fatalf("%s changed instant: %v -> %v", name, pair[0], pair[1])
			}
		}
	})
	t.Run("R-G grants", func(t *testing.T) {
		a, b := fixture(t, "a"), fixture(t, "b")
		noGrant(t, repo, a.Dataset)
		for _, expect := range []uint64{0, 7} {
			_, err := repo.PutGrant(ctx, storage.GrantUpdate{ID: string(a.Dataset), Expect: expect, ExpectDatasets: []credential.DatasetID{a.Dataset}, Value: []byte("orphan")})
			if expect == 0 {
				TestArgument(t, err)
			} else {
				assertError(t, err, storage.ErrNotFound)
			}
		}
		add(t, repo, []credential.Record{a}, storage.GrantWrite{})
		_, err := repo.PutGrant(ctx, storage.GrantUpdate{ID: string(a.Dataset), Expect: 0, ExpectDatasets: []credential.DatasetID{a.Dataset}, Value: []byte("first")})
		TestArgument(t, err)
		noGrant(t, repo, a.Dataset)
		value := []byte("opaque\x00\xffsecret")
		add(t, repo, []credential.Record{b}, storage.GrantWrite{ID: t.Name(), Value: value})
		value[0] ^= 1
		g := grant(t, repo, a.Dataset)
		if !bytes.Equal(g.Value, []byte("opaque\x00\xffsecret")) {
			t.Fatalf("grant value = %q", g.Value)
		}
		g.Value[0] ^= 1
		g = grant(t, repo, a.Dataset)
		if !bytes.Equal(g.Value, []byte("opaque\x00\xffsecret")) {
			t.Fatal("LookupGrant aliases storage")
		}
		value = []byte("rotated")
		version, err := repo.PutGrant(ctx, storage.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: value})
		if err != nil || version == 0 || version == g.Version {
			t.Fatalf("PutGrant = %d, %v", version, err)
		}
		value[0] ^= 1
		rotated := grant(t, repo, a.Dataset)
		if !bytes.Equal(rotated.Value, []byte("rotated")) {
			t.Fatalf("PutGrant aliases input: %q", rotated.Value)
		}
		_, err = repo.PutGrant(ctx, storage.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte("stale")})
		assertError(t, err, storage.ErrConflict)
		assertError(t, repo.DeleteGrant(ctx, a.Dataset, g.Version), storage.ErrConflict)
		if !reflect.DeepEqual(grant(t, repo, a.Dataset), rotated) {
			t.Fatal("stale grant write changed storage")
		}
		a = record(t, repo, a)
		if _, err := repo.Put(ctx, a, a.Version); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(grant(t, repo, a.Dataset), rotated) {
			t.Fatal("record Put changed grant")
		}
		if err := repo.Delete(ctx, id(a), a.AddedVersion); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(grant(t, repo, a.Dataset), rotated) {
			t.Fatal("non-last Delete changed grant")
		}
		b = record(t, repo, b)
		if err := repo.Delete(ctx, id(b), b.AddedVersion); err != nil {
			t.Fatal(err)
		}
		noGrant(t, repo, a.Dataset)
		for range 2 {
			if err := repo.DeleteGrant(ctx, a.Dataset, rotated.Version); err != nil {
				t.Fatalf("idempotent DeleteGrant: %v", err)
			}
		}
	})
	t.Run("R-P3 versions never repeat", func(t *testing.T) {
		seen := map[uint64]bool{}
		unique := func(v uint64) {
			t.Helper()
			if v == 0 || seen[v] {
				t.Fatalf("repeated version %d", v)
			}
			seen[v] = true
		}
		a, b := fixture(t, "a"), fixture(t, "b")
		add(t, repo, []credential.Record{a, b}, storage.GrantWrite{ID: t.Name(), Value: []byte("grant")})
		a, b = record(t, repo, a), record(t, repo, b)
		unique(a.Version)
		unique(b.Version)
		g := grant(t, repo, a.Dataset)
		unique(g.Version)
		v, err := repo.Put(ctx, b, b.Version)
		if err != nil {
			t.Fatal(err)
		}
		unique(v)
		v, err = repo.PutGrant(ctx, storage.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte("rotated")})
		if err != nil {
			t.Fatal(err)
		}
		unique(v)
		if err := repo.Delete(ctx, id(a), a.AddedVersion); err != nil {
			t.Fatal(err)
		}
		next := a
		next.PolicyDigest = "reimport"
		add(t, repo, []credential.Record{next}, storage.GrantWrite{})
		next = record(t, repo, next)
		if next.Version == a.Version {
			t.Fatal("v2 == v1 after reimport")
		}
		unique(next.Version)
		if next.AddedVersion != next.Version {
			t.Fatal("reimport AddedVersion differs")
		}
		_, err = repo.Put(ctx, a, a.Version)
		assertError(t, err, storage.ErrConflict)
		assertError(t, repo.Delete(ctx, id(a), a.AddedVersion), storage.ErrConflict)
		assertRecord(t, record(t, repo, next), next)
	})
	t.Run("R-GV stale grant and NEW-1", func(t *testing.T) {
		a, b, c := fixture(t, "a"), fixture(t, "b"), fixture(t, "c")
		add(t, repo, []credential.Record{a}, storage.GrantWrite{ID: t.Name(), Value: []byte("g1")})
		a = record(t, repo, a)
		g := grant(t, repo, a.Dataset)
		fresh := fixture(t, "conflicting-first-grant")
		assertError(t, func() error {
			_, err := repo.Add(ctx, []credential.Record{fresh}, storage.GrantWrite{ID: t.Name(), Value: []byte("g2")}, "")
			return err
		}(), storage.ErrConflict)
		_, freshErr := repo.Get(ctx, id(fresh))
		assertError(t, freshErr, storage.ErrNotFound)
		if !reflect.DeepEqual(grant(t, repo, a.Dataset), g) {
			t.Fatal("first-grant conflict changed grant")
		}
		for _, expected := range []uint64{g.Version, g.Version + 1} {
			TestArgument(t, func() error {
				_, err := repo.Add(ctx, []credential.Record{fresh}, storage.GrantWrite{ID: t.Name(), Expect: expected}, "")
				return err
			}())
			_, freshErr = repo.Get(ctx, id(fresh))
			assertError(t, freshErr, storage.ErrNotFound)
		}
		if err := repo.Delete(ctx, id(a), a.AddedVersion); err != nil {
			t.Fatal(err)
		}
		assertError(t, func() error {
			_, err := repo.Add(ctx, []credential.Record{b}, storage.GrantWrite{ID: t.Name(), Expect: g.Version, Value: []byte("resurrected")}, "")
			return err
		}(), storage.ErrConflict)
		_, err := repo.Get(ctx, id(b))
		assertError(t, err, storage.ErrNotFound)
		noGrant(t, repo, a.Dataset)
		_, err = repo.PutGrant(ctx, storage.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte("g1")})
		assertError(t, err, storage.ErrNotFound)
		add(t, repo, []credential.Record{c}, storage.GrantWrite{})
		_, err = repo.PutGrant(ctx, storage.GrantUpdate{ID: string(a.Dataset), Expect: 0, ExpectDatasets: []credential.DatasetID{a.Dataset}, Value: []byte("g1")})
		TestArgument(t, err)
		_, err = repo.PutGrant(ctx, storage.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte("g1")})
		assertError(t, err, storage.ErrNotFound)
		assertError(t, func() error {
			_, err := repo.Add(ctx, []credential.Record{b}, storage.GrantWrite{ID: t.Name(), Expect: g.Version, Value: []byte("stale")}, "")
			return err
		}(), storage.ErrConflict)
		noGrant(t, repo, a.Dataset)
		d := fixture(t, "d")
		add(t, repo, []credential.Record{d}, storage.GrantWrite{ID: t.Name() + "-next", Value: []byte{}})
		g = grant(t, repo, a.Dataset)
		if g.Value == nil || len(g.Value) != 0 {
			t.Fatal("non-nil empty grant was not stored")
		}
		refreshed := fixture(t, "refreshed")
		v, err := repo.PutGrant(ctx, storage.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte("refreshed grant")})
		if err != nil {
			t.Fatal(err)
		}
		add(t, repo, []credential.Record{refreshed}, storage.GrantWrite{ID: g.ID, Expect: v, ReferenceOnly: true})
		rotated := grant(t, repo, a.Dataset)
		if rotated.Version == g.Version || string(rotated.Value) != "refreshed grant" {
			t.Fatal("PutGrant did not rotate the matching grant")
		}
		g = rotated
		joined := fixture(t, "joined")
		add(t, repo, []credential.Record{joined}, storage.GrantWrite{})
		if !reflect.DeepEqual(grant(t, repo, a.Dataset), g) {
			t.Fatal("Add without Value changed grant")
		}
		if err := repo.DeleteGrant(ctx, a.Dataset, g.Version); err != nil {
			t.Fatal(err)
		}
		noGrant(t, repo, a.Dataset)
		e := fixture(t, "e")
		assertError(t, func() error {
			_, err := repo.Add(ctx, []credential.Record{e}, storage.GrantWrite{ID: t.Name(), Expect: g.Version, Value: []byte("stale")}, "")
			return err
		}(), storage.ErrConflict)
		noGrant(t, repo, a.Dataset)
	})
	raceRounds, refreshRaceRounds := 16, 32
	if testing.Short() {
		raceRounds, refreshRaceRounds = 2, 2
	}
	t.Run("R-C1 compare-and-set", func(t *testing.T) {
		a := fixture(t, "a")
		add(t, repo, []credential.Record{a}, storage.GrantWrite{ID: t.Name(), Value: []byte("grant")})
		for round := range raceRounds {
			a = record(t, repo, a)
			start := a
			versions := make([]uint64, 8)
			results := race(8, func(i int) error {
				next := start
				next.PolicyDigest = fmt.Sprintf("round-%d-writer-%d", round, i)
				var err error
				versions[i], err = repo.Put(ctx, next, start.Version)
				return err
			})
			winner := -1
			for i, err := range results {
				if err == nil {
					if winner != -1 {
						t.Fatal("multiple successful Put writers")
					}
					winner = i
				} else {
					assertError(t, err, storage.ErrConflict)
				}
			}
			if winner == -1 {
				t.Fatal("no successful Put writer")
			}
			want := start
			want.Version = versions[winner]
			want.PolicyDigest = fmt.Sprintf("round-%d-writer-%d", round, winner)
			assertRecord(t, record(t, repo, a), want)
			g := grant(t, repo, a.Dataset)
			results = race(8, func(i int) error {
				_, err := repo.PutGrant(ctx, storage.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte(fmt.Sprint(i))})
				return err
			})
			successes := 0
			for i, err := range results {
				if err == nil {
					successes++
					if string(grant(t, repo, a.Dataset).Value) != fmt.Sprint(i) {
						t.Fatal("grant CAS lost winner")
					}
				} else {
					assertError(t, err, storage.ErrConflict)
				}
			}
			if successes != 1 {
				t.Fatalf("%d successful grant writers", successes)
			}
		}
	})
	t.Run("R-C2 concurrent BoundKey", func(t *testing.T) {
		for round := range raceRounds {
			records := make([]credential.Record, 8)
			for i := range records {
				records[i] = fixture(t, fmt.Sprintf("%d-%d", round, i))
				records[i].BoundKey = fmt.Sprintf("%s-%d", t.Name(), round)
			}
			results := race(8, func(i int) error {
				return func() error {
					_, err := repo.Add(ctx, []credential.Record{records[i]}, storage.GrantWrite{}, "")
					return err
				}()
			})
			successes := 0
			for _, err := range results {
				if err == nil {
					successes++
				} else {
					assertError(t, err, issuance.ErrBoundKey)
				}
			}
			if successes != 1 {
				t.Fatalf("%d successful BoundKey Adds; want 1", successes)
			}
			listed, err := repo.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			stored := 0
			for _, r := range listed {
				if r.BoundKey == records[0].BoundKey {
					stored++
				}
			}
			if stored != 1 {
				t.Fatalf("%d stored records share BoundKey", stored)
			}
		}
	})
	t.Run("R-C3 concurrent last Deletes", func(t *testing.T) {
		for round := range raceRounds {
			batch := make([]credential.Record, 8)
			for i := range batch {
				batch[i] = fixture(t, fmt.Sprintf("%d-%d", round, i))
				batch[i].Dataset = credential.DatasetID(fmt.Sprintf("%s-%d", t.Name(), round))
			}
			add(t, repo, batch, storage.GrantWrite{ID: string(batch[0].Dataset), Value: []byte("grant")})
			for i := range batch {
				batch[i] = record(t, repo, batch[i])
			}
			for _, err := range race(8, func(i int) error { return repo.Delete(ctx, id(batch[i]), batch[i].AddedVersion) }) {
				if err != nil {
					t.Fatal(err)
				}
			}
			noGrant(t, repo, batch[0].Dataset)
		}
	})
	t.Run("R-C4 grant writes versus last Delete", func(t *testing.T) {
		for round := range raceRounds {
			a := fixture(t, fmt.Sprint(round))
			a.Dataset = credential.DatasetID(fmt.Sprintf("%s-%d", t.Name(), round))
			add(t, repo, []credential.Record{a}, storage.GrantWrite{ID: string(a.Dataset), Value: []byte("grant")})
			a = record(t, repo, a)
			g := grant(t, repo, a.Dataset)
			results := race(9, func(i int) error {
				if i == 0 {
					return repo.Delete(ctx, id(a), a.AddedVersion)
				}
				_, err := repo.PutGrant(ctx, storage.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte(fmt.Sprint(i))})
				return err
			})
			if results[0] != nil {
				t.Fatal(results[0])
			}
			successes := 0
			for _, err := range results[1:] {
				if err == nil {
					successes++
				} else if !errors.Is(err, storage.ErrNotFound) {
					assertError(t, err, storage.ErrConflict)
				}
			}
			if successes > 1 {
				t.Fatal("multiple grant rotations succeeded")
			}
			noGrant(t, repo, a.Dataset)
		}
	})
	t.Run("R-C5 stale writers versus reimport", func(t *testing.T) {
		for round := range raceRounds {
			a := fixture(t, fmt.Sprint(round))
			add(t, repo, []credential.Record{a}, storage.GrantWrite{})
			a = record(t, repo, a)
			if err := repo.Delete(ctx, id(a), a.AddedVersion); err != nil {
				t.Fatal(err)
			}
			next := a
			next.PolicyDigest = "reimport"
			added := make(chan struct{})
			results := race(3, func(i int) error {
				if i == 0 {
					_, err := repo.Add(ctx, []credential.Record{next}, storage.GrantWrite{}, "")
					close(added)
					return err
				}
				write := func() error {
					if i == 1 {
						_, err := repo.Put(ctx, a, a.Version)
						return err
					}
					return repo.Delete(ctx, id(a), a.AddedVersion)
				}
				for {
					err := write()
					if !errors.Is(err, storage.ErrNotFound) {
						return err
					}
					select {
					case <-added:
						return write()
					default:
						runtime.Gosched()
					}
				}
			})
			if results[0] != nil {
				t.Fatal(results[0])
			}
			assertError(t, results[1], storage.ErrConflict)
			assertError(t, results[2], storage.ErrConflict)
			stored := record(t, repo, next)
			if stored.PolicyDigest != "reimport" {
				t.Fatal("stale writer changed reimport")
			}
		}
	})
	t.Run("R-C6 refresh versus last Delete", func(t *testing.T) {
		for round := range refreshRaceRounds {
			a := fixture(t, fmt.Sprintf("%d-original", round))
			a.Dataset = credential.DatasetID(fmt.Sprintf("%s-%d", t.Name(), round))
			add(t, repo, []credential.Record{a}, storage.GrantWrite{ID: string(a.Dataset), Value: []byte("grant")})
			a = record(t, repo, a)
			g := grant(t, repo, a.Dataset)
			batch := make([]credential.Record, 32)
			for i := range batch {
				batch[i] = fixture(t, fmt.Sprintf("%d-%d", round, i))
				batch[i].Dataset = a.Dataset
			}
			results := race(33, func(i int) error {
				if i == 0 {
					return repo.Delete(ctx, id(a), a.AddedVersion)
				}
				return func() error {
					_, err := repo.Add(ctx, []credential.Record{batch[i-1]}, storage.GrantWrite{ID: string(a.Dataset), Expect: g.Version, Value: []byte("refreshed")}, "")
					return err
				}()
			})
			if results[0] != nil {
				t.Fatal(results[0])
			}
			successes := 0
			for _, err := range results[1:] {
				if err == nil {
					successes++
				} else {
					assertError(t, err, storage.ErrConflict)
				}
			}
			if successes > 1 {
				t.Fatalf("%d refresh Adds consumed one grant version", successes)
			}
			listed, err := repo.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			live := slices.ContainsFunc(listed, func(r credential.Record) bool { return r.Dataset == a.Dataset })
			_, ok, err := repo.LookupGrant(ctx, a.Dataset)
			if err != nil || ok != live {
				t.Fatalf("refresh grant live=%t, records live=%t, error=%v", ok, live, err)
			}
		}
	})
	t.Run("R-SG shared grants", func(t *testing.T) { testSharedGrants(t, repo) })
	t.Run("R-SG DeleteGrant unlinks every Dataset", func(t *testing.T) {
		a, b := fixture(t, "a"), fixture(t, "b")
		b.Dataset += "-b"
		write := storage.GrantWrite{ID: t.Name(), Value: []byte("shared-token")}
		write.JoinVersion = add(t, repo, []credential.Record{a}, write)
		add(t, repo, []credential.Record{b}, write)
		shared := grant(t, repo, a.Dataset)
		sibling := grant(t, repo, b.Dataset)
		if shared.ID != sibling.ID || shared.Version != sibling.Version || len(shared.Datasets) != 2 {
			t.Fatal("Datasets do not share one live grant")
		}
		if err := repo.DeleteGrant(t.Context(), a.Dataset, shared.Version); err != nil {
			t.Fatal(err)
		}
		noGrant(t, repo, a.Dataset)
		noGrant(t, repo, b.Dataset)
	})
	t.Run("R-JCAS Dataset join version", func(t *testing.T) { testGrantJoinVersion(t, repo) })
	t.Run("R-GK grant key admission", func(t *testing.T) { testGrantKeyAdmission(t, repo) })
	t.Run("R-UTF8 canonical membership", func(t *testing.T) {
		a, b := fixture(t, "utf8-a"), fixture(t, "utf8-b")
		a.Dataset = "\ue000"
		b.Dataset = "\U00010000"
		write := storage.GrantWrite{ID: t.Name(), Value: []byte("original")}
		write.JoinVersion = add(t, repo, []credential.Record{a}, write)
		add(t, repo, []credential.Record{b}, write)
		current := grant(t, repo, a.Dataset)
		_, err := repo.PutGrant(t.Context(), storage.GrantUpdate{ID: current.ID, Expect: current.Version, ExpectDatasets: []credential.DatasetID{a.Dataset, b.Dataset}, Value: []byte("rotated")})
		if err != nil {
			t.Fatalf("valid canonical UTF-8 membership refused: %v", err)
		}
	})
	t.Run("R-CAS complete membership", func(t *testing.T) { testGrantMembership(t, repo) })
	t.Run("R-REF reference only", func(t *testing.T) { testGrantReference(t, repo) })

	t.Run("R-END terminal authority", func(t *testing.T) { testTerminalAuthority(t, repo) })
	t.Run("R-END unused grant candidates", func(t *testing.T) { testTerminalGrantCandidates(t, repo) })
	t.Run("R-KA key allocations", func(t *testing.T) { testKeyAllocations(t, repo) })
	t.Run("R-SH standalone holder sharing", func(t *testing.T) { testStandaloneHolderSharing(t, repo) })
}

func testTerminalGrantCandidates(t *testing.T, repo storage.Repository) {
	t.Helper()
	ctx := t.Context()
	rec, batch := terminalBatch(t, "")
	live := string(rec.ID) + "-live"
	unused := string(rec.ID) + "-unused"
	other := fixture(t, "-unrelated-grant")
	add(t, repo, []credential.Record{other}, storage.GrantWrite{ID: string(rec.ID), ClientInstanceKeyID: live, Value: []byte("live grant")})
	request := storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeReconcile, HasCause: true, CandidateGrantKeys: []string{live, unused}}
	end, err := repo.PutIssuanceEnd(ctx, request)
	if err != nil || !end.NewDecision || end.State != issuance.StateFailed || !slices.Equal(end.GrantKeys, []string{unused}) {
		t.Fatalf("terminal candidate cleanup: %+v, %v", end, err)
	}
	if current := grant(t, repo, other.Dataset); current.ClientInstanceKeyID != live {
		t.Fatal("terminal decision changed an unrelated grant")
	}
	observed, err := repo.PutIssuanceEnd(ctx, request)
	if err != nil || observed.NewDecision || !slices.Equal(observed.GrantKeys, end.GrantKeys) {
		t.Fatalf("cleanup not recoverable after a lost reply: %+v, %v", observed, err)
	}
	_, err = repo.Add(ctx, batch, storage.GrantWrite{ID: unused, ClientInstanceKeyID: unused, Value: []byte("late grant")}, "")
	assertError(t, err, storage.ErrConflict)
	if err := repo.AcknowledgeIssuanceKeyDeletions(ctx, storage.IssuanceKeyDeletions{ID: rec.ID, GrantKeys: end.GrantKeys}); err != nil {
		t.Fatal(err)
	}
}

func testClientInstanceKeyOwnership(t *testing.T, repo storage.Repository) {
	t.Helper()
	ctx := t.Context()
	a, b, c := fixture(t, "a"), fixture(t, "b"), fixture(t, "c")
	a.Dataset, b.Dataset, c.Dataset = "refresh-key-a", "refresh-key-b", "refresh-key-c"
	const clientKey, firstProof, secondProof = "client-instance", "proof-a", "proof-b"
	first := storage.GrantWrite{ID: t.Name() + "/a", KeyID: firstProof, ClientInstanceKeyID: clientKey, Value: []byte("a")}
	second := storage.GrantWrite{ID: t.Name() + "/b", KeyID: secondProof, ClientInstanceKeyID: clientKey, Value: []byte("b")}
	firstVersion := add(t, repo, []credential.Record{a}, first)
	secondVersion := add(t, repo, []credential.Record{b}, second)
	if g := grant(t, repo, a.Dataset); g.KeyID != firstProof || g.ClientInstanceKeyID != clientKey {
		t.Fatal("grant did not preserve both keys")
	}
	join := first
	join.JoinVersion, join.ClientInstanceKeyID = firstVersion, "other-client"
	_, err := repo.Add(ctx, []credential.Record{c}, join, "")
	assertError(t, err, storage.ErrConflict)
	rotated, err := repo.PutGrant(ctx, storage.GrantUpdate{
		ID: first.ID, Expect: firstVersion, ExpectDatasets: []credential.DatasetID{a.Dataset}, Value: []byte("rotated"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if stored := grant(t, repo, a.Dataset); stored.ClientInstanceKeyID != clientKey || stored.KeyID != firstProof || stored.Version != rotated {
		t.Fatal("grant rotation changed a key reference")
	}
	if err := repo.DeleteGrant(ctx, a.Dataset, rotated); err != nil {
		t.Fatal(err)
	}
	keys, err := repo.ListPendingKeyDeletions(ctx)
	if err != nil || !slices.Contains(keys, firstProof) || slices.Contains(keys, clientKey) {
		t.Fatalf("cleanup before deleting the second grant: %v, %v", keys, err)
	}
	if err := repo.DeleteGrant(ctx, b.Dataset, secondVersion); err != nil {
		t.Fatal(err)
	}
	keys, err = repo.ListPendingKeyDeletions(ctx)
	if err != nil || !slices.Contains(keys, secondProof) || !slices.Contains(keys, clientKey) {
		t.Fatalf("cleanup after deleting the second grant: %v, %v", keys, err)
	}
	_, err = repo.Add(ctx, []credential.Record{c}, storage.GrantWrite{
		ID: t.Name() + "/c", ClientInstanceKeyID: clientKey, Value: []byte("c"),
	}, "")
	assertError(t, err, storage.ErrConflict)
	for _, keyID := range []string{clientKey, firstProof, secondProof} {
		if err := repo.AcknowledgeKeyDeletion(ctx, keyID); err != nil {
			t.Fatal(err)
		}
	}
	for _, saved := range []credential.Record{a, b} {
		if err := repo.Delete(ctx, id(saved), record(t, repo, saved).AddedVersion); err != nil {
			t.Fatal(err)
		}
	}
}

func testSharedGrants(t *testing.T, repo storage.Repository) {
	ctx := t.Context()
	a, b := fixture(t, "shared-a"), fixture(t, "shared-b")
	b.Dataset += "-b"
	write := storage.GrantWrite{ID: t.Name() + "-grant", KeyID: t.Name() + "-key", Value: []byte("token-1")}
	write.JoinVersion = add(t, repo, []credential.Record{a}, write)
	created := grant(t, repo, a.Dataset)
	add(t, repo, []credential.Record{b}, write)
	first, second := grant(t, repo, a.Dataset), grant(t, repo, b.Dataset)
	if first.Version != created.Version || string(first.Value) != "token-1" {
		t.Fatal("join rewrote the shared token or version")
	}
	if first.ID != second.ID || first.Version != second.Version || len(first.Datasets) != 2 {
		t.Fatal("Datasets do not share one versioned grant")
	}
	first.Datasets[0] = "caller-mutation"
	if len(grant(t, repo, a.Dataset).Datasets) != 2 {
		t.Fatal("grant Datasets alias caller")
	}
	v, err := repo.PutGrant(ctx, storage.GrantUpdate{ID: second.ID, Expect: second.Version, ExpectDatasets: second.Datasets, Value: []byte("token-2")})
	if err != nil {
		t.Fatal(err)
	}
	if g := grant(t, repo, b.Dataset); g.Version != v || string(g.Value) != "token-2" {
		t.Fatal("rotation left a stale sibling token")
	}
	fresh := fixture(t, "refresh")
	fresh.Dataset = b.Dataset
	reference := storage.GrantWrite{ID: write.ID, KeyID: write.KeyID, Expect: second.Version, ReferenceOnly: true}
	assertError(t, func() error { _, err := repo.Add(ctx, []credential.Record{fresh}, reference, ""); return err }(), storage.ErrConflict)
	reference.Expect = v
	if got := add(t, repo, []credential.Record{fresh}, reference); got != v {
		t.Fatalf("reference version %d", got)
	}
	if g := grant(t, repo, a.Dataset); string(g.Value) != "token-2" || g.Version != v {
		t.Fatal("reference changed the token")
	}
	if err := repo.Delete(ctx, id(a), record(t, repo, a).AddedVersion); err != nil {
		t.Fatal(err)
	}
	pending, err := repo.ListPendingKeyDeletions(ctx)
	if err != nil || slices.Contains(pending, write.KeyID) {
		t.Fatal("live sibling key scheduled for deletion", err)
	}
	for _, r := range []credential.Record{b, fresh} {
		if err := repo.Delete(ctx, id(r), record(t, repo, r).AddedVersion); err != nil {
			t.Fatal(err)
		}
	}
	pending, err = repo.ListPendingKeyDeletions(ctx)
	if err != nil || !slices.Contains(pending, write.KeyID) {
		t.Fatal("last reference lost key deletion intent", err)
	}
	fresh = fixture(t, "retired-key")
	write.ID, write.Expect, write.JoinVersion = t.Name()+"-new", 0, 0
	assertError(t, func() error { _, err := repo.Add(ctx, []credential.Record{fresh}, write, ""); return err }(), storage.ErrConflict)
	if err := repo.AcknowledgeKeyDeletion(ctx, write.KeyID); err != nil {
		t.Fatal(err)
	}
	pending, err = repo.ListPendingKeyDeletions(ctx)
	if err != nil || slices.Contains(pending, write.KeyID) {
		t.Fatal("acknowledged deletion retained intent", err)
	}
	write.ID, write.JoinVersion = first.ID, created.Version
	fresh = fixture(t, "late-retired")
	add(t, repo, []credential.Record{fresh}, write)
	noGrant(t, repo, fresh.Dataset)
	c, d := fixture(t, "other-grant-c"), fixture(t, "other-grant-d")
	c.Dataset, d.Dataset = "c-"+c.Dataset, "d-"+d.Dataset
	write.ID, write.Expect, write.JoinVersion = t.Name()+"-c", 0, 0
	add(t, repo, []credential.Record{c}, write)
	write.ID = t.Name() + "-d"
	add(t, repo, []credential.Record{d}, write)
	if err := repo.DeleteGrant(ctx, c.Dataset, grant(t, repo, c.Dataset).Version); err != nil {
		t.Fatal(err)
	}
	pending, err = repo.ListPendingKeyDeletions(ctx)
	if err != nil || slices.Contains(pending, write.KeyID) {
		t.Fatal("another grant still names the retired key", err)
	}
	if err := repo.DeleteGrant(ctx, d.Dataset, grant(t, repo, d.Dataset).Version); err != nil {
		t.Fatal(err)
	}
	pending, err = repo.ListPendingKeyDeletions(ctx)
	if err != nil || !slices.Contains(pending, write.KeyID) {
		t.Fatal("last grant lost key deletion intent", err)
	}
	if err := repo.AcknowledgeKeyDeletion(ctx, write.KeyID); err != nil {
		t.Fatal(err)
	}
}

func testGrantKeyAdmission(t *testing.T, repo storage.Repository) {
	a := fixture(t, "admission")
	for _, invalid := range []string{"", strings.Repeat("x", 32769), string([]byte{0xff})} {
		_, _, lookup := repo.LookupGrant(t.Context(), credential.DatasetID(invalid))
		_, put := repo.PutGrant(t.Context(), storage.GrantUpdate{ID: string(credential.DatasetID(invalid)), Expect: 1, ExpectDatasets: []credential.DatasetID{credential.DatasetID(invalid)}, Value: []byte("grant")})
		drop := repo.DeleteGrant(t.Context(), credential.DatasetID(invalid), 1)
		_, add := repo.Add(t.Context(), []credential.Record{a}, storage.GrantWrite{ID: invalid, Value: []byte("grant")}, "")
		for _, err := range []error{lookup, put, drop, add} {
			assertError(t, err, credential.ErrMalformed)
		}
		if invalid != "" {
			assertError(t, func() error {
				_, err := repo.Add(t.Context(), []credential.Record{a}, storage.GrantWrite{ID: "key-id", KeyID: invalid, Value: []byte("grant")}, "")
				return err
			}(), credential.ErrMalformed)
		}
		bad := a
		bad.Dataset = credential.DatasetID(invalid)
		assertError(t, func() error {
			_, err := repo.Add(t.Context(), []credential.Record{bad}, storage.GrantWrite{}, "")
			return err
		}(), credential.ErrMalformed)
	}
	maximum := strings.Repeat("m", 32768)
	a.Dataset = credential.DatasetID(maximum)
	add(t, repo, []credential.Record{a}, storage.GrantWrite{ID: maximum, Value: []byte("maximum")})
	if grant(t, repo, a.Dataset).ID != maximum {
		t.Fatal("maximum-size grant key changed")
	}
}

func testGrantJoinVersion(t *testing.T, repo storage.Repository) {
	ctx := t.Context()
	a, b := fixture(t, "grant-a"), fixture(t, "grant-b")
	a.Dataset += "-other"
	shared := storage.GrantWrite{ID: t.Name() + "-g", KeyID: t.Name() + "-kg", Value: []byte("g-token")}
	shared.JoinVersion = add(t, repo, []credential.Record{a}, shared)
	add(t, repo, []credential.Record{b}, storage.GrantWrite{ID: t.Name() + "-p", KeyID: t.Name() + "-kp", Value: []byte("p-token")})
	current := grant(t, repo, b.Dataset)
	sharedBefore := grant(t, repo, a.Dataset)
	for _, expected := range []uint64{0, current.Version} {
		if expected != 0 {
			if _, err := repo.PutGrant(ctx, storage.GrantUpdate{ID: current.ID, Expect: current.Version, ExpectDatasets: current.Datasets, Value: []byte("newer-p-token")}); err != nil {
				t.Fatal(err)
			}
		}
		before := grant(t, repo, b.Dataset)
		c := fixture(t, fmt.Sprintf("join-%d", expected))
		shared.Expect = expected
		add(t, repo, []credential.Record{c}, shared)
		record(t, repo, c)
		if got := grant(t, repo, b.Dataset); !reflect.DeepEqual(got, before) {
			t.Fatal("stale join displaced the Dataset grant")
		}
		if got := grant(t, repo, a.Dataset); !reflect.DeepEqual(got, sharedBefore) {
			t.Fatal("stale join changed the shared grant")
		}
		pending, err := repo.ListPendingKeyDeletions(ctx)
		if err != nil || slices.Contains(pending, current.KeyID) {
			t.Fatal("stale join retired a live key", err)
		}
	}
}

func testGrantMembership(t *testing.T, repo storage.Repository) {
	for _, action := range []string{"join", "detach"} {
		t.Run(action, func(t *testing.T) {
			a, b := fixture(t, "a"), fixture(t, "b")
			b.Dataset += "-b"
			write := storage.GrantWrite{ID: t.Name(), KeyID: t.Name() + "-key", Value: []byte("original")}
			write.JoinVersion = add(t, repo, []credential.Record{a}, write)
			original := grant(t, repo, a.Dataset)
			if action == "detach" {
				if v := add(t, repo, []credential.Record{b}, write); v != write.JoinVersion {
					t.Fatal("Add returned store rather than shared version")
				}
				original = grant(t, repo, a.Dataset)
				if err := repo.Delete(t.Context(), id(b), record(t, repo, b).AddedVersion); err != nil {
					t.Fatal(err)
				}
			} else {
				add(t, repo, []credential.Record{b}, write)
			}
			before, err := repo.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			current := grant(t, repo, a.Dataset)
			if current.Version != original.Version {
				t.Fatal("test did not change membership at the same version")
			}
			update := storage.GrantUpdate{ID: original.ID, Expect: original.Version, ExpectDatasets: original.Datasets, Value: []byte("rotated")}
			_, err = repo.PutGrant(t.Context(), update)
			assertError(t, err, storage.ErrConflict)
			after, err := repo.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			slices.SortFunc(before, func(a, b credential.Record) int { return bytes.Compare(a.Raw, b.Raw) })
			slices.SortFunc(after, func(a, b credential.Record) int { return bytes.Compare(a.Raw, b.Raw) })
			if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(current, grant(t, repo, a.Dataset)) {
				t.Fatal("membership CAS changed original records or grant")
			}
			keys, err := repo.ListPendingKeyDeletions(t.Context())
			if err != nil || slices.Contains(keys, write.KeyID) {
				t.Fatal("failed CAS retired a live key", err)
			}
		})
	}
}

func testGrantReference(t *testing.T, repo storage.Repository) {
	for _, action := range []string{"member deleted", "later version"} {
		t.Run(action, func(t *testing.T) {
			a, b := fixture(t, "a"), fixture(t, "b")
			b.Dataset += "-b"
			write := storage.GrantWrite{ID: t.Name(), Value: []byte("original")}
			write.JoinVersion = add(t, repo, []credential.Record{a}, write)
			if v := add(t, repo, []credential.Record{b}, write); v != write.JoinVersion {
				t.Fatal("join lost known shared version")
			}
			original := grant(t, repo, b.Dataset)
			fresh := fixture(t, "fresh")
			fresh.Dataset = a.Dataset
			if action == "member deleted" {
				if err := repo.Delete(t.Context(), id(a), record(t, repo, a).AddedVersion); err != nil {
					t.Fatal(err)
				}
			} else {
				_, err := repo.PutGrant(t.Context(), storage.GrantUpdate{ID: original.ID, Expect: original.Version, ExpectDatasets: original.Datasets, Value: []byte("later")})
				if err != nil {
					t.Fatal(err)
				}
			}
			current := grant(t, repo, b.Dataset)
			_, err := repo.Add(t.Context(), []credential.Record{fresh}, storage.GrantWrite{ID: original.ID, Expect: original.Version, ReferenceOnly: true}, "")
			assertError(t, err, storage.ErrConflict)
			_, err = repo.Get(t.Context(), id(fresh))
			assertError(t, err, storage.ErrNotFound)
			if !reflect.DeepEqual(current, grant(t, repo, b.Dataset)) {
				t.Fatal("reference rotated or reattached grant")
			}
		})
	}
}

func terminalBatch(t *testing.T, suffix string) (issuance.Record, []credential.Record) {
	t.Helper()
	rec, records, err := namedIssuance(t.Name(), suffix)
	if err != nil {
		t.Fatal(err)
	}
	return rec, records
}

// namedIssuance begins the issuance name and suffix name, with two issued records.
func namedIssuance(name, suffix string) (issuance.Record, []credential.Record, error) {
	is, err := issuance.Begin(issuance.ID(name+suffix), "https://issuer.example", nil, credential.Policy{Formats: []string{"<>&\u2028\u2029"}})
	if err != nil {
		return issuance.Record{}, nil, err
	}
	rec := is.Record()
	digest, err := rec.Policy.Digest()
	if err != nil {
		return issuance.Record{}, nil, err
	}
	records := make([]credential.Record, 2)
	for n, part := range []string{"a", "b"} {
		if records[n], err = namedFixture(name, suffix+part); err != nil {
			return issuance.Record{}, nil, err
		}
		records[n].Dataset = is.Dataset("")
		records[n].BoundKey = ""
		records[n].PolicyDigest = digest
		rec.Issued = append(rec.Issued, issuance.IssuedCredential{ID: id(records[n]), PolicyDigest: digest})
	}
	if _, err := issuance.Restore(rec); err != nil {
		return issuance.Record{}, nil, err
	}
	return rec, records, nil
}

func testTerminalAuthority(t *testing.T, repo storage.Repository) {
	t.Helper()
	for _, mode := range []issuance.EndMode{issuance.EndModeReconcile, issuance.EndModeFail, issuance.EndModeFailByUser} {
		t.Run(string(mode), func(t *testing.T) {
			rec, records := terminalBatch(t, "")
			witness := fixture(t, "-highwater-witness")
			add(t, repo, []credential.Record{witness}, storage.GrantWrite{})
			witness = record(t, repo, witness)
			grantKeys := []string{string(rec.ID) + "-client", string(rec.ID) + "-grant"}
			allocated, err := repo.Add(t.Context(), records, storage.GrantWrite{
				ID: string(rec.ID), KeyID: grantKeys[1], ClientInstanceKeyID: grantKeys[0], Value: []byte("opaque"),
			}, rec.ID)
			if err != nil {
				t.Fatal(err)
			}
			request := storage.IssuanceEndRequest{Record: rec, Mode: mode, HasCause: mode != issuance.EndModeReconcile}
			end, err := repo.PutIssuanceEnd(t.Context(), request)
			if err != nil || !end.NewDecision || end.ID != rec.ID || end.Mode != mode {
				t.Fatalf("first terminal=%+v,%v", end, err)
			}
			if mode == issuance.EndModeReconcile {
				if end.State != issuance.StateCompleted || !slices.Equal(end.CredentialIDs, []credential.ID{id(records[0]), id(records[1])}) {
					t.Fatal("completed identity", end)
				}
				for _, r := range records {
					if got, err := repo.Get(t.Context(), id(r)); err != nil || got.Dataset != r.Dataset {
						t.Fatal("completion lost record", err)
					}
				}
			} else {
				if end.State != issuance.StateFailed || end.ByUser != (mode == issuance.EndModeFailByUser) || !slices.Equal(end.GrantKeys, grantKeys) {
					t.Fatal("failed decision", end)
				}
				for _, r := range records {
					if _, err := repo.Get(t.Context(), id(r)); !errors.Is(err, storage.ErrNotFound) {
						t.Fatal("failure retained record", err)
					}
				}
			}
			opposite := issuance.EndModeFail
			if mode != issuance.EndModeReconcile {
				opposite = issuance.EndModeReconcile
			}
			observed, err := repo.PutIssuanceEnd(t.Context(), storage.IssuanceEndRequest{Record: rec, Mode: opposite, HasCause: true})
			if !errors.Is(err, issuance.ErrTransition) || observed.NewDecision || observed.State != end.State {
				t.Fatal("opposite terminal won", observed, err)
			}
			for _, batch := range [][]credential.Record{nil, records} {
				if _, err := repo.Add(t.Context(), batch, storage.GrantWrite{}, rec.ID); !errors.Is(err, issuance.ErrTransition) {
					t.Fatal("terminal Add fence", err)
				}
			}
			if mode != issuance.EndModeReconcile {
				pending, err := repo.PutIssuanceEnd(t.Context(), request)
				if err != nil || pending.NewDecision || !slices.Equal(pending.GrantKeys, end.GrantKeys) {
					t.Fatal("same-mode pending", pending, err)
				}
				beforeKeys, err := repo.ListPendingKeyDeletions(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if err := repo.AcknowledgeIssuanceKeyDeletions(t.Context(), storage.IssuanceKeyDeletions{ID: rec.ID, GrantKeys: []string{"outside-decision"}}); !errors.Is(err, storage.ErrConflict) {
					t.Fatal("out-of-decision grant acknowledgment is not a conflict", err)
				}
				afterEnd, ok, err := repo.LookupIssuanceEnd(t.Context(), rec.ID)
				if err != nil || !ok || !reflect.DeepEqual(pending, afterEnd) {
					t.Fatal("invalid grant acknowledgment changed terminal work", err)
				}
				afterKeys, err := repo.ListPendingKeyDeletions(t.Context())
				if err != nil || !slices.Equal(beforeKeys, afterKeys) {
					t.Fatal("invalid grant acknowledgment changed key queue", err)
				}
				if err := repo.AcknowledgeIssuanceKeyDeletions(t.Context(), storage.IssuanceKeyDeletions{ID: rec.ID, GrantKeys: end.GrantKeys}); err != nil {
					t.Fatal(err)
				}
			}
			observed, ok, err := repo.LookupIssuanceEnd(t.Context(), rec.ID)
			if err != nil || !ok || observed.NewDecision || len(observed.HolderKeys)+len(observed.GrantKeys) != 0 || observed.Mode != mode {
				t.Fatal("clean coherent observation", observed, ok, err)
			}
			next, err := repo.Put(t.Context(), witness, witness.Version)
			if err != nil || next != allocated+1 {
				t.Fatal("terminal decision or acknowledgment allocated a version", next, allocated, err)
			}
			if err := repo.Delete(t.Context(), id(witness), witness.AddedVersion); err != nil {
				t.Fatal(err)
			}
			if _, err := repo.PutIssuanceEnd(t.Context(), request); !errors.Is(err, issuance.ErrTransition) {
				t.Fatal("clean retry replayed success", err)
			}
			if mode == issuance.EndModeReconcile {
				for _, r := range records {
					stored := record(t, repo, r)
					if err := repo.Delete(t.Context(), id(r), stored.AddedVersion); err != nil {
						t.Fatal("explicit deletion refused", err)
					}
				}

				if _, err := repo.Add(t.Context(), records, storage.GrantWrite{}, ""); err != nil {
					t.Fatal("explicit import refused", err)
				}
				if _, err := repo.PutIssuanceEnd(t.Context(), storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true}); !errors.Is(err, issuance.ErrTransition) {
					t.Fatal("explicit deletion erased terminal authority", err)
				}
				for _, r := range records {
					if _, err := repo.Get(t.Context(), id(r)); err != nil {
						t.Fatal("stale failure deleted explicit reimport", err)
					}
				}
			}
		})
	}
	t.Run("complete set detach", func(t *testing.T) {
		rec, records := terminalBatch(t, "")
		shared := string(rec.ID) + "shared"
		version, err := repo.Add(t.Context(), records, storage.GrantWrite{ID: shared, KeyID: shared, Value: []byte("opaque")}, rec.ID)
		if err != nil {
			t.Fatal(err)
		}
		sibling := fixture(t, "sibling")
		sibling.Dataset = credential.DatasetID(string(rec.ID) + "sibling")
		if _, err := repo.Add(t.Context(), []credential.Record{sibling}, storage.GrantWrite{ID: shared, KeyID: shared, Value: []byte("ignored"), JoinVersion: version}, ""); err != nil {
			t.Fatal(err)
		}
		end, err := repo.PutIssuanceEnd(t.Context(), storage.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true})
		if err != nil || len(end.GrantKeys) != 0 {
			t.Fatal("sibling key retired", end, err)
		}
		got, ok, err := repo.LookupGrant(t.Context(), sibling.Dataset)
		if err != nil || !ok || !slices.Equal(got.Datasets, []credential.DatasetID{sibling.Dataset}) || got.Version != version {
			t.Fatal("combined detach restored removed membership", got, err)
		}
		noGrant(t, repo, records[0].Dataset)
	})
	t.Run("first decision race", func(t *testing.T) {
		rec, records := terminalBatch(t, "")
		if _, err := repo.Add(t.Context(), records, storage.GrantWrite{}, rec.ID); err != nil {
			t.Fatal(err)
		}
		outcomes := make([]storage.IssuanceEnd, 2)
		errs := race(2, func(n int) error {
			mode := issuance.EndModeReconcile
			if n == 1 {
				mode = issuance.EndModeFail
			}
			var err error
			outcomes[n], err = repo.PutIssuanceEnd(t.Context(), storage.IssuanceEndRequest{Record: rec, Mode: mode, HasCause: n == 1})
			return err
		})
		wins := 0
		for n, err := range errs {
			if err == nil && outcomes[n].NewDecision {
				wins++
			} else if !errors.Is(err, issuance.ErrTransition) {
				t.Fatal("race result", outcomes, errs)
			}
		}
		if wins != 1 {
			t.Fatal("multiple terminal decisions", outcomes, errs)
		}
		end, ok, err := repo.LookupIssuanceEnd(t.Context(), rec.ID)
		if err != nil || !ok {
			t.Fatal(err)
		}
		for _, r := range records {
			_, err := repo.Get(t.Context(), id(r))
			if end.State == issuance.StateCompleted && err != nil || end.State == issuance.StateFailed && !errors.Is(err, storage.ErrNotFound) {
				t.Fatal("split terminal transaction", end, err)
			}
		}
	})
}

// Record is a valid record for an adapter's own durability tests; ID names it.
func Record(t *testing.T, suffix string) credential.Record { return fixture(t, suffix) }

// ID is the credential ID the store keeps record under.
func ID(record credential.Record) credential.ID { return id(record) }
