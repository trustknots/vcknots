// Package repotest supplies the atomic Repository contract kit.
package repotest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/address/v2/base58"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/dataintegrity"
	cryptofixture "github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
)

func fixture(t *testing.T, suffix string) credential.Record {
	t.Helper()
	raw := []byte("repotest:" + t.Name() + suffix + "\x00\xff")
	parsed, err := credential.NewParsedCredential(raw, credential.ParsedCredential{Format: "repotest", KeyLocators: []credential.KeyLocator{{KeyID: "issuer"}}})
	if err != nil {
		t.Fatal(err)
	}
	id := credential.ID(parsed.Digest())
	dataset := credential.DatasetID(t.Name())
	record := credential.Record{
		Schema: credential.RecordSchema, Raw: raw, Format: "repotest", Dataset: dataset,
		Verification: credential.Verification{
			Issuer:    credential.IssuerID{Kind: credential.IssuerKindURL, Value: "https://issuer.example", DNSNames: []string{"issuer.example"}},
			RawDigest: parsed.Digest(), KeyResolution: credential.KeyResolutionX5C, Root: "anchor", Algorithm: "ES256", KeyThumbprint: "thumbprint",
			Authorities: map[string][]string{"etsi_tl": {"trusted-list"}}, Meta: map[string][][]string{"vct_values": {{"test"}}},
			Display: []credential.Display{{Locale: "en", Name: "Test"}}, ClaimDisplay: []credential.ClaimDisplay{{Path: credential.ClaimPath{"name"}, Label: "Name"}},
			At: time.Unix(10, 0).UTC(),
		},
		Status:   []credential.StatusCheck{{Reference: credential.StatusReference{Mechanism: credential.StatusMechanismBitstringStatusList, URI: "https://status.example", Index: 1, Purpose: "message", Size: 1, Messages: []credential.StatusMessage{{Value: 0, Message: "valid"}, {Value: 1, Message: "contact issuer"}}}, Meaning: credential.MeaningValid, Value: 0, CheckedAt: time.Unix(11, 0).UTC()}},
		Issuance: credential.IssuanceSnapshot{CredentialIssuer: "https://issuer.example", ConfigurationID: "config", Display: []credential.Display{{Name: "Issued"}}},
		BoundKey: "holder-key", LastPresented: time.Unix(12, 0).UTC(), PolicyDigest: "initial-policy",
	}
	record.BoundKey = string(id)
	return record
}

func id(record credential.Record) credential.ID { return credential.ID(record.Verification.RawDigest) }

func record(t *testing.T, repo wallet.Repository, record credential.Record) credential.Record {
	t.Helper()
	stored, err := repo.Get(t.Context(), id(record))
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

func add(t *testing.T, repo wallet.Repository, records []credential.Record, grant wallet.GrantWrite) uint64 {
	t.Helper()
	version, err := repo.Add(t.Context(), records, grant, "")
	if err != nil {
		t.Fatal(err)
	}
	return version
}

func grant(t *testing.T, repo wallet.Repository, dataset credential.DatasetID) wallet.Grant {
	t.Helper()
	g, ok, err := repo.LookupGrant(t.Context(), dataset)
	if err != nil || !ok || g.Version == 0 {
		t.Fatalf("LookupGrant = %+v, %t, %v; want stored grant", g, ok, err)
	}
	return g
}

func noGrant(t *testing.T, repo wallet.Repository, dataset credential.DatasetID) {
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
	for _, kind := range []error{wallet.ErrNotFound, wallet.ErrConflict, wallet.ErrUnavailable, issuance.ErrBoundKey, wallet.ErrConfig, credential.ErrSchema} {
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
func TestAddValidation(t *testing.T, repo wallet.Repository) {
	t.Helper()
	a := fixture(t, "validation")
	emptyDataset, otherDataset, oldSchema := a, a, a
	emptyDataset.Dataset = ""
	otherDataset.Dataset = "other"
	oldSchema.Schema = 1
	for _, row := range []struct {
		name    string
		records []credential.Record
		grant   wallet.GrantWrite
	}{
		{"empty Dataset", []credential.Record{emptyDataset}, wallet.GrantWrite{}},
		{"mixed Dataset", []credential.Record{a, otherDataset}, wallet.GrantWrite{}},
		{"old schema", []credential.Record{oldSchema}, wallet.GrantWrite{}},
		{"version without value", []credential.Record{a}, wallet.GrantWrite{Expect: 1}},
		{"empty batch with version without value", nil, wallet.GrantWrite{Expect: 1}},
	} {
		t.Run(row.name, func(t *testing.T) {
			TestArgument(t, func() error { _, err := repo.Add(t.Context(), row.records, row.grant, ""); return err }())
		})
	}
	for _, grant := range []wallet.GrantWrite{{}, {Value: []byte("ignored")}} {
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

// TestRepository runs the wallet.Repository contract suite against an empty,
// writable repository. It mutates the supplied repository; the caller owns
// its cleanup.
func TestRepository(t *testing.T, repo wallet.Repository) {
	t.Helper()
	ctx := t.Context()
	t.Run("R-A0 validation before read", func(t *testing.T) { TestAddValidation(t, repo) })
	t.Run("R-E cancelled calls", func(t *testing.T) {
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		a := fixture(t, "a")
		_, getErr := repo.Get(stopped, id(a))
		_, listErr := repo.List(stopped)
		_, putErr := repo.Put(stopped, a, 0)
		_, _, lookupErr := repo.LookupGrant(stopped, a.Dataset)
		_, grantErr := repo.PutGrant(stopped, wallet.GrantUpdate{ID: string(a.Dataset), Expect: 1, ExpectDatasets: []credential.DatasetID{a.Dataset}, Value: []byte("value")})
		_, pendingErr := repo.ListGrantKeys(stopped)
		for _, err := range []error{
			getErr, listErr, putErr, lookupErr, grantErr, pendingErr, repo.DeleteGrantKey(stopped, "key"),
			func() error {
				_, err := repo.Add(stopped, []credential.Record{a}, wallet.GrantWrite{ID: t.Name(), Value: []byte("grant")}, "")
				return err
			}(),
			repo.Delete(stopped, id(a), 0), repo.DeleteGrant(stopped, a.Dataset, 1),
		} {
			assertError(t, err, wallet.ErrUnavailable)
			assertError(t, err, context.Canceled)
		}
		_, err := repo.Get(ctx, id(a))
		assertError(t, err, wallet.ErrNotFound)
		noGrant(t, repo, a.Dataset)
	})
	t.Run("R-E List cancellation during iteration", func(t *testing.T) {
		baseline := &pollCancelContext{Context: ctx}
		if records, err := repo.List(baseline); err != nil || len(records) != 0 {
			t.Fatalf("empty List = %v, %v", records, err)
		}
		t.Logf("empty List cancellation polls = %d", baseline.polls.Load())
		add(t, repo, []credential.Record{fixture(t, "a"), fixture(t, "b"), fixture(t, "c")}, wallet.GrantWrite{})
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
		assertError(t, err, wallet.ErrUnavailable)
	})
	t.Run("R-A batch refusals", func(t *testing.T) {
		a, b := fixture(t, "a"), fixture(t, "b")
		add(t, repo, []credential.Record{a}, wallet.GrantWrite{ID: t.Name(), Value: []byte("original")})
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
		bad.LastPresented = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		unreadable := fixture(t, "unreadable")
		unreadable.Verification.ClaimDisplay = []credential.ClaimDisplay{{Path: credential.ClaimPath{json.Number("1e1000")}}}
		lossy := fixture(t, "lossy")
		lossy.Verification.Display[0].Name = "bad\xff"
		for _, row := range []struct {
			name      string
			batch     []credential.Record
			condition wallet.GrantWrite
			want      error
		}{
			{"R-A1 two Datasets precedes duplicate ID", []credential.Record{a, mixed}, wallet.GrantWrite{}, nil},
			{"R-A1 empty Dataset", []credential.Record{empty}, wallet.GrantWrite{}, nil},
			{"R-A2 stored ID precedes BoundKey", []credential.Record{b, a}, wallet.GrantWrite{}, wallet.ErrConflict},
			{"R-A2 repeated ID", []credential.Record{b, b}, wallet.GrantWrite{}, wallet.ErrConflict},
			{"R-A2 grant mismatch precedes BoundKey", []credential.Record{taken}, wallet.GrantWrite{ID: t.Name(), Expect: current.Version + 1, Value: []byte("replacement")}, wallet.ErrConflict},
			{"R-P1a stored BoundKey", []credential.Record{b, taken}, wallet.GrantWrite{ID: current.ID, Expect: current.Version, ReferenceOnly: true}, issuance.ErrBoundKey},
			{"R-P1b repeated BoundKey", []credential.Record{b, duplicateKey}, wallet.GrantWrite{}, issuance.ErrBoundKey},
			{"R-A3 encoding failure leaves no partial batch", []credential.Record{b, bad}, wallet.GrantWrite{ID: current.ID, Expect: current.Version, ReferenceOnly: true}, nil},
			{"R-A unreadable claim path", []credential.Record{b, unreadable}, wallet.GrantWrite{ID: current.ID, Expect: current.Version, ReferenceOnly: true}, nil},
			{"R-A lossy record", []credential.Record{lossy}, wallet.GrantWrite{}, nil},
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
		add(t, repo, nil, wallet.GrantWrite{ID: t.Name(), Value: []byte("ignored")})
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
		add(t, repo, unbound, wallet.GrantWrite{})
	})
	t.Run("R-U records and immutable identity", func(t *testing.T) {
		a, b := fixture(t, "a"), fixture(t, "b")
		if _, err := repo.Get(ctx, id(a)); !errors.Is(err, wallet.ErrNotFound) {
			t.Fatalf("Get missing = %v", err)
		}
		assertError(t, repo.Delete(ctx, id(a), 0), wallet.ErrNotFound)
		_, err := repo.Put(ctx, a, 0)
		assertError(t, err, wallet.ErrNotFound)
		a.Version, a.AddedVersion = 9999, 9999
		want := a
		want.Raw = bytes.Clone(a.Raw)
		want.Status = slices.Clone(a.Status)
		want.Status[0].Reference.Messages = slices.Clone(a.Status[0].Reference.Messages)
		add(t, repo, []credential.Record{a, b}, wallet.GrantWrite{})
		got := record(t, repo, a)
		if got.Version == 0 || got.Version == 9999 || got.AddedVersion != got.Version {
			t.Fatalf("Add versions = %d/%d", got.Version, got.AddedVersion)
		}
		want.Version, want.AddedVersion = got.Version, got.AddedVersion
		assertRecord(t, got, want)
		a.Raw[0] ^= 1
		a.Status[0].Reference.Messages[0].Message = "input mutation"
		got.Raw[0] ^= 1
		got.Status[0].Reference.Messages[0].Message = "caller mutation"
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
				listed[i].Status[0].Reference.Messages[0].Message = "list mutation"
			}
		}
		assertRecord(t, record(t, repo, want), want)
		for _, change := range []func(*credential.Record){func(r *credential.Record) { r.Dataset = "moved" }, func(r *credential.Record) { r.BoundKey = "moved" }} {
			next := want
			change(&next)
			_, err := repo.Put(ctx, next, want.Version+1)
			assertError(t, err, wallet.ErrConflict)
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
		next.PolicyDigest, next.LastPresented = "updated", time.Unix(99, 0).UTC()
		next.Status[0].Meaning = credential.MeaningSuspended
		next.Status[0].Reference.Messages[1].Message = "updated message"
		version, err := repo.Put(ctx, next, want.Version)
		if err != nil || version == want.Version || version == 0 {
			t.Fatalf("Put = %d, %v", version, err)
		}
		next.Version, next.AddedVersion = version, want.AddedVersion
		assertRecord(t, record(t, repo, want), next)
		assertError(t, repo.Delete(ctx, id(want), version), wallet.ErrConflict)
		if err := repo.Delete(ctx, id(want), want.AddedVersion); err != nil {
			t.Fatalf("Delete despite Put = %v", err)
		}
	})
	t.Run("R-U time instants", func(t *testing.T) {
		a := fixture(t, "local-time")
		// Now retains both Local and the monotonic reading, unlike a subsequent Local or UTC call.
		at := time.Now()
		a.Verification.At, a.LastPresented = at, at
		a.Status[0].CheckedAt = at
		a.Status[0].ValidUntil = at.Add(time.Hour)
		a.Status[0].RecheckAfter = at.Add(time.Minute)
		add(t, repo, []credential.Record{a}, wallet.GrantWrite{})
		got := record(t, repo, a)
		for name, pair := range map[string][2]time.Time{
			"Verification.At": {a.Verification.At, got.Verification.At},
			"LastPresented":   {a.LastPresented, got.LastPresented},
			"CheckedAt":       {a.Status[0].CheckedAt, got.Status[0].CheckedAt},
			"ValidUntil":      {a.Status[0].ValidUntil, got.Status[0].ValidUntil},
			"RecheckAfter":    {a.Status[0].RecheckAfter, got.Status[0].RecheckAfter},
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
			_, err := repo.PutGrant(ctx, wallet.GrantUpdate{ID: string(a.Dataset), Expect: expect, ExpectDatasets: []credential.DatasetID{a.Dataset}, Value: []byte("orphan")})
			if expect == 0 {
				TestArgument(t, err)
			} else {
				assertError(t, err, wallet.ErrNotFound)
			}
		}
		add(t, repo, []credential.Record{a}, wallet.GrantWrite{})
		_, err := repo.PutGrant(ctx, wallet.GrantUpdate{ID: string(a.Dataset), Expect: 0, ExpectDatasets: []credential.DatasetID{a.Dataset}, Value: []byte("first")})
		TestArgument(t, err)
		noGrant(t, repo, a.Dataset)
		value := []byte("opaque\x00\xffsecret")
		add(t, repo, []credential.Record{b}, wallet.GrantWrite{ID: t.Name(), Value: value})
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
		version, err := repo.PutGrant(ctx, wallet.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: value})
		if err != nil || version == 0 || version == g.Version {
			t.Fatalf("PutGrant = %d, %v", version, err)
		}
		value[0] ^= 1
		rotated := grant(t, repo, a.Dataset)
		if !bytes.Equal(rotated.Value, []byte("rotated")) {
			t.Fatalf("PutGrant aliases input: %q", rotated.Value)
		}
		_, err = repo.PutGrant(ctx, wallet.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte("stale")})
		assertError(t, err, wallet.ErrConflict)
		assertError(t, repo.DeleteGrant(ctx, a.Dataset, g.Version), wallet.ErrConflict)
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
		add(t, repo, []credential.Record{a, b}, wallet.GrantWrite{ID: t.Name(), Value: []byte("grant")})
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
		v, err = repo.PutGrant(ctx, wallet.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte("rotated")})
		if err != nil {
			t.Fatal(err)
		}
		unique(v)
		if err := repo.Delete(ctx, id(a), a.AddedVersion); err != nil {
			t.Fatal(err)
		}
		next := a
		next.PolicyDigest = "reimport"
		add(t, repo, []credential.Record{next}, wallet.GrantWrite{})
		next = record(t, repo, next)
		if next.Version == a.Version {
			t.Fatal("v2 == v1 after reimport")
		}
		unique(next.Version)
		if next.AddedVersion != next.Version {
			t.Fatal("reimport AddedVersion differs")
		}
		_, err = repo.Put(ctx, a, a.Version)
		assertError(t, err, wallet.ErrConflict)
		assertError(t, repo.Delete(ctx, id(a), a.AddedVersion), wallet.ErrConflict)
		assertRecord(t, record(t, repo, next), next)
	})
	t.Run("R-GV stale grant and NEW-1", func(t *testing.T) {
		a, b, c := fixture(t, "a"), fixture(t, "b"), fixture(t, "c")
		add(t, repo, []credential.Record{a}, wallet.GrantWrite{ID: t.Name(), Value: []byte("g1")})
		a = record(t, repo, a)
		g := grant(t, repo, a.Dataset)
		fresh := fixture(t, "conflicting-first-grant")
		assertError(t, func() error {
			_, err := repo.Add(ctx, []credential.Record{fresh}, wallet.GrantWrite{ID: t.Name(), Value: []byte("g2")}, "")
			return err
		}(), wallet.ErrConflict)
		_, freshErr := repo.Get(ctx, id(fresh))
		assertError(t, freshErr, wallet.ErrNotFound)
		if !reflect.DeepEqual(grant(t, repo, a.Dataset), g) {
			t.Fatal("first-grant conflict changed grant")
		}
		for _, expected := range []uint64{g.Version, g.Version + 1} {
			TestArgument(t, func() error {
				_, err := repo.Add(ctx, []credential.Record{fresh}, wallet.GrantWrite{ID: t.Name(), Expect: expected}, "")
				return err
			}())
			_, freshErr = repo.Get(ctx, id(fresh))
			assertError(t, freshErr, wallet.ErrNotFound)
		}
		if err := repo.Delete(ctx, id(a), a.AddedVersion); err != nil {
			t.Fatal(err)
		}
		assertError(t, func() error {
			_, err := repo.Add(ctx, []credential.Record{b}, wallet.GrantWrite{ID: t.Name(), Expect: g.Version, Value: []byte("resurrected")}, "")
			return err
		}(), wallet.ErrConflict)
		_, err := repo.Get(ctx, id(b))
		assertError(t, err, wallet.ErrNotFound)
		noGrant(t, repo, a.Dataset)
		_, err = repo.PutGrant(ctx, wallet.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte("g1")})
		assertError(t, err, wallet.ErrNotFound)
		add(t, repo, []credential.Record{c}, wallet.GrantWrite{})
		_, err = repo.PutGrant(ctx, wallet.GrantUpdate{ID: string(a.Dataset), Expect: 0, ExpectDatasets: []credential.DatasetID{a.Dataset}, Value: []byte("g1")})
		TestArgument(t, err)
		_, err = repo.PutGrant(ctx, wallet.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte("g1")})
		assertError(t, err, wallet.ErrNotFound)
		assertError(t, func() error {
			_, err := repo.Add(ctx, []credential.Record{b}, wallet.GrantWrite{ID: t.Name(), Expect: g.Version, Value: []byte("stale")}, "")
			return err
		}(), wallet.ErrConflict)
		noGrant(t, repo, a.Dataset)
		d := fixture(t, "d")
		add(t, repo, []credential.Record{d}, wallet.GrantWrite{ID: t.Name() + "-next", Value: []byte{}})
		g = grant(t, repo, a.Dataset)
		if g.Value == nil || len(g.Value) != 0 {
			t.Fatal("non-nil empty grant was not stored")
		}
		refreshed := fixture(t, "refreshed")
		v, err := repo.PutGrant(ctx, wallet.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte("refreshed grant")})
		if err != nil {
			t.Fatal(err)
		}
		add(t, repo, []credential.Record{refreshed}, wallet.GrantWrite{ID: g.ID, Expect: v, ReferenceOnly: true})
		rotated := grant(t, repo, a.Dataset)
		if rotated.Version == g.Version || string(rotated.Value) != "refreshed grant" {
			t.Fatal("PutGrant did not rotate the matching grant")
		}
		g = rotated
		joined := fixture(t, "joined")
		add(t, repo, []credential.Record{joined}, wallet.GrantWrite{})
		if !reflect.DeepEqual(grant(t, repo, a.Dataset), g) {
			t.Fatal("Add without Value changed grant")
		}
		if err := repo.DeleteGrant(ctx, a.Dataset, g.Version); err != nil {
			t.Fatal(err)
		}
		noGrant(t, repo, a.Dataset)
		e := fixture(t, "e")
		assertError(t, func() error {
			_, err := repo.Add(ctx, []credential.Record{e}, wallet.GrantWrite{ID: t.Name(), Expect: g.Version, Value: []byte("stale")}, "")
			return err
		}(), wallet.ErrConflict)
		noGrant(t, repo, a.Dataset)
	})
	t.Run("R-C1 compare-and-set", func(t *testing.T) {
		a := fixture(t, "a")
		add(t, repo, []credential.Record{a}, wallet.GrantWrite{ID: t.Name(), Value: []byte("grant")})
		for round := range 16 {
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
					assertError(t, err, wallet.ErrConflict)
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
				_, err := repo.PutGrant(ctx, wallet.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte(fmt.Sprint(i))})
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
					assertError(t, err, wallet.ErrConflict)
				}
			}
			if successes != 1 {
				t.Fatalf("%d successful grant writers", successes)
			}
		}
	})
	t.Run("R-C2 concurrent BoundKey", func(t *testing.T) {
		for round := range 16 {
			records := make([]credential.Record, 8)
			for i := range records {
				records[i] = fixture(t, fmt.Sprintf("%d-%d", round, i))
				records[i].BoundKey = fmt.Sprintf("%s-%d", t.Name(), round)
			}
			results := race(8, func(i int) error {
				return func() error {
					_, err := repo.Add(ctx, []credential.Record{records[i]}, wallet.GrantWrite{}, "")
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
		for round := range 16 {
			batch := make([]credential.Record, 8)
			for i := range batch {
				batch[i] = fixture(t, fmt.Sprintf("%d-%d", round, i))
				batch[i].Dataset = credential.DatasetID(fmt.Sprintf("%s-%d", t.Name(), round))
			}
			add(t, repo, batch, wallet.GrantWrite{ID: string(batch[0].Dataset), Value: []byte("grant")})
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
		for round := range 16 {
			a := fixture(t, fmt.Sprint(round))
			a.Dataset = credential.DatasetID(fmt.Sprintf("%s-%d", t.Name(), round))
			add(t, repo, []credential.Record{a}, wallet.GrantWrite{ID: string(a.Dataset), Value: []byte("grant")})
			a = record(t, repo, a)
			g := grant(t, repo, a.Dataset)
			results := race(9, func(i int) error {
				if i == 0 {
					return repo.Delete(ctx, id(a), a.AddedVersion)
				}
				_, err := repo.PutGrant(ctx, wallet.GrantUpdate{ID: g.ID, Expect: g.Version, ExpectDatasets: g.Datasets, Value: []byte(fmt.Sprint(i))})
				return err
			})
			if results[0] != nil {
				t.Fatal(results[0])
			}
			successes := 0
			for _, err := range results[1:] {
				if err == nil {
					successes++
				} else if !errors.Is(err, wallet.ErrNotFound) {
					assertError(t, err, wallet.ErrConflict)
				}
			}
			if successes > 1 {
				t.Fatal("multiple grant rotations succeeded")
			}
			noGrant(t, repo, a.Dataset)
		}
	})
	t.Run("R-C5 stale writers versus reimport", func(t *testing.T) {
		for round := range 16 {
			a := fixture(t, fmt.Sprint(round))
			add(t, repo, []credential.Record{a}, wallet.GrantWrite{})
			a = record(t, repo, a)
			if err := repo.Delete(ctx, id(a), a.AddedVersion); err != nil {
				t.Fatal(err)
			}
			next := a
			next.PolicyDigest = "reimport"
			added := make(chan struct{})
			results := race(3, func(i int) error {
				if i == 0 {
					_, err := repo.Add(ctx, []credential.Record{next}, wallet.GrantWrite{}, "")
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
					if !errors.Is(err, wallet.ErrNotFound) {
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
			assertError(t, results[1], wallet.ErrConflict)
			assertError(t, results[2], wallet.ErrConflict)
			stored := record(t, repo, next)
			if stored.PolicyDigest != "reimport" {
				t.Fatal("stale writer changed reimport")
			}
		}
	})
	t.Run("R-C6 refresh versus last Delete", func(t *testing.T) {
		for round := range 32 {
			a := fixture(t, fmt.Sprintf("%d-original", round))
			a.Dataset = credential.DatasetID(fmt.Sprintf("%s-%d", t.Name(), round))
			add(t, repo, []credential.Record{a}, wallet.GrantWrite{ID: string(a.Dataset), Value: []byte("grant")})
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
					_, err := repo.Add(ctx, []credential.Record{batch[i-1]}, wallet.GrantWrite{ID: string(a.Dataset), Expect: g.Version, Value: []byte("refreshed")}, "")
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
					assertError(t, err, wallet.ErrConflict)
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
		write := wallet.GrantWrite{ID: t.Name(), Value: []byte("shared-token")}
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
		write := wallet.GrantWrite{ID: t.Name(), Value: []byte("original")}
		write.JoinVersion = add(t, repo, []credential.Record{a}, write)
		add(t, repo, []credential.Record{b}, write)
		current := grant(t, repo, a.Dataset)
		_, err := repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: current.ID, Expect: current.Version, ExpectDatasets: []credential.DatasetID{a.Dataset, b.Dataset}, Value: []byte("rotated")})
		if err != nil {
			t.Fatalf("valid canonical UTF-8 membership refused: %v", err)
		}
	})
	t.Run("R-CAS complete membership", func(t *testing.T) { testGrantMembership(t, repo) })
	t.Run("R-REF reference only", func(t *testing.T) { testGrantReference(t, repo) })

	t.Run("R-END terminal authority", func(t *testing.T) { testTerminalAuthority(t, repo) })
}

func testSharedGrants(t *testing.T, repo wallet.Repository) {
	ctx := t.Context()
	a, b := fixture(t, "shared-a"), fixture(t, "shared-b")
	b.Dataset += "-b"
	write := wallet.GrantWrite{ID: t.Name() + "-grant", KeyID: t.Name() + "-key", Value: []byte("token-1")}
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
	v, err := repo.PutGrant(ctx, wallet.GrantUpdate{ID: second.ID, Expect: second.Version, ExpectDatasets: second.Datasets, Value: []byte("token-2")})
	if err != nil {
		t.Fatal(err)
	}
	if g := grant(t, repo, b.Dataset); g.Version != v || string(g.Value) != "token-2" {
		t.Fatal("rotation left a stale sibling token")
	}
	fresh := fixture(t, "refresh")
	fresh.Dataset = b.Dataset
	reference := wallet.GrantWrite{ID: write.ID, KeyID: write.KeyID, Expect: second.Version, ReferenceOnly: true}
	assertError(t, func() error { _, err := repo.Add(ctx, []credential.Record{fresh}, reference, ""); return err }(), wallet.ErrConflict)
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
	pending, err := repo.ListGrantKeys(ctx)
	if err != nil || slices.Contains(pending, write.KeyID) {
		t.Fatal("live sibling key scheduled for deletion", err)
	}
	for _, r := range []credential.Record{b, fresh} {
		if err := repo.Delete(ctx, id(r), record(t, repo, r).AddedVersion); err != nil {
			t.Fatal(err)
		}
	}
	pending, err = repo.ListGrantKeys(ctx)
	if err != nil || !slices.Contains(pending, write.KeyID) {
		t.Fatal("last reference lost key deletion intent", err)
	}
	fresh = fixture(t, "retired-key")
	write.ID, write.Expect, write.JoinVersion = t.Name()+"-new", 0, 0
	assertError(t, func() error { _, err := repo.Add(ctx, []credential.Record{fresh}, write, ""); return err }(), wallet.ErrConflict)
	if err := repo.DeleteGrantKey(ctx, write.KeyID); err != nil {
		t.Fatal(err)
	}
	pending, err = repo.ListGrantKeys(ctx)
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
	pending, err = repo.ListGrantKeys(ctx)
	if err != nil || slices.Contains(pending, write.KeyID) {
		t.Fatal("another grant still names the retired key", err)
	}
	if err := repo.DeleteGrant(ctx, d.Dataset, grant(t, repo, d.Dataset).Version); err != nil {
		t.Fatal(err)
	}
	pending, err = repo.ListGrantKeys(ctx)
	if err != nil || !slices.Contains(pending, write.KeyID) {
		t.Fatal("last grant lost key deletion intent", err)
	}
	if err := repo.DeleteGrantKey(ctx, write.KeyID); err != nil {
		t.Fatal(err)
	}
}

func testGrantKeyAdmission(t *testing.T, repo wallet.Repository) {
	a := fixture(t, "admission")
	for _, invalid := range []string{"", strings.Repeat("x", 32769), string([]byte{0xff})} {
		_, _, lookup := repo.LookupGrant(t.Context(), credential.DatasetID(invalid))
		_, put := repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: string(credential.DatasetID(invalid)), Expect: 1, ExpectDatasets: []credential.DatasetID{credential.DatasetID(invalid)}, Value: []byte("grant")})
		drop := repo.DeleteGrant(t.Context(), credential.DatasetID(invalid), 1)
		_, add := repo.Add(t.Context(), []credential.Record{a}, wallet.GrantWrite{ID: invalid, Value: []byte("grant")}, "")
		for _, err := range []error{lookup, put, drop, add} {
			assertError(t, err, credential.ErrMalformed)
		}
		if invalid != "" {
			assertError(t, func() error {
				_, err := repo.Add(t.Context(), []credential.Record{a}, wallet.GrantWrite{ID: "key-id", KeyID: invalid, Value: []byte("grant")}, "")
				return err
			}(), credential.ErrMalformed)
		}
		bad := a
		bad.Dataset = credential.DatasetID(invalid)
		assertError(t, func() error {
			_, err := repo.Add(t.Context(), []credential.Record{bad}, wallet.GrantWrite{}, "")
			return err
		}(), credential.ErrMalformed)
	}
	maximum := strings.Repeat("m", 32768)
	a.Dataset = credential.DatasetID(maximum)
	add(t, repo, []credential.Record{a}, wallet.GrantWrite{ID: maximum, Value: []byte("maximum")})
	if grant(t, repo, a.Dataset).ID != maximum {
		t.Fatal("maximum-size grant key changed")
	}
}

func testGrantJoinVersion(t *testing.T, repo wallet.Repository) {
	ctx := t.Context()
	a, b := fixture(t, "grant-a"), fixture(t, "grant-b")
	a.Dataset += "-other"
	shared := wallet.GrantWrite{ID: t.Name() + "-g", KeyID: t.Name() + "-kg", Value: []byte("g-token")}
	shared.JoinVersion = add(t, repo, []credential.Record{a}, shared)
	add(t, repo, []credential.Record{b}, wallet.GrantWrite{ID: t.Name() + "-p", KeyID: t.Name() + "-kp", Value: []byte("p-token")})
	current := grant(t, repo, b.Dataset)
	sharedBefore := grant(t, repo, a.Dataset)
	for _, expected := range []uint64{0, current.Version} {
		if expected != 0 {
			if _, err := repo.PutGrant(ctx, wallet.GrantUpdate{ID: current.ID, Expect: current.Version, ExpectDatasets: current.Datasets, Value: []byte("newer-p-token")}); err != nil {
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
		pending, err := repo.ListGrantKeys(ctx)
		if err != nil || slices.Contains(pending, current.KeyID) {
			t.Fatal("stale join retired a live key", err)
		}
	}
}

func testGrantMembership(t *testing.T, repo wallet.Repository) {
	for _, action := range []string{"join", "detach"} {
		t.Run(action, func(t *testing.T) {
			a, b := fixture(t, "a"), fixture(t, "b")
			b.Dataset += "-b"
			write := wallet.GrantWrite{ID: t.Name(), KeyID: t.Name() + "-key", Value: []byte("original")}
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
			update := wallet.GrantUpdate{ID: original.ID, Expect: original.Version, ExpectDatasets: original.Datasets, Value: []byte("rotated")}
			_, err = repo.PutGrant(t.Context(), update)
			assertError(t, err, wallet.ErrConflict)
			after, err := repo.List(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			slices.SortFunc(before, func(a, b credential.Record) int { return bytes.Compare(a.Raw, b.Raw) })
			slices.SortFunc(after, func(a, b credential.Record) int { return bytes.Compare(a.Raw, b.Raw) })
			if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(current, grant(t, repo, a.Dataset)) {
				t.Fatal("membership CAS changed original records or grant")
			}
			keys, err := repo.ListGrantKeys(t.Context())
			if err != nil || slices.Contains(keys, write.KeyID) {
				t.Fatal("failed CAS retired a live key", err)
			}
		})
	}
}

func testGrantReference(t *testing.T, repo wallet.Repository) {
	for _, action := range []string{"member deleted", "later version"} {
		t.Run(action, func(t *testing.T) {
			a, b := fixture(t, "a"), fixture(t, "b")
			b.Dataset += "-b"
			write := wallet.GrantWrite{ID: t.Name(), Value: []byte("original")}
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
				_, err := repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: original.ID, Expect: original.Version, ExpectDatasets: original.Datasets, Value: []byte("later")})
				if err != nil {
					t.Fatal(err)
				}
			}
			current := grant(t, repo, b.Dataset)
			_, err := repo.Add(t.Context(), []credential.Record{fresh}, wallet.GrantWrite{ID: original.ID, Expect: original.Version, ReferenceOnly: true}, "")
			assertError(t, err, wallet.ErrConflict)
			_, err = repo.Get(t.Context(), id(fresh))
			assertError(t, err, wallet.ErrNotFound)
			if !reflect.DeepEqual(current, grant(t, repo, b.Dataset)) {
				t.Fatal("reference rotated or reattached grant")
			}
		})
	}
}

func terminalBatch(t *testing.T, suffix string) (issuance.Record, []credential.Record) {
	t.Helper()
	is, err := issuance.Begin(issuance.ID(t.Name()+suffix), "https://issuer.example", nil, credential.Policy{Formats: []string{"<>&\u2028\u2029"}})
	if err != nil {
		t.Fatal(err)
	}
	rec := is.Record()
	digest, err := rec.Policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	records := []credential.Record{fixture(t, suffix+"a"), fixture(t, suffix+"b")}
	for n := range records {
		records[n].Dataset = is.Dataset("")
		records[n].BoundKey = ""
		records[n].PolicyDigest = digest
		rec.Issued = append(rec.Issued, issuance.IssuedCredential{ID: id(records[n]), PolicyDigest: digest})
	}
	if _, err := issuance.Restore(rec); err != nil {
		t.Fatal(err)
	}
	return rec, records
}

func testTerminalAuthority(t *testing.T, repo wallet.Repository) {
	t.Helper()
	for _, mode := range []issuance.EndMode{issuance.EndModeReconcile, issuance.EndModeFail, issuance.EndModeFailByUser} {
		t.Run(string(mode), func(t *testing.T) {
			rec, records := terminalBatch(t, "")
			witness := fixture(t, "-highwater-witness")
			add(t, repo, []credential.Record{witness}, wallet.GrantWrite{})
			witness = record(t, repo, witness)
			allocated, err := repo.Add(t.Context(), records, wallet.GrantWrite{ID: string(rec.ID), KeyID: string(rec.ID) + "-grant", Value: []byte("opaque")}, rec.ID)
			if err != nil {
				t.Fatal(err)
			}
			request := wallet.IssuanceEndRequest{Record: rec, Mode: mode, HasCause: mode != issuance.EndModeReconcile}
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
				if end.State != issuance.StateFailed || end.ByUser != (mode == issuance.EndModeFailByUser) || len(end.GrantKeys) != 1 {
					t.Fatal("failed decision", end)
				}
				for _, r := range records {
					if _, err := repo.Get(t.Context(), id(r)); !errors.Is(err, wallet.ErrNotFound) {
						t.Fatal("failure retained record", err)
					}
				}
			}
			opposite := issuance.EndModeFail
			if mode != issuance.EndModeReconcile {
				opposite = issuance.EndModeReconcile
			}
			observed, err := repo.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: rec, Mode: opposite, HasCause: true})
			if !errors.Is(err, issuance.ErrTransition) || observed.NewDecision || observed.State != end.State {
				t.Fatal("opposite terminal won", observed, err)
			}
			for _, batch := range [][]credential.Record{nil, records} {
				if _, err := repo.Add(t.Context(), batch, wallet.GrantWrite{}, rec.ID); !errors.Is(err, issuance.ErrTransition) {
					t.Fatal("terminal Add fence", err)
				}
			}
			if mode != issuance.EndModeReconcile {
				pending, err := repo.PutIssuanceEnd(t.Context(), request)
				if err != nil || pending.NewDecision || !slices.Equal(pending.GrantKeys, end.GrantKeys) {
					t.Fatal("same-mode pending", pending, err)
				}
				beforeKeys, err := repo.ListGrantKeys(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if err := repo.DeleteIssuanceKeys(t.Context(), wallet.IssuanceKeys{ID: rec.ID, GrantKeys: []string{"outside-decision"}}); !errors.Is(err, wallet.ErrConflict) {
					t.Fatal("out-of-decision grant acknowledgment is not a conflict", err)
				}
				afterEnd, ok, err := repo.LookupIssuanceEnd(t.Context(), rec.ID)
				if err != nil || !ok || !reflect.DeepEqual(pending, afterEnd) {
					t.Fatal("invalid grant acknowledgment changed terminal work", err)
				}
				afterKeys, err := repo.ListGrantKeys(t.Context())
				if err != nil || !slices.Equal(beforeKeys, afterKeys) {
					t.Fatal("invalid grant acknowledgment changed key queue", err)
				}
				if err := repo.DeleteIssuanceKeys(t.Context(), wallet.IssuanceKeys{ID: rec.ID, GrantKeys: end.GrantKeys}); err != nil {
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

				if _, err := repo.Add(t.Context(), records, wallet.GrantWrite{}, ""); err != nil {
					t.Fatal("explicit import refused", err)
				}
				if _, err := repo.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true}); !errors.Is(err, issuance.ErrTransition) {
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
		version, err := repo.Add(t.Context(), records, wallet.GrantWrite{ID: shared, KeyID: shared, Value: []byte("opaque")}, rec.ID)
		if err != nil {
			t.Fatal(err)
		}
		sibling := fixture(t, "sibling")
		sibling.Dataset = credential.DatasetID(string(rec.ID) + "sibling")
		if _, err := repo.Add(t.Context(), []credential.Record{sibling}, wallet.GrantWrite{ID: shared, KeyID: shared, Value: []byte("ignored"), JoinVersion: version}, ""); err != nil {
			t.Fatal(err)
		}
		end, err := repo.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true})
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
		if _, err := repo.Add(t.Context(), records, wallet.GrantWrite{}, rec.ID); err != nil {
			t.Fatal(err)
		}
		outcomes := make([]wallet.IssuanceEnd, 2)
		errs := race(2, func(n int) error {
			mode := issuance.EndModeReconcile
			if n == 1 {
				mode = issuance.EndModeFail
			}
			var err error
			outcomes[n], err = repo.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: rec, Mode: mode, HasCause: n == 1})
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
			if end.State == issuance.StateCompleted && err != nil || end.State == issuance.StateFailed && !errors.Is(err, wallet.ErrNotFound) {
				t.Fatal("split terminal transaction", end, err)
			}
		}
	})
}

// DIDPresentationAdapters supplies concrete formats, signing and DID resolution from the caller.
type DIDPresentationAdapters struct {
	JWTVC, LDPVC wallet.Format
	Keys         func() key.Store
	DID          func(string, *http.Client) (wallet.PublicKeyResolver, error)
}

// TestDIDPresentation exercises admission, persistence and reconstructed
// presentation. The open and Keys callbacks must supply a fresh repository
// and key store for each subtest.
func TestDIDPresentation(t *testing.T, open func(*testing.T) wallet.Repository, adapters DIDPresentationAdapters) {
	for _, formatID := range []string{"jwt_vc_json", "ldp_vc"} {
		for _, method := range []string{"jwk", "key", "web"} {
			modes := []string{"unchanged", "handle substitution", "missing key"}
			if method == "web" {
				modes = append(modes, "rename", "explicit unchanged", "explicit rename", "rotation", "rotation and handle substitution", "relationship removed", "same key multiple methods", "fetch unavailable", "resolver fetch", "resolver config", "resolver cancel", "resolver deadline", "resolver unknown", "resolver refused", "resolver mixed")
			}
			for _, mode := range modes {
				t.Run(formatID+"/"+method+"/"+mode, func(t *testing.T) {
					repo := open(t)
					keys := &presentationKeys{Store: adapters.Keys()}
					refs, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseCredentialBinding})
					if err != nil {
						t.Fatal(err)
					}
					held := refs[0]
					var holderMembers map[string]any
					if err := json.Unmarshal(held.Public.JWK(), &holderMembers); err != nil {
						t.Fatal(err)
					}
					holderMembers["history"] = map[string]any{"integer": json.Number("9007199254740993"), "decimal": json.Number("1.234567890123456789"), "label": "<>&日本\u2028", "nested": []any{json.Number("1e+99"), true}}
					canonicalPublic, err := json.Marshal(holderMembers)
					if err != nil {
						t.Fatal(err)
					}
					noncompact, err := json.MarshalIndent(holderMembers, "", "  ")
					if err != nil {
						t.Fatal(err)
					}
					held.Public, err = key.ParsePublicKey(noncompact)
					if err != nil {
						t.Fatal(err)
					}
					public, err := held.Public.CryptoKey()
					if err != nil {
						t.Fatal(err)
					}
					holder := "did:jwk:" + base64.RawURLEncoding.EncodeToString(held.Public.JWK())
					if method == "key" {
						holder = "did:key:z" + base58.Encode(append([]byte{0xed, 0x01}, public.(ed25519.PublicKey)...)) //nolint:errcheck // The holder fixture was generated as an Ed25519 key.
					}
					var client *http.Client
					current, methodID, authenticated, multiple := held.Public, "held", true, false
					unavailable := false
					if method == "web" {
						holder = "did:web:holder.example.com"
						server, c := cryptofixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							if unavailable {
								w.WriteHeader(http.StatusServiceUnavailable)
								return
							}
							methods := []any{map[string]any{"id": "#" + methodID, "controller": holder, "type": "JsonWebKey", "publicKeyJwk": json.RawMessage(current.JWK())}}
							authentication := []string{}
							if authenticated {
								authentication = append(authentication, "#"+methodID)
							}
							if multiple {
								methods = append(methods, map[string]any{"id": "#aaa", "controller": holder, "type": "JsonWebKey", "publicKeyJwk": json.RawMessage(current.JWK())})
								authentication = append(authentication, "#aaa")
							}
							if err := json.NewEncoder(w).Encode(map[string]any{"id": holder, "verificationMethod": methods, "authentication": authentication, "assertionMethod": []string{"#" + methodID}}); err != nil {
								t.Error(err)
							}
						}))
						client = c
						transport := client.Transport.(*http.Transport).Clone() //nolint:errcheck // The TLS fixture supplies an *http.Transport.
						transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
							return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
						}
						client.Transport = transport
						client.Timeout = time.Second
					}
					subject := holder
					if strings.HasPrefix(mode, "explicit") {
						subject += "#held"
					}
					resolver, err := adapters.DID(method, client)
					if err != nil {
						t.Fatal(err)
					}
					issuerPrivate := cryptofixture.Key(t, jose.EdDSA).(ed25519.PrivateKey) //nolint:errcheck // The EdDSA fixture supplies an Ed25519 private key.
					issuerBytes, err := (jose.JSONWebKey{Key: issuerPrivate.Public()}).MarshalJSON()
					if err != nil {
						t.Fatal(err)
					}
					issuerPublic, err := key.ParsePublicKey(issuerBytes)
					if err != nil {
						t.Fatal(err)
					}
					issuer := presentationIssuer{public: issuerPublic}
					controlledResolver := &presentationResolver{PublicKeyResolver: resolver}
					resolver = controlledResolver
					format := adapters.JWTVC
					algorithm := "EdDSA"
					if formatID == "ldp_vc" {
						format = adapters.LDPVC
						algorithm = dataintegrity.CryptosuiteEdDSARDFC2022
					}
					document := map[string]any{"@context": []string{"https://www.w3.org/ns/credentials/v2", "https://w3id.org/security/data-integrity/v2"}, "type": []string{"VerifiableCredential"}, "issuer": "https://issuer.example", "credentialSubject": map[string]any{"id": subject, "name": "Ada"}}
					var raw []byte
					if formatID == "ldp_vc" {
						body, e := json.Marshal(document)
						if e != nil {
							t.Fatal(e)
						}
						raw, err = dataintegrity.SignEdDSARDFC2022(body, dataintegrity.ProofOptions{VerificationMethod: "https://issuer.example/key", ProofPurpose: dataintegrity.ProofPurposeAssertionMethod, Created: cryptofixture.Now.Add(-time.Minute)}, dataintegrity.Contexts(), func(message []byte) ([]byte, error) { return ed25519.Sign(issuerPrivate, message), nil })
					} else {
						body, e := json.Marshal(map[string]any{"iss": "https://issuer.example", "sub": subject, "vc": document})
						if e != nil {
							t.Fatal(e)
						}
						token, e := jws.Sign(jose.EdDSA, map[string]any{"kid": "https://issuer.example/key"}, body, func(message []byte) ([]byte, error) { return ed25519.Sign(issuerPrivate, message), nil })
						raw, err = []byte(token), e
					}
					if err != nil {
						t.Fatal(err)
					}
					now := cryptofixture.Now
					options := wallet.Options{Repository: repo, Keys: keys, Formats: []wallet.Format{format}, IssuerKeys: []wallet.PublicKeyResolver{issuer, resolver}, CredentialPolicy: credential.Policy{Formats: []string{formatID}, SigningAlgorithms: []string{algorithm}, DIDMethods: []string{"key", "jwk", "web"}, RequireKeyBinding: true, Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}}}, PresentationPolicy: presentation.Policy{AllowUnsignedDCAPI: true, Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}, Now: func() time.Time { return now }}
					w, err := wallet.New(options)
					if err != nil {
						t.Fatal(err)
					}
					events, err := w.Credentials().Import(t.Context(), raw, formatID, held)
					if err != nil || events.ID == "" {
						t.Fatal("real admission failed", events, err)
					}
					before, err := repo.Get(t.Context(), events.ID)
					if err != nil {
						t.Fatal(err)
					}
					if before.HolderPublic == nil || !bytes.Equal(before.HolderPublic.JWK(), canonicalPublic) {
						t.Fatal("persisted admission identity lost")
					}
					for _, mutate := range []func(*credential.Record){
						func(r *credential.Record) { r.HolderPublic = nil },
						func(r *credential.Record) { r.HolderPublic = &refs[1].Public },
						func(r *credential.Record) {
							var members map[string]json.RawMessage
							if e := json.Unmarshal(held.Public.JWK(), &members); e != nil {
								t.Fatal(e)
							}
							members["kid"] = json.RawMessage(`"changed-metadata"`)
							encoded, e := json.Marshal(members)
							if e != nil {
								t.Fatal(e)
							}
							changed, e := key.ParsePublicKey(encoded)
							if e != nil {
								t.Fatal(e)
							}
							r.HolderPublic = &changed
						},
					} {
						attempt := before
						mutate(&attempt)
						if _, err := repo.Put(t.Context(), attempt, before.Version); err == nil {
							t.Fatal("mutable Put accepted historical identity replacement")
						}
					}
					styled := before
					styled.HolderPublic = &held.Public
					if _, err := repo.Put(t.Context(), styled, before.Version); err != nil {
						t.Fatal("equivalent holder JSON refused", err)
					}
					before, err = repo.Get(t.Context(), events.ID)
					if err != nil || before.HolderPublic == nil || !bytes.Equal(before.HolderPublic.JWK(), canonicalPublic) {
						t.Fatal("normalized Put changed history", err)
					}
					// A new wallet must rely on saved identity, with no parser Public or admission Ref in memory.
					w, err = wallet.New(options)
					if err != nil {
						t.Fatal(err)
					}
					switch mode {
					case "handle substitution":
						keys.replacement = refs[1].ID
					case "missing key":
						if err := keys.Delete(t.Context(), held.ID); err != nil {
							t.Fatal(err)
						}
					case "rename", "explicit rename":
						methodID = "renamed"
					case "rotation":
						current = refs[1].Public
					case "rotation and handle substitution":
						current, keys.replacement = refs[1].Public, refs[1].ID
					case "relationship removed":
						authenticated = false
					case "fetch unavailable":
						unavailable = true
					case "same key multiple methods":
						multiple = true
					}
					resolverCause := errors.New("custom resolver failure")
					switch mode {
					case "resolver fetch":
						controlledResolver.failure = fmt.Errorf("%w: %w", wallet.ErrUnavailable, resolverCause)
					case "resolver config":
						controlledResolver.failure = fmt.Errorf("%w: %w", wallet.ErrConfig, resolverCause)
					case "resolver cancel":
						controlledResolver.failure = errors.Join(credential.ErrRefused, context.Canceled)
					case "resolver deadline":
						controlledResolver.failure = context.DeadlineExceeded
					case "resolver unknown":
						controlledResolver.failure = resolverCause
					case "resolver refused":
						controlledResolver.failure = fmt.Errorf("%w: %w", credential.ErrRefused, resolverCause)
					case "resolver mixed":
						controlledResolver.failure = errors.Join(wallet.ErrUnavailable, credential.ErrRefused, resolverCause)
					}
					request := presentation.Request{Channel: presentation.ChannelDCAPI, Origin: "https://verifier.example", Nonce: "nonce", Query: presentation.Query{Credentials: []presentation.CredentialQuery{{ID: "credential", Format: formatID, RequireKeyBinding: true}}}}
					session, err := w.Presentations().StartSession(t.Context(), request)
					if err != nil {
						t.Fatal(err)
					}
					if err := session.Select([]presentation.Selection{{QueryID: "credential", CredentialID: events.ID}}, nil); err != nil {
						t.Fatal(err)
					}
					if err := session.Approve(session.Snapshot().Version); err != nil {
						t.Fatal(err)
					}
					now = now.Add(time.Second)
					out, err := w.Presentations().BuildPresentations(t.Context(), session)
					refusal := mode == "fetch unavailable" || strings.HasPrefix(mode, "resolver ") || mode == "handle substitution" || mode == "missing key" || mode == "explicit rename" || mode == "rotation" || mode == "rotation and handle substitution" || mode == "relationship removed"
					after, getErr := repo.Get(t.Context(), events.ID)
					if getErr != nil {
						t.Fatal(getErr)
					}
					if !bytes.Equal(after.Raw, before.Raw) || after.HolderPublic == nil || !bytes.Equal(after.HolderPublic.JWK(), before.HolderPublic.JWK()) {
						t.Fatal("presentation rewrote persisted credential or holder")
					}
					if refusal {
						if err == nil || len(out) != 0 || !after.LastPresented.IsZero() || after.Version != before.Version {
							t.Fatalf("refusal leaked output/update: output=%d last=%v version=%d err=%v", len(out), after.LastPresented, after.Version, err)
						}
						if mode == "explicit rename" || mode == "relationship removed" || mode == "rotation" || mode == "rotation and handle substitution" || mode == "resolver refused" {
							if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, credential.ErrKeyBinding) || errors.Is(err, wallet.ErrUnavailable) {
								t.Fatal("definitive holder classification", err)
							}
						}
						if mode == "fetch unavailable" && (!errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, credential.ErrRefused) || errors.Is(err, credential.ErrKeyBinding)) {
							t.Fatal("native fetch classification", err)
						}
						if strings.HasPrefix(mode, "resolver ") {
							if !errors.Is(err, controlledResolver.failure) {
								t.Fatal("resolver cause lost", err)
							}
							if mode == "resolver config" {
								if errors.Is(err, wallet.ErrUnavailable) {
									t.Fatal("config became unavailable", err)
								}
							} else if mode != "resolver refused" {
								if !errors.Is(err, wallet.ErrUnavailable) || errors.Is(err, credential.ErrKeyBinding) {
									t.Fatal("availability classification", err)
								}
							}
							if (mode == "resolver fetch" || mode == "resolver unknown" || mode == "resolver deadline") && errors.Is(err, credential.ErrRefused) {
								t.Fatal("availability became refusal", err)
							}
						}
						if mode == "missing key" && !errors.Is(err, key.ErrInvalidated) {
							t.Fatal("missing-key cause lost", err)
						}
						if mode == "handle substitution" && keys.signs != 1 {
							t.Fatal("expected exactly one actual signature", keys.signs)
						}
						if mode != "handle substitution" && mode != "missing key" && keys.signs != 0 {
							t.Fatal("refusal signed before holder authentication", keys.signs)
						}
						return
					}
					if err != nil || len(out) != 1 || !out[0].KeyBound || !after.LastPresented.Equal(now) || keys.signs != 1 {
						t.Fatalf("real presentation failed: output=%d signs=%d err=%v", len(out), keys.signs, err)
					}
					selected := ""
					if method == "web" {
						selected = holder + "#" + methodID
						if multiple {
							selected = holder + "#aaa"
						}
					} else {
						resolved, e := resolver.Resolve(t.Context(), credential.ResolveRequest{Time: credential.VerificationTime{Now: now}, Subject: credential.KeySubjectHolder, Locator: credential.KeyLocator{KeyID: subject, ProofPurpose: "authentication"}})
						if e != nil {
							t.Fatal(e)
						}
						selected = resolved.CandidateIDs[0]
					}
					if formatID == "jwt_vc_json" {
						var compact string
						if err := json.Unmarshal(out[0].Token, &compact); err != nil {
							t.Fatal(err)
						}
						signed, err := jws.Parse(compact, []jose.SignatureAlgorithm{jose.EdDSA})
						if err != nil {
							t.Fatal(err)
						}
						if signed.Header.KeyID != selected {
							t.Fatal("wrong holder verification method", signed.Header.KeyID, selected)
						}
						if _, err := signed.Verify(public); err != nil {
							t.Fatal("public JWT verification failed", err)
						}
					} else if err := dataintegrity.VerifyEdDSARDFC2022(out[0].Token, dataintegrity.Contexts(), []ed25519.PublicKey{public.(ed25519.PublicKey)}, dataintegrity.VerifyOptions{VerificationMethod: selected, ProofPurpose: dataintegrity.ProofPurposeAuthentication, Challenge: request.Nonce, Domain: "origin:https://verifier.example", Now: now}); err != nil { //nolint:errcheck // The DI fixture uses an Ed25519 holder key.
						t.Fatal("public DI verification failed", err)
					}
				})
			}
		}
	}
}

type presentationIssuer struct{ public key.PublicKey }

func (presentationIssuer) KeyResolution() credential.KeyResolution {
	return credential.KeyResolutionX5C
}

func (r presentationIssuer) Resolve(context.Context, credential.ResolveRequest) (credential.IssuerKey, error) {
	return credential.IssuerKey{KeyResolution: credential.KeyResolutionX5C, Issuer: credential.IssuerID{Kind: credential.IssuerKindURL, Value: "https://issuer.example"}, Candidates: []key.PublicKey{r.public}}, nil
}

type presentationKeys struct {
	key.Store
	replacement string
	signs       int
}

func (s *presentationKeys) Sign(ctx context.Context, id string, algorithm key.Algorithm, message []byte) ([]byte, error) {
	s.signs++
	if s.replacement != "" {
		id = s.replacement
	}
	return s.Store.Sign(ctx, id, algorithm, message)
}

type presentationResolver struct {
	wallet.PublicKeyResolver
	failure error
}

func (r *presentationResolver) Resolve(ctx context.Context, request credential.ResolveRequest) (credential.IssuerKey, error) {
	if r.failure != nil {
		return credential.IssuerKey{}, r.failure
	}
	return r.PublicKeyResolver.Resolve(ctx, request)
}
