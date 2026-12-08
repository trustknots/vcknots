//go:build !wasip1

package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/legacy"
	"go.etcd.io/bbolt"
)

type legacyTestFormat struct {
	*scenario.SignedFormat
	id string
}

func (f legacyTestFormat) ID() string { return f.id }

func (f legacyTestFormat) Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
	parsed, err := f.SignedFormat.Parse(ctx, raw)
	parsed.Format = f.id
	return parsed, err
}

func TestLegacyReimport(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "original.db")
	o, f, _ := scenario.Options(t)
	refs, err := o.Keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 1, Use: key.UseCredentialBinding})
	if err != nil {
		t.Fatal(err)
	}
	holder := &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: refs[0].Public}
	raw := scenario.Sign(t, scenario.Payload{Name: "old credential", Holder: holder})
	rawSD := scenario.Sign(t, scenario.Payload{Name: "old SD credential", Holder: holder})
	db, err := bbolt.Open(source, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	writeErr := db.Update(func(tx *bbolt.Tx) error {
		bucket, err := tx.CreateBucket([]byte("CredentialStorage"))
		if err != nil {
			return err
		}
		for _, row := range []struct {
			id, mime string
			raw      []byte
		}{{"a", "application/vc+jwt", raw}, {"b", "application/dc+sd-jwt", rawSD}, {"c", "plain/mock", raw}, {"d", "application/vc+jwt", []byte("bad")}} {
			data, err := json.Marshal(map[string]any{"Id": row.id, "MimeType": row.mime, "Raw": row.raw})
			if err != nil {
				return err
			}
			if err := bucket.Put([]byte(row.id), data); err != nil {
				return err
			}
		}
		return nil
	})
	if err := errors.Join(writeErr, db.Close()); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target.db")
	repo, err := bolt.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	o.Repository = repo
	o.Formats = []wallet.Format{legacyTestFormat{f, "jwt_vc_json"}, legacyTestFormat{f, "dc+sd-jwt"}}
	o.CredentialPolicy.Formats = []string{"jwt_vc_json", "dc+sd-jwt"}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(errors.Join(err, repo.Close()))
	}
	var results []legacy.Result
	var lookups []string
	importErr := legacy.Reimport(t.Context(), source, w.Credentials(), func(_ context.Context, oldID string) ([]key.Ref, error) {
		lookups = append(lookups, oldID)
		return refs, nil
	}, func(result legacy.Result) error {
		results = append(results, result)
		return nil
	})
	if err := errors.Join(importErr, repo.Close()); err != nil {
		t.Fatal(err)
	}
	if len(results) != 4 || len(lookups) != 3 {
		t.Fatalf("results = %v, key lookups = %v", results, lookups)
	}
	for i, result := range results {
		wantID := string(rune('a' + i))
		if result.OldID != wantID || (result.Err == nil) != (i < 2) || (result.NewID != "") != (i < 2) {
			t.Fatalf("row %s: %+v", wantID, result)
		}
	}
	after, err := os.ReadFile(source)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("original store changed: %v", err)
	}
	reopened, err := bolt.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, id := range []credential.ID{results[0].NewID, results[1].NewID} {
		if _, err := reopened.Get(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	o.Repository = reopened
	reopenedWallet, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	for i, result := range results[:2] {
		if _, err := reopenedWallet.Credentials().Delete(t.Context(), result.NewID); err != nil {
			t.Fatal(err)
		}
		if _, err := o.Keys.Sign(t.Context(), refs[0].ID, refs[0].Algorithm, []byte("remaining holder")); err != nil {
			t.Fatalf("key after deletion %d: %v", i+1, err)
		}
		want := map[int][]string{0: nil, 1: {refs[0].ID}}[i]
		if got := retiredKeys(t, reopened); !slices.Equal(got, want) {
			t.Fatalf("retired keys after deletion %d = %v, want %v", i+1, got, want)
		}
	}
	if err := reopenedWallet.ReconcileKeyCleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Keys.Sign(t.Context(), refs[0].ID, refs[0].Algorithm, nil); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("key after reconciliation: %v", err)
	}
	if got := retiredKeys(t, reopened); len(got) != 0 {
		t.Fatalf("retired keys after reconciliation = %v", got)
	}
}
