package repotest

import (
	"crypto/ed25519"
	"encoding/base64"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// holderKey returns a synthetic DID authentication key drawn from seed.
func holderKey(t *testing.T, seed byte) *key.PublicKey {
	t.Helper()
	public := ed25519.NewKeyFromSeed(slices.Repeat([]byte{seed}, ed25519.SeedSize)).Public().(ed25519.PublicKey) //nolint:errcheck // NewKeyFromSeed returns an Ed25519 key.
	parsed, err := key.ParsePublicKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(public) + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	return &parsed
}

// standaloneImport returns an import that is its own Dataset with no issuance association.
func standaloneImport(t *testing.T, suffix, bound string, public *key.PublicKey) credential.Record {
	t.Helper()
	r := fixture(t, suffix)
	r.Dataset, r.Issuance, r.BoundKey, r.HolderPublic = credential.DatasetID(id(r)), credential.IssuanceSnapshot{}, bound, public
	return r
}

// testStandaloneHolderSharing checks which records Add lets reference a stored record's BoundKey.
func testStandaloneHolderSharing(t *testing.T, repo storage.Repository) {
	ctx := t.Context()
	t.Run("absent holder evidence shares and retires with the last reference", func(t *testing.T) {
		first := standaloneImport(t, "first", "", nil)
		first.BoundKey = string(id(first))
		second := standaloneImport(t, "second", first.BoundKey, nil)
		add(t, repo, []credential.Record{first}, storage.GrantWrite{})
		add(t, repo, []credential.Record{second}, storage.GrantWrite{})
		for _, r := range []credential.Record{first, second} {
			if got := record(t, repo, r); got.BoundKey != first.BoundKey || got.HolderPublic != nil {
				t.Fatalf("stored BoundKey %q HolderPublic %v; want %q and absent", got.BoundKey, got.HolderPublic, first.BoundKey)
			}
		}
		stored := record(t, repo, second)
		stored.PolicyDigest = "status-only"
		if _, err := repo.Put(ctx, stored, stored.Version); err != nil {
			t.Fatalf("status-only Put = %v", err)
		}
		changed := record(t, repo, second)
		changed.HolderPublic = holderKey(t, 1)
		if _, err := repo.Put(ctx, changed, changed.Version); err == nil {
			t.Fatal("Put that adds HolderPublic succeeded")
		}
		if err := repo.RetireCredential(ctx, id(first), record(t, repo, first).AddedVersion); err != nil {
			t.Fatal(err)
		}
		assertKeyQueued(t, repo, first.BoundKey, false)
		if err := repo.RetireCredential(ctx, id(second), record(t, repo, second).AddedVersion); err != nil {
			t.Fatal(err)
		}
		assertKeyQueued(t, repo, first.BoundKey, true)
		_, err := repo.Add(ctx, []credential.Record{standaloneImport(t, "after", first.BoundKey, nil)}, storage.GrantWrite{}, "")
		assertError(t, err, storage.ErrConflict)
		if err := repo.AcknowledgeKeyDeletion(ctx, first.BoundKey); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("equal present holder evidence shares", func(t *testing.T) {
		first := standaloneImport(t, "first", "", holderKey(t, 1))
		first.BoundKey = string(id(first))
		add(t, repo, []credential.Record{first}, storage.GrantWrite{})
		add(t, repo, []credential.Record{standaloneImport(t, "second", first.BoundKey, holderKey(t, 1))}, storage.GrantWrite{})
	})
	for _, row := range []struct {
		name          string
		stored, added *key.PublicKey
	}{
		{"absent then present", nil, holderKey(t, 1)},
		{"present then absent", holderKey(t, 1), nil},
		{"unequal present", holderKey(t, 1), holderKey(t, 2)},
	} {
		t.Run(row.name+" refuses", func(t *testing.T) {
			first := standaloneImport(t, "first", "", row.stored)
			first.BoundKey = string(id(first))
			add(t, repo, []credential.Record{first}, storage.GrantWrite{})
			_, err := repo.Add(ctx, []credential.Record{standaloneImport(t, "second", first.BoundKey, row.added)}, storage.GrantWrite{}, "")
			assertError(t, err, issuance.ErrBoundKey)
		})
	}
	// Absent evidence admits sharing only inside the standalone shape.
	for _, row := range []struct {
		name  string
		write func(t *testing.T, bound string) error
	}{
		{"issued record", func(t *testing.T, bound string) error {
			r := standaloneImport(t, "issued", bound, nil)
			r.Issuance = credential.IssuanceSnapshot{CredentialIssuer: "https://issuer.example", ConfigurationID: "config"}
			_, err := repo.Add(ctx, []credential.Record{r}, storage.GrantWrite{}, "")
			return err
		}},
		{"shared Dataset", func(t *testing.T, bound string) error {
			r := standaloneImport(t, "dataset", bound, nil)
			r.Dataset = credential.DatasetID(t.Name())
			_, err := repo.Add(ctx, []credential.Record{r}, storage.GrantWrite{}, "")
			return err
		}},
		{"batch", func(t *testing.T, bound string) error {
			r, other := standaloneImport(t, "batch", bound, nil), fixture(t, "other")
			other.Dataset, other.Issuance = r.Dataset, credential.IssuanceSnapshot{}
			_, err := repo.Add(ctx, []credential.Record{r, other}, storage.GrantWrite{}, "")
			return err
		}},
	} {
		t.Run(row.name+" refuses", func(t *testing.T) {
			first := standaloneImport(t, "first", "", nil)
			first.BoundKey = string(id(first))
			add(t, repo, []credential.Record{first}, storage.GrantWrite{})
			assertError(t, row.write(t, first.BoundKey), issuance.ErrBoundKey)
		})
	}
}

func assertKeyQueued(t *testing.T, repo storage.Repository, id string, want bool) {
	t.Helper()
	keys, err := repo.ListPendingKeyDeletions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := slices.Contains(keys, id); got != want {
		t.Fatalf("key %q queued = %t; want %t", id, got, want)
	}
}
