//go:build !wasip1

package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"go.etcd.io/bbolt"
)

func TestMigrateSignedCredential(t *testing.T) {
	certs := "../../../server/samples/certificate-openid-test"
	pair, err := tls.LoadX509KeyPair(filepath.Join(certs, "certificate_openid.pem"), filepath.Join(certs, "private_key_openid.pem"))
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: pair.PrivateKey}, (&jose.SignerOptions{}).
		WithType("dc+sd-jwt").WithHeader("x5c", []string{base64.StdEncoding.EncodeToString(pair.Certificate[0])}))
	require.NoError(t, err)
	holder, holderPrivate, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	payload, err := json.Marshal(map[string]any{
		"vct": "urn:example:migrated", "_sd_alg": "sha-256",
		"cnf": map[string]any{"jwk": jose.JSONWebKey{Key: holder}},
	})
	require.NoError(t, err)
	signed, err := signer.Sign(payload)
	require.NoError(t, err)
	compact, err := signed.CompactSerialize()
	require.NoError(t, err)
	raw := []byte(compact + "~")

	dir := t.TempDir()
	source := filepath.Join(dir, "original.db")
	target := filepath.Join(dir, "migrated.db")
	db, err := bbolt.Open(source, 0o600, nil)
	require.NoError(t, err)
	encoded, err := json.Marshal(map[string]any{"Id": "old", "MimeType": "application/dc+sd-jwt", "Raw": raw})
	require.NoError(t, err)
	require.NoError(t, db.Update(func(tx *bbolt.Tx) error {
		bucket, err := tx.CreateBucket([]byte("CredentialStorage"))
		if err != nil {
			return err
		}
		return bucket.Put([]byte("old"), encoded)
	}))
	require.NoError(t, db.Close())

	roots := filepath.Join(certs, "root_ca.pem")
	privateJWK, err := (jose.JSONWebKey{Key: holderPrivate}).MarshalJSON()
	require.NoError(t, err)
	holderPath := filepath.Join(dir, "holder.jwk")
	require.NoError(t, os.WriteFile(holderPath, privateJWK, 0o600))
	mapping, err := json.Marshal(map[string]string{"old": holderPath})
	require.NoError(t, err)
	mapPath := filepath.Join(dir, "keys.json")
	require.NoError(t, os.WriteFile(mapPath, mapping, 0o600))
	require.NoError(t, migrate(t.Context(), source, target, roots, mapPath))
	require.ErrorIs(t, migrate(t.Context(), source, target, roots, ""), os.ErrExist)

	repo, err := bolt.Open(target)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, repo.Close()) })
	records, err := repo.List(t.Context())
	require.NoError(t, err)
	require.Len(t, records, 1)
	require.Equal(t, raw, records[0].Raw)

	keys := &soft.Store{}
	refs, err := loadHolderKeys(mapPath, keys)
	require.NoError(t, err)
	require.Equal(t, refs["old"].ID, records[0].BoundKey)
	o, err := migrationOptions(roots, keys)
	require.NoError(t, err)
	o.Repository = repo
	o.PresentationPolicy.AllowUnsignedDCAPI = true
	w, err := wallet.New(o)
	require.NoError(t, err)
	s, err := w.Presentations().StartSession(t.Context(), presentation.Request{
		Channel: presentation.ChannelDCAPI, Origin: "https://verifier.example", Nonce: "migration-test",
		Query: presentation.Query{Credentials: []presentation.CredentialQuery{{
			ID: "migrated", Format: "dc+sd-jwt", RequireKeyBinding: true,
		}}},
	})
	require.NoError(t, err)
	restored, err := w.Credentials().List(t.Context())
	require.NoError(t, err)
	require.Len(t, restored, 1)
	require.NoError(t, s.Select([]presentation.Selection{{QueryID: "migrated", CredentialID: restored[0].ID()}}, nil))
	require.NoError(t, s.Approve(s.Snapshot().Version))
	tokens, err := w.Presentations().BuildPresentations(t.Context(), s)
	require.NoError(t, err)
	require.Len(t, tokens, 1)
	require.True(t, tokens[0].KeyBound)
}
