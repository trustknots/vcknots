package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/key/keytest"
	"go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

func TestPersistentKeysContract(t *testing.T) {
	cleanEnvironment(t)
	path := filepath.Join(privateTempDir(t), "keys.db")
	keys, err := openKeys(path)
	require.NoError(t, err)
	keytest.TestStore(t, keys)
	refs, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding})
	require.NoError(t, err)
	require.NotEqual(t, refs[0].ID, refs[1].ID)
	require.NoError(t, keys.Close())
	keys, err = openKeys(path)
	require.NoError(t, err)
	sig, err := keys.Sign(t.Context(), refs[0].ID, refs[0].Algorithm, []byte("reopened"))
	require.NoError(t, err)
	require.Len(t, sig, 64)
	require.NoError(t, keys.Delete(t.Context(), refs[0].ID))
	require.NoError(t, keys.Close())
	keys, err = openKeys(path)
	require.NoError(t, err)
	defer func() {
		if err := keys.Close(); err != nil {
			t.Error(err)
		}
	}()
	_, err = keys.Sign(t.Context(), refs[0].ID, refs[0].Algorithm, nil)
	require.ErrorIs(t, err, key.ErrInvalidated)
	_, err = keys.Sign(t.Context(), refs[1].ID, refs[1].Algorithm, nil)
	require.NoError(t, err)
	_, err = keys.Sign(t.Context(), "missing", key.AlgorithmES256, nil)
	require.ErrorIs(t, err, key.ErrInvalidated)
	for _, protection := range []key.Protection{{Storage: []string{"iso_18045_high"}}, {UserAuthentication: []string{"iso_18045_high"}}} {
		_, err = keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding, Protection: protection})
		require.ErrorIs(t, err, key.ErrUnsupported)
	}
}

func TestPersistentKeysAllocate(t *testing.T) {
	cleanEnvironment(t)
	path := filepath.Join(privateTempDir(t), "keys.db")
	keys, err := openKeys(path)
	require.NoError(t, err)
	keytest.TestAllocator(t, keys)
	// A restart keeps the batch, its adoption and the fence after release.
	spec := key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding}
	refs, err := keys.Allocate(t.Context(), "restart/adopted", spec)
	require.NoError(t, err)
	_, err = keys.Allocate(t.Context(), "restart/released", spec)
	require.NoError(t, err)
	require.NoError(t, keys.Release(t.Context(), "restart/released"))
	require.NoError(t, keys.Close())
	keys, err = openKeys(path)
	require.NoError(t, err)
	defer func() {
		if err := keys.Close(); err != nil {
			t.Error(err)
		}
	}()
	again, err := keys.Allocate(t.Context(), "restart/adopted", spec)
	require.NoError(t, err)
	require.Equal(t, refs, again)
	require.Error(t, keys.Delete(t.Context(), refs[0].ID))
	require.NoError(t, keys.Retire(t.Context(), "restart/adopted", refs[0].ID))
	require.Error(t, keys.Release(t.Context(), "restart/adopted"))
	_, err = keys.Sign(t.Context(), refs[1].ID, refs[1].Algorithm, []byte("sibling"))
	require.NoError(t, err)
	_, err = keys.Allocate(t.Context(), "restart/released", spec)
	require.ErrorIs(t, err, key.ErrInvalidated)
}

func TestPrivateStorageRefusals(t *testing.T) {
	cleanEnvironment(t)
	for _, mode := range []string{"directory permissions", "file permissions", "symlink", "directory symlink", "file type", "corrupt", "stored key corruption"} {
		t.Run(mode, func(t *testing.T) {
			directory := privateTempDir(t)
			path := filepath.Join(directory, "keys.db")
			switch mode {
			case "directory permissions":
				require.NoError(t, os.Chmod(directory, 0o755))
			case "file permissions":
				require.NoError(t, os.WriteFile(path, []byte("leave unchanged"), 0o644))
			case "symlink":
				require.NoError(t, os.Symlink(filepath.Join(directory, "target"), path))
			case "directory symlink":
				link := filepath.Join(privateTempDir(t), "link")
				require.NoError(t, os.Symlink(directory, link))
				path = filepath.Join(link, "keys.db")
			case "file type":
				require.NoError(t, os.Mkdir(path, 0o700))
			case "corrupt":
				require.NoError(t, os.WriteFile(path, []byte("corrupt database"), 0o600))
			case "stored key corruption":
				keys, err := openKeys(path)
				require.NoError(t, err)
				require.NoError(t, keys.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket([]byte("keys")).Put([]byte("bad"), []byte("not JWK")) }))
				require.NoError(t, keys.Close())
			}
			before, beforeErr := os.ReadFile(path)
			keys, err := openKeys(path)
			require.Error(t, err)
			require.Nil(t, keys)
			after, afterErr := os.ReadFile(path)
			require.Equal(t, beforeErr, afterErr, "refusal must preserve readability")
			require.Equal(t, before, after, "refusal must not rewrite an existing file")
		})
	}
}

func TestKeyWriteFailureReturnsNoSuccess(t *testing.T) {
	cleanEnvironment(t)
	path := filepath.Join(privateTempDir(t), "keys.db")
	keys, err := openKeys(path)
	require.NoError(t, err)
	refs, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 1, Use: key.UseCredentialBinding})
	require.NoError(t, err)
	require.NoError(t, keys.Close())
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	generated, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseDPoP})
	require.True(t, errors.Is(err, bolterrors.ErrDatabaseNotOpen))
	require.Empty(t, generated)
	require.Error(t, keys.Delete(t.Context(), refs[0].ID))
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
	keys, err = openKeys(path)
	require.NoError(t, err)
	defer func() {
		if err := keys.Close(); err != nil {
			t.Error(err)
		}
	}()
	_, err = keys.Sign(t.Context(), refs[0].ID, refs[0].Algorithm, nil)
	require.NoError(t, err)
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	require.NoError(t, os.Chmod(path, 0o700))
	return path
}
