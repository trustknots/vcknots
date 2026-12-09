//go:build !wasip1

// Package legacy reimports credentials from the original Wallet bbolt store.
package legacy

import (
	"context"
	"errors"
	"fmt"
	"time"

	json "encoding/json/v2"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/key"
	"go.etcd.io/bbolt"
)

type entry struct {
	ID         string    `json:"Id"`
	ReceivedAt time.Time `json:"ReceivedAt"`
	Raw        []byte    `json:"Raw"`
	MIME       string    `json:"MimeType"`
}

// Result maps an original row to its new identity or reports why it was refused.
type Result struct {
	OldID      string
	ReceivedAt time.Time
	NewID      credential.ID
	Err        error
}

// Importer verifies and stores each recovered credential under the target policy.
type Importer interface {
	Import(context.Context, []byte, string, ...key.Ref) (credential.StorageEvent, error)
}

// Reimport reads the stopped application's original store without writing to it.
// dst must be configured with a separate Repository and the host's current
// trust policy and key store. keys returns relevant held keys for one old ID,
// or nil for bearer credentials. report records each row; its error stops the
// run. Successful imports remain committed even if a later row fails.
func Reimport(ctx context.Context, source string, dst Importer, keys func(context.Context, string) ([]key.Ref, error), report func(Result) error) (err error) {
	if errconfig.IsNilPort(dst) {
		return fmt.Errorf("%w: migration destination is required", wallet.ErrConfig)
	}
	if report == nil {
		return fmt.Errorf("%w: migration report callback is required", wallet.ErrConfig)
	}
	db, err := bbolt.Open(source, 0o600, &bbolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		return fmt.Errorf("open original credential store: %w", err)
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	return db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte("CredentialStorage"))
		if bucket == nil {
			return errors.New("original CredentialStorage bucket is missing")
		}
		return bucket.ForEach(func(id, raw []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return report(reimportRow(ctx, dst, keys, string(id), raw))
		})
	})
}

func reimportRow(ctx context.Context, dst Importer, keys func(context.Context, string) ([]key.Ref, error), id string, raw []byte) Result {
	result := Result{OldID: id}
	var row entry
	if json.Unmarshal(raw, &row) != nil || id == "" || row.ID != id || len(row.Raw) == 0 {
		result.Err = errors.New("malformed original credential row")
		return result
	}
	result.ReceivedAt = row.ReceivedAt
	var format string
	switch row.MIME {
	case "application/vc+jwt":
		format = "jwt_vc_json"
	case "application/dc+sd-jwt":
		format = "dc+sd-jwt"
	default:
		result.Err = errors.New("unsupported original credential MIME type")
		return result
	}
	var refs []key.Ref
	if keys != nil {
		refs, result.Err = keys(ctx, id)
		if result.Err != nil {
			return result
		}
	}
	event, err := dst.Import(ctx, row.Raw, format, refs...)
	result.NewID, result.Err = event.ID, err
	return result
}
