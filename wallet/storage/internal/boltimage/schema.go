//go:build !wasip1

package boltimage

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"

	"go.etcd.io/bbolt"
)

const (
	MetadataBucket  = "metadata"
	RecordsBucket   = "records"
	GrantsBucket    = "grants"
	GrantKeysBucket = "grant_keys"
	SchemaKey       = "schema"
	SchemaVersion   = "6"
	NamespaceKey    = "namespace"
	PayloadABucket  = "payload_a"
	PayloadBBucket  = "payload_b"
	ReceiptsBucket  = "repair_receipts"
	EndsBucket      = "issuance_ends"
)

func ValidateFormat(tx *bbolt.Tx, version string) error {
	if err := ValidateSchema(tx, version); err != nil {
		return err
	}
	if version == "5" || version == SchemaVersion {
		if err := ValidateReceipts(tx); err != nil {
			return err
		}
	}
	return tx.ForEach(func(_ []byte, bucket *bbolt.Bucket) error {
		return bucket.ForEach(func(_, raw []byte) error {
			if raw == nil {
				return credential.ErrSchema
			}
			return nil
		})
	})
}

func SchemaBuckets(version string) []string {
	names := []string{MetadataBucket, RecordsBucket, GrantsBucket, GrantKeysBucket}
	if version == "4" || version == "5" || version == SchemaVersion {
		names = append(names, EndsBucket)
	}
	if version == "5" || version == SchemaVersion {
		names = append(names, PayloadABucket, PayloadBBucket, ReceiptsBucket)
	}
	return names
}

func PutVersionMetadata(tx *bbolt.Tx, version string) error {
	namespace := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, namespace); err != nil {
		return err
	}
	metadata := tx.Bucket([]byte(MetadataBucket))
	if err := metadata.Put([]byte(SchemaKey), []byte(version)); err != nil {
		return err
	}
	return metadata.Put([]byte(NamespaceKey), []byte(hex.EncodeToString(namespace)))
}

func ValidateSchema(tx *bbolt.Tx, version string) error {
	if version != "3" && version != "4" && version != "5" && version != SchemaVersion {
		return credential.ErrSchema
	}
	names := SchemaBuckets(version)
	if err := tx.ForEach(func(name []byte, _ *bbolt.Bucket) error {
		if !slices.Contains(names, string(name)) {
			return credential.ErrSchema
		}
		return nil
	}); err != nil {
		return err
	}
	for _, name := range names {
		if tx.Bucket([]byte(name)) == nil {
			return credential.ErrSchema
		}
	}
	metadata := tx.Bucket([]byte(MetadataBucket))
	if !bytes.Equal(metadata.Get([]byte(SchemaKey)), []byte(version)) {
		return credential.ErrSchema
	}
	if version == "5" || version == SchemaVersion {
		namespace := string(metadata.Get([]byte(NamespaceKey)))
		decoded, err := hex.DecodeString(namespace)
		if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != namespace {
			return credential.ErrSchema
		}
	}
	return metadata.ForEach(func(k, _ []byte) error {
		if string(k) != SchemaKey && !((version == "5" || version == SchemaVersion) && string(k) == NamespaceKey) {
			return credential.ErrSchema
		}
		return nil
	})
}
