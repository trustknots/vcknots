//go:build !wasip1

package boltimage

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"

	"go.etcd.io/bbolt"
)

const (
	MetadataBucket        = "metadata"
	RecordsBucket         = "records"
	GrantsBucket          = "grants"
	GrantKeysBucket       = "grant_keys"
	SchemaKey             = "schema"
	NamespaceKey          = "namespace"
	WriterPhaseKey        = "writer_phase"
	PayloadABucket        = "payload_a"
	PayloadBBucket        = "payload_b"
	ReceiptsBucket        = "repair_receipts"
	EndsBucket            = "issuance_ends"
	ClientInstanceKeysKey = "client_instance_keys"
	// The first allocation creates KeyAllocationsBucket and its marker together.
	// An image with only one is invalid.
	KeyAllocationsBucket = "key_allocations"
	KeyAllocationsKey    = "key_allocations"
	// The first member retirement or complete history creates both member buckets
	// and their marker together to preserve the facts that prevent reuse.
	KeyMemberRetirementsBucket = "key_member_retirements"
	KeyMemberHistoriesBucket   = "key_member_histories"
	KeyMembersKey              = "key_members"
)

// memberBuckets are the buckets the KeyMembersKey marker covers.
var memberBuckets = []string{KeyMemberRetirementsBucket, KeyMemberHistoriesBucket}

const (
	// SchemaVersion is the only format ordinary Open accepts and initializes.
	SchemaVersion = "1"
	// SuccessorSchema is the private admission format.
	SuccessorSchema = "candidate-admission"
	// IndexedSchema adds DatasetIndexBucket to the private admission format.
	IndexedSchema = "candidate-dataset-index"
)

// Admitting reports whether a format holds admission state.
func Admitting(version string) bool { return version == SuccessorSchema || version == IndexedSchema }

func ValidateFormat(tx *bbolt.Tx, version string) error {
	if err := ValidateSchema(tx, version); err != nil {
		return err
	}
	if err := ValidateReceipts(tx); err != nil {
		return err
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
	names := []string{MetadataBucket, RecordsBucket, GrantsBucket, GrantKeysBucket, EndsBucket, PayloadABucket, PayloadBBucket, ReceiptsBucket}
	if Admitting(version) {
		names = append(names, AdmissionBuckets...)
	}
	if version == IndexedSchema {
		names = append(names, DatasetIndexBucket)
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
	if version != SchemaVersion && !Admitting(version) {
		return credential.ErrSchema
	}
	names := SchemaBuckets(version)
	if err := tx.ForEach(func(name []byte, _ *bbolt.Bucket) error {
		if string(name) == KeyAllocationsBucket || slices.Contains(memberBuckets, string(name)) {
			return nil
		}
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
	marked := metadata.Get([]byte(KeyAllocationsKey)) != nil
	if marked != (tx.Bucket([]byte(KeyAllocationsBucket)) != nil) {
		return fmt.Errorf("%w: key allocation marker and history disagree", credential.ErrSchema)
	}
	members := metadata.Get([]byte(KeyMembersKey)) != nil
	for _, name := range memberBuckets {
		if members != (tx.Bucket([]byte(name)) != nil) {
			return fmt.Errorf("%w: key member marker and %s disagree", credential.ErrSchema, name)
		}
	}
	if members && !marked {
		return fmt.Errorf("%w: key member facts without key allocations", credential.ErrSchema)
	}
	if Admitting(version) && len(metadata.Get([]byte(AdmissionGenerationKey))) != 8 {
		return fmt.Errorf("%w: successor image has no writer generation", credential.ErrSchema)
	}
	namespace := string(metadata.Get([]byte(NamespaceKey)))
	decoded, err := hex.DecodeString(namespace)
	if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != namespace {
		return credential.ErrSchema
	}
	return metadata.ForEach(func(k, value []byte) error {
		if (string(k) == ClientInstanceKeysKey || string(k) == KeyAllocationsKey || string(k) == KeyMembersKey) && bytes.Equal(value, []byte{1}) {
			return nil
		}
		if Admitting(version) && (string(k) == AdmissionGenerationKey || string(k) == AdmissionHighTimeKey) {
			return nil
		}
		if version == IndexedSchema && string(k) == WriterPhaseKey && (string(value) == "sealed" || string(value) == "active") {
			return nil
		}
		if string(k) != SchemaKey && string(k) != NamespaceKey {
			return credential.ErrSchema
		}
		return nil
	})
}
