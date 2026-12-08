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
	// KeyAllocationsBucket is optional in schema 6. The first allocation creates
	// it together with the KeyAllocationsKey marker, so a file that once held
	// allocations cannot pass as one that never did, and binaries that predate
	// both refuse the file instead of losing its intents.
	KeyAllocationsBucket = "key_allocations"
	KeyAllocationsKey    = "key_allocations"
	// The member buckets are optional in schema 6. The first member retirement
	// or complete history creates both together with the KeyMembersKey marker,
	// so binaries that predate them refuse the file instead of dropping the
	// facts that keep a retired member from taking new references.
	KeyMemberRetirementsBucket = "key_member_retirements"
	KeyMemberHistoriesBucket   = "key_member_histories"
	KeyMembersKey              = "key_members"
)

// memberBuckets are the buckets the KeyMembersKey marker covers.
var memberBuckets = []string{KeyMemberRetirementsBucket, KeyMemberHistoriesBucket}

// Physical formats are named by value. Recovery and conversion address 5 and
// 6 directly, so moving SchemaVersion never changes what they read or write.
const (
	SchemaV5 = "5"
	SchemaV6 = "6"
	// SchemaVersion is the only format ordinary Open accepts and initializes.
	SchemaVersion = SchemaV6
	// SuccessorSchema is schema 6 plus admission state. Only the private
	// admission route creates or opens it; schema-6 writers refuse it before
	// writing because its schema value and buckets differ.
	SuccessorSchema = "7"
	// IndexedSchema is SuccessorSchema plus DatasetIndexBucket. It names a
	// candidate layout, not a release: only the private indexed route creates
	// or opens it, and every schema 6 or 7 entry refuses it before writing.
	IndexedSchema = "candidate-dataset-index"
)

// Admitting reports whether a format holds admission state.
func Admitting(version string) bool { return version == SuccessorSchema || version == IndexedSchema }

// paired reports whether a format keeps two payload copies, repair receipts
// and a namespace.
func paired(version string) bool {
	return version == SchemaV5 || version == SchemaV6 || Admitting(version)
}

// allocating reports whether a format may hold the optional key allocation
// bucket and the client instance key marker.
func allocating(version string) bool { return version == SchemaV6 || Admitting(version) }

func ValidateFormat(tx *bbolt.Tx, version string) error {
	if err := ValidateSchema(tx, version); err != nil {
		return err
	}
	if paired(version) {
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
	if version == "4" || paired(version) {
		names = append(names, EndsBucket)
	}
	if paired(version) {
		names = append(names, PayloadABucket, PayloadBBucket, ReceiptsBucket)
	}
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
	if version != "3" && version != "4" && !paired(version) {
		return credential.ErrSchema
	}
	names := SchemaBuckets(version)
	if err := tx.ForEach(func(name []byte, _ *bbolt.Bucket) error {
		if allocating(version) && (string(name) == KeyAllocationsBucket || slices.Contains(memberBuckets, string(name))) {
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
	if paired(version) {
		namespace := string(metadata.Get([]byte(NamespaceKey)))
		decoded, err := hex.DecodeString(namespace)
		if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != namespace {
			return credential.ErrSchema
		}
	}
	return metadata.ForEach(func(k, value []byte) error {
		if allocating(version) && (string(k) == ClientInstanceKeysKey || string(k) == KeyAllocationsKey || string(k) == KeyMembersKey) && bytes.Equal(value, []byte{1}) {
			return nil
		}
		if Admitting(version) && (string(k) == AdmissionGenerationKey || string(k) == AdmissionHighTimeKey) {
			return nil
		}
		if version == IndexedSchema && string(k) == WriterPhaseKey && (string(value) == "sealed" || string(value) == "active") {
			return nil
		}
		if string(k) != SchemaKey && !(paired(version) && string(k) == NamespaceKey) {
			return credential.ErrSchema
		}
		return nil
	})
}
