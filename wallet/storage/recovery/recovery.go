//go:build !wasip1

// Package recovery converts trusted protected schema-5 images into distinct schema-6 stores.
// Hashes establish integrity and image identity, not authentication of a malicious database.
package recovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/didresolve"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

var (
	ErrNonConvertible     = errors.New("recovery: non_convertible")
	ErrSourceInvalid      = errors.New("recovery: source_invalid")
	ErrPublicationUnknown = errors.New("recovery: publication_unknown")
)

// Parser reads credentials without verifying proofs or making network requests.
type Parser interface {
	ID() string
	Parse(context.Context, []byte) (credential.ParsedCredential, error)
}

// Options specifies an existing maintenance.Inspect manifest and trusted offline parsers.
// Custom parsers are responsible for staying offline.
type Options struct {
	Manifest string
	Formats  []Parser
}

// WriteOptions requires the exact inspected source digest and an absent, distinct target.
type WriteOptions struct{ Target, ExpectedSourceSHA256 string }

// Inspect validates the protected source and reports which rows can be
// converted. It creates no target. The report may include diagnostics when
// Inspect returns an error.
func Inspect(ctx context.Context, options Options) (Report, error) {
	return recoverImage(ctx, options, nil)
}

// Write revalidates the protected source and publishes a converted store at a
// new path. ErrPublicationUnknown means the target may already exist; inspect
// it before retrying. Write never replaces an existing target.
func Write(ctx context.Context, options Options, write WriteOptions) (Report, error) {
	return recoverImage(ctx, options, &write)
}

func recoverImage(ctx context.Context, options Options, write *WriteOptions) (report Report, resultErr error) {
	defer func() {
		if resultErr != nil && report.Publication == "published" {
			report.Publication = "publication_unknown"
			resultErr = errors.Join(ErrPublicationUnknown, resultErr)
		}
	}()

	report.Rows = []Row{}
	report.SourceReceipts = []Receipt{}
	report.Buckets = []Bucket{}
	report.TargetBuckets = []Bucket{}
	report.Publication = "not_published"
	report.ReceiptDisposition = "retained_in_protected_original; target_receipts_empty_not_activated"
	report.AllowedChanges = []string{"record_schema_3_and_reconstructed_holder_public", "codec_2_payload_copies_and_digest", "schema_6", "fresh_namespace", "historical_receipts_not_activated"}
	formats := make(map[string]Parser, len(options.Formats))
	if options.Manifest == "" {
		return report, errconfig.ErrConfig
	}
	for _, format := range options.Formats {
		if errconfig.IsNilPort(format) || format.ID() == "" {
			return report, errconfig.ErrConfig
		}
		if _, exists := formats[format.ID()]; exists {
			return report, errconfig.ErrConfig
		}
		formats[format.ID()] = format
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	if write != nil && (write.Target == "" || !boltimage.IsCanonicalHex(write.ExpectedSourceSHA256, 32)) {
		return report, errconfig.ErrConfig
	}
	// Recovery refuses ancestor aliases as well as leaves, unlike maintenance's trusted-parent policy.
	if err := boltimage.ValidatePath(options.Manifest, false); err != nil {
		report.SourceInvalid = true
		report.Reason = "protected_image_invalid"
		return report, errors.Join(ErrSourceInvalid, err)
	}
	incident, err := boltimage.LoadIncident(options.Manifest)
	if err != nil {
		report.SourceInvalid = true
		report.Reason = "protected_image_invalid"
		return report, errors.Join(ErrSourceInvalid, err)
	}
	defer func() { resultErr = errors.Join(resultErr, incident.Close()) }()
	report.ImageSHA256, report.ImageBytes, report.Schema, report.Namespace = incident.Manifest.ImageSHA256, incident.Manifest.ImageBytes, incident.Manifest.Schema, incident.Manifest.Namespace
	if write != nil && write.ExpectedSourceSHA256 != report.ImageSHA256 {
		return report, storage.ErrConflict
	}
	source := filepath.Join(incident.Dir, "original.db")
	if write != nil {
		if err := boltimage.ValidatePaths(source, write.Target); err != nil {
			return report, err
		}
	}
	db, file, identity, err := boltimage.OpenMaintenance(source, false)
	if err != nil {
		report.SourceInvalid = true
		report.Reason = "source_invalid"
		return report, errors.Join(ErrSourceInvalid, err)
	}
	defer func() { resultErr = errors.Join(resultErr, db.Close()) }()
	if err := incident.ValidateImage(file, identity); err != nil {
		return report, err
	}
	err = db.View(func(read *bbolt.Tx) (viewErr error) {
		if read.Bucket([]byte("CredentialStorage")) != nil {
			report.SourceInvalid = true
			report.Reason = "unsupported_legacy_credential_storage"
			return ErrSourceInvalid
		}
		if report.Schema != "5" {
			report.SourceInvalid = true
			report.Reason = "unsupported_source_schema"
			return ErrSourceInvalid
		}
		snapshot, err := boltimage.HistoricalState(read)
		if err != nil {
			report.SourceInvalid = true
			report.Reason = "source_invalid"
			return errors.Join(ErrSourceInvalid, err)
		}
		if string(read.Bucket([]byte(boltimage.MetadataBucket)).Get([]byte(boltimage.NamespaceKey))) != report.Namespace {
			return storage.ErrConflict
		}
		report.Buckets, err = bucketInventory(read)
		if err != nil {
			return err
		}
		if err := read.Bucket([]byte(boltimage.ReceiptsBucket)).ForEach(func(k, v []byte) error {
			report.SourceReceipts = append(report.SourceReceipts, Receipt{Key: string(k), Bytes: bytes.Clone(v)})
			return nil
		}); err != nil {
			return err
		}
		report.StoreVersion = snapshot.Version
		report.Total = len(snapshot.Records)
		current := repository.State{Records: make(map[credential.ID]credential.Record), Grants: snapshot.Grants, GrantKeys: snapshot.GrantKeys, Ends: snapshot.Ends, Version: snapshot.Version}
		for _, id := range slices.Sorted(maps.Keys(snapshot.Records)) {
			if err := ctx.Err(); err != nil {
				return err
			}
			old := snapshot.Records[id]
			envelope, err := recordcodec.DecodeLegacyEnvelope(id, read.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id)))
			if err != nil {
				return err
			}
			row := Row{ID: id, Format: old.Format, BoundKey: old.BoundKey, RawDigest: string(repository.ID(old.Raw)), PayloadDigest: envelope.PayloadSHA256}
			record, classification, reason := classify(ctx, old, formats[old.Format])
			if err := ctx.Err(); err != nil {
				return err
			}
			row.Classification, row.Reason = classification, reason
			report.Rows = append(report.Rows, row)
			if reason != "" {
				report.Blocked++
			} else {
				report.Convertible++
				current.Records[id] = record
			}
		}
		report.Complete = true
		if err := incident.ValidateImage(file, identity); err != nil {
			return err
		}
		if report.Blocked > 0 {
			report.Reason = "non_convertible"
			return ErrNonConvertible
		}
		if write == nil {
			return nil
		}
		if err := repository.ValidateState(current); err != nil {
			return err
		}
		stage, err := boltimage.NewStage(source, write.Target)
		if err != nil {
			return err
		}
		defer func() { viewErr = errors.Join(viewErr, stage.Close()) }()
		err = stage.DB.Update(func(tx *bbolt.Tx) error { return writeState(read, tx, current) })
		if err != nil {
			return err
		}
		err = stage.Seal(func(tx *bbolt.Tx) error {
			if err := boltimage.ValidateFormat(tx, "6"); err != nil {
				return err
			}
			diagnosis, err := boltimage.Diagnose(tx)
			if err != nil {
				return err
			}
			if len(diagnosis.Problems) > 0 {
				return credential.ErrSchema
			}
			copied, err := boltimage.LoadSnapshot(tx, func(tx *bbolt.Tx, id credential.ID) (credential.Record, error) {
				envelope := tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id))
				e, err := recordcodec.DecodeEnvelope(id, envelope)
				if err != nil {
					return credential.Record{}, err
				}
				return recordcodec.DecodeRecord(id, envelope, tx.Bucket([]byte(boltimage.PayloadABucket)).Get([]byte(e.PayloadSHA256)))
			})
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(current, copied) {
				return fmt.Errorf("%w: recovery history differs", credential.ErrSchema)
			}
			report.TargetNamespace = diagnosis.Namespace
			if report.TargetNamespace == report.Namespace {
				return storage.ErrConflict
			}
			report.TargetBuckets, err = bucketInventory(tx)
			if err != nil {
				return err
			}
			return validatePhysical(read, tx)
		})
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		err = stage.Publish(func() error { return incident.ValidateImage(file, identity) })
		if errors.Is(err, boltimage.ErrPublicationUnknown) {
			report.Publication = "publication_unknown"
			return errors.Join(ErrPublicationUnknown, err)
		}
		if err == nil {
			report.Publication = "published"
		}
		return err
	})
	return report, err
}

func classify(ctx context.Context, old recordcodec.Record2, format Parser) (credential.Record, string, string) {
	record := credential.Record{Schema: credential.RecordSchema, Version: old.Version, AddedVersion: old.AddedVersion, Raw: bytes.Clone(old.Raw), Format: old.Format, Verification: old.Verification, StatusChecks: old.Status, Dataset: old.Dataset, BoundKey: old.BoundKey, Issuance: old.Issuance, LastPresentationPreparedAt: old.LastPresented, PolicyDigest: old.PolicyDigest}
	blocked := func(reason string) (credential.Record, string, string) { return credential.Record{}, "blocked", reason }
	if format == nil {
		return blocked("unknown_format")
	}
	parsed, err := format.Parse(ctx, bytes.Clone(old.Raw))
	if err != nil {
		return blocked("raw_parse_invalid")
	}
	if parsed.Format != old.Format || !bytes.Equal(parsed.Raw(), old.Raw) || parsed.Digest() != old.Verification.RawDigest {
		return blocked("raw_binding_mismatch")
	}
	converted := func(classification string) (credential.Record, string, string) {
		if _, err := credential.Restore(record, parsed); err != nil {
			return blocked("raw_record_mismatch")
		}
		return record, classification, ""
	}
	binding := parsed.KeyBinding
	if binding == nil {
		if old.BoundKey != "" {
			return blocked("raw_binding_mismatch")
		}
		return converted("unbound")
	}
	if old.BoundKey == "" {
		return blocked("raw_binding_mismatch")
	}
	switch binding.Method {
	case credential.KeyBindingMethodJWK:
		if _, err := binding.Public.Thumbprint(); err != nil {
			return blocked("invalid_jwk_binding")
		}
		return converted("jwk_bound")
	case credential.KeyBindingMethodDID:
		if !strings.HasPrefix(binding.ID, "did:key:") && !strings.HasPrefix(binding.ID, "did:jwk:") {
			return blocked("historical_holder_identity_missing")
		}
		methods, err := (didresolve.Resolver{Methods: []string{"key", "jwk"}}).Resolve(ctx, binding.ID, didresolve.RelationshipAuthentication)
		if err != nil {
			if errors.Is(err, didresolve.ErrVerificationMaterial) {
				return blocked("unsupported_immutable_identity")
			}
			return blocked("invalid_immutable_identity")
		}
		public, reason := uniqueIdentity(methods)
		if reason != "" {
			return blocked(reason)
		}
		record.HolderPublic = public
		return converted("immutable_did")
	default:
		return blocked("raw_binding_mismatch")
	}
}

func uniqueIdentity(methods []didresolve.VerificationMethod) (*key.PublicKey, string) {
	var public *key.PublicKey
	thumbprint := ""
	for _, method := range methods {
		normalized, err := credential.NormalizeHolderPublic(&method.Public)
		if err != nil {
			return nil, "unsupported_immutable_identity"
		}
		current, err := normalized.Thumbprint()
		if err != nil {
			return nil, "unsupported_immutable_identity"
		}
		if public != nil && current != thumbprint {
			return nil, "ambiguous_immutable_identity"
		}
		public, thumbprint = normalized, current
	}
	if public == nil {
		return nil, "invalid_immutable_identity"
	}
	return public, ""
}

func bucketInventory(tx *bbolt.Tx) ([]Bucket, error) {
	result := []Bucket{}
	err := tx.ForEach(func(name []byte, b *bbolt.Bucket) error {
		digest := sha256.New()
		count := 0
		err := b.ForEach(func(k, v []byte) error {
			if v == nil {
				return credential.ErrSchema
			}
			for _, value := range [][]byte{k, v} {
				var length [8]byte
				binary.BigEndian.PutUint64(length[:], uint64(len(value)))
				digest.Write(length[:])
				digest.Write(value)
			}
			count++
			return nil
		})
		result = append(result, Bucket{Name: string(name), Count: count, SHA256: fmt.Sprintf("%x", digest.Sum(nil)), Sequence: b.Sequence()})
		return err
	})
	return result, err
}

func writeState(read, write *bbolt.Tx, state repository.State) error {
	for _, name := range boltimage.SchemaBuckets("6") {
		bucket, err := write.CreateBucket([]byte(name))
		if err != nil {
			return err
		}
		original := read.Bucket([]byte(name))
		if name == boltimage.ReceiptsBucket {
			continue
		}
		if err := bucket.SetSequence(original.Sequence()); err != nil {
			return err
		}
		switch name {
		case boltimage.RecordsBucket, boltimage.PayloadABucket, boltimage.PayloadBBucket:
			continue
		default:
			if err := original.ForEach(func(k, v []byte) error { return bucket.Put(k, v) }); err != nil {
				return err
			}
		}
	}
	for id, record := range state.Records {
		encoded, err := recordcodec.EncodeRecord(id, record)
		if err != nil {
			return err
		}
		if err := write.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(id), encoded.Envelope); err != nil {
			return err
		}
		for _, name := range []string{boltimage.PayloadABucket, boltimage.PayloadBBucket} {
			if err := write.Bucket([]byte(name)).Put([]byte(encoded.Digest), encoded.Payload); err != nil {
				return err
			}
		}
	}
	return boltimage.PutVersionMetadata(write, "6")
}

func validatePhysical(read, write *bbolt.Tx) error {
	for _, name := range boltimage.SchemaBuckets("5") {
		a, b := read.Bucket([]byte(name)), write.Bucket([]byte(name))
		if name == boltimage.ReceiptsBucket {
			if b.Sequence() != 0 || b.Stats().KeyN != 0 {
				return credential.ErrSchema
			}
			continue
		}
		if a.Sequence() != b.Sequence() {
			return credential.ErrSchema
		}
		switch name {
		case boltimage.RecordsBucket, boltimage.PayloadABucket, boltimage.PayloadBBucket, boltimage.MetadataBucket:
			continue
		}
		if err := a.ForEach(func(k, v []byte) error {
			if !bytes.Equal(v, b.Get(k)) {
				return credential.ErrSchema
			}
			return nil
		}); err != nil {
			return err
		}
		if a.Stats().KeyN != b.Stats().KeyN {
			return credential.ErrSchema
		}
	}
	return nil
}
