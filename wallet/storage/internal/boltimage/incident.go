//go:build !wasip1

package boltimage

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/storage"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

func IsCanonicalHex(value string, size int) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == size && hex.EncodeToString(decoded) == value
}

func IsCanonicalID(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func StrictMaintenanceJSON(raw []byte, target any, members ...string) error {
	var fields map[string]jsontext.Value
	if err := jsonv2.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if len(fields) != len(members) {
		return fmt.Errorf("unexpected member count")
	}
	for _, name := range members {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("required member absent")
		}
	}
	return jsonv2.Unmarshal(raw, target, jsonv2.RejectUnknownMembers(true))
}

func DecodeReceipt(key, raw []byte) (Receipt, error) {
	var receipt Receipt
	err := StrictMaintenanceJSON(raw, &receipt, "incident", "namespace", "id", "added_version", "version", "codec", "digest")
	if err == nil && (!IsCanonicalHex(receipt.Incident, 32) || !IsCanonicalHex(receipt.Namespace, 16) || !IsCanonicalID(string(receipt.ID)) || receipt.AddedVersion == 0 || receipt.Version < receipt.AddedVersion || receipt.Codec == "" || !IsCanonicalHex(receipt.Digest, 32) || string(key) != receipt.Incident+":"+string(receipt.ID)) {
		err = fmt.Errorf("invalid receipt identity")
	}
	if err != nil {
		return Receipt{}, schema(err)
	}
	return receipt, nil
}

func ValidateReceipts(tx *bbolt.Tx) error {
	return tx.Bucket([]byte(ReceiptsBucket)).ForEach(func(k, raw []byte) error {
		_, err := DecodeReceipt(k, raw)
		return err
	})
}

func MaintenancePath(path string, missing bool) (os.FileInfo, error) {
	if path == "" {
		return nil, errconfig.ErrConfig
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, unavailable(err)
	}
	info, err := os.Lstat(absolute)
	if err != nil {
		if !missing || !errors.Is(err, os.ErrNotExist) {
			return nil, unavailable(err)
		}
		parent, parentErr := os.Stat(filepath.Dir(absolute))
		if parentErr != nil {
			return nil, unavailable(parentErr)
		}
		if !parent.IsDir() {
			return nil, errconfig.ErrConfig
		}
		return nil, nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errconfig.ErrConfig
	}
	return info, nil
}

func SamePath(path string, info os.FileInfo) error {
	current, err := MaintenancePath(path, false)
	if err != nil || !os.SameFile(info, current) {
		return conflict(err)
	}
	return nil
}

func ExistingFile(path string, writable bool) (*os.File, os.FileInfo, error) {
	before, err := MaintenancePath(path, false)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, credential.ErrSchema
	}
	flag := os.O_RDONLY
	if writable {
		flag = os.O_RDWR
	}
	file, err := os.OpenFile(path, flag, 0)
	if err != nil {
		return nil, nil, unavailable(err)
	}
	info, err := file.Stat()
	if err == nil && (!os.SameFile(before, info) || !info.Mode().IsRegular()) {
		err = storage.ErrConflict
	}
	if err == nil && (info.Size() <= 0 || info.Size() > int64(int(^uint(0)>>1))) {
		err = credential.ErrSchema
	}
	if err == nil {
		err = SamePath(path, info)
	}
	if err != nil {
		return nil, nil, errors.Join(err, file.Close())
	}
	return file, info, nil
}

func HashFile(file *os.File) (string, int64, error) {
	info, err := file.Stat()
	if err != nil {
		return "", 0, unavailable(err)
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(file, 0, info.Size()))
	if err != nil || n != info.Size() {
		return "", 0, unavailable(errors.Join(err, io.ErrUnexpectedEOF))
	}
	return hex.EncodeToString(hash.Sum(nil)), n, nil
}

func OpenMaintenance(path string, writable bool) (*bbolt.DB, *os.File, os.FileInfo, error) {
	file, info, err := ExistingFile(path, writable)
	if err != nil {
		return nil, nil, nil, err
	}
	db, err := OpenDescriptor(path, file, info, bbolt.Options{ReadOnly: !writable, NoFreelistSync: true, Timeout: time.Second, InitialMmapSize: 0, MaxSize: int(info.Size())})
	if err != nil {
		return nil, nil, nil, err
	}
	return db, file, info, nil
}

// OpenDescriptor opens bbolt on file, the checked descriptor of path, instead
// of reopening path, and confirms afterwards that path still names it. It
// closes file when bbolt never took it.
func OpenDescriptor(path string, file *os.File, info os.FileInfo, options bbolt.Options) (*bbolt.DB, error) {
	transferred := false
	options.OpenFile = func(string, int, os.FileMode) (*os.File, error) {
		if transferred {
			return nil, storage.ErrConflict
		}
		transferred = true
		return file, nil
	}
	db, err := bbolt.Open(path, 0o600, &options)
	if err != nil {
		if !transferred {
			err = errors.Join(err, file.Close())
		}
		var pathErr *os.PathError
		if errors.Is(err, bolterrors.ErrTimeout) || errors.Is(err, bolterrors.ErrMaxSizeReached) || errors.As(err, &pathErr) {
			return nil, unavailable(err)
		}
		return nil, schema(err)
	}
	if err := SamePath(path, info); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}

func ValidateStructure(tx *bbolt.Tx) error {
	var result error
	for err := range tx.Check() {
		result = errors.Join(result, err)
	}
	if result != nil {
		return schema(result)
	}
	return nil
}

func Diagnose(tx *bbolt.Tx) (Diagnosis, error) {
	metadata := tx.Bucket([]byte(MetadataBucket))
	if metadata == nil {
		return Diagnosis{}, credential.ErrSchema
	}
	version := string(metadata.Get([]byte(SchemaKey)))
	switch version {
	case SchemaV5:
		return DiagnoseRecords(tx, version, recordcodec.DecodeLegacyEnvelope, recordcodec.DecodeLegacyRecord, repository.ValidateLegacyState)
	case SchemaV6:
		// SuccessorSchema has no incident or repair route yet; it is refused below.
		return DiagnoseRecords(tx, version, recordcodec.DecodeEnvelope, recordcodec.DecodeRecord, repository.ValidateState)
	default:
		return Diagnosis{}, credential.ErrSchema
	}
}

func DiagnoseRecords[R any](tx *bbolt.Tx, version string, decodeEnvelope func(credential.ID, []byte) (recordcodec.Envelope, error), decodeRecord func(credential.ID, []byte, []byte) (R, error), validate func(repository.Snapshot[R]) error) (Diagnosis, error) {
	result := Diagnosis{Targets: make(map[credential.ID]CopyDiagnosis)}
	if err := ValidateStructure(tx); err != nil {
		return result, err
	}
	if err := ValidateFormat(tx, version); err != nil {
		return result, err
	}
	result.Schema = version
	result.Namespace = string(tx.Bucket([]byte(MetadataBucket)).Get([]byte(NamespaceKey)))
	referenced := make(map[string]bool)
	snapshot, err := LoadSnapshot(tx, func(tx *bbolt.Tx, id credential.ID) (R, error) {
		raw := tx.Bucket([]byte(RecordsBucket)).Get([]byte(id))
		envelope, err := decodeEnvelope(id, raw)
		if err != nil {
			return *new(R), err
		}
		referenced[envelope.PayloadSHA256] = true
		a := tx.Bucket([]byte(PayloadABucket)).Get([]byte(envelope.PayloadSHA256))
		b := tx.Bucket([]byte(PayloadBBucket)).Get([]byte(envelope.PayloadSHA256))
		recordA, errA := decodeRecord(id, raw, a)
		recordB, errB := decodeRecord(id, raw, b)
		if errA != nil && errB != nil {
			return *new(R), errors.Join(errA, errB)
		}
		if errA == nil && errB == nil {
			if !bytes.Equal(a, b) {
				return *new(R), credential.ErrSchema
			}
			return recordA, nil
		}
		candidate := CopyDiagnosis{Envelope: envelope, Good: bytes.Clone(a), BadBucket: PayloadBBucket}
		selected := recordA
		if errA != nil {
			candidate.Good, candidate.BadBucket, selected = bytes.Clone(b), PayloadABucket, recordB
		}
		result.Targets[id] = candidate
		result.PayloadErr = errors.Join(result.PayloadErr, errA, errB)
		result.Problems = append(result.Problems, "payload_copy: "+string(id))
		return selected, nil
	})
	if err == nil {
		err = validate(snapshot)
	}
	if err == nil {
		for _, name := range []string{PayloadABucket, PayloadBBucket} {
			err = tx.Bucket([]byte(name)).ForEach(func(digest, _ []byte) error {
				if !referenced[string(digest)] {
					return credential.ErrSchema
				}
				return nil
			})
			if err != nil {
				break
			}
		}
	}
	if err != nil {
		return Diagnosis{}, schema(err)
	}
	slices.Sort(result.Problems)
	return result, nil
}

func SyncIncidentDirectories(dir string) error {
	if err := SyncMaintenanceDirectory(dir); err != nil {
		return unavailable(err)
	}
	return UnavailableIf(SyncMaintenanceDirectory(filepath.Dir(dir)))
}

func UnavailableIf(err error) error {
	if err != nil {
		return unavailable(err)
	}
	return nil
}

func LoadIncident(path string) (incident *Incident, resultErr error) {
	if filepath.Base(path) != "manifest.json" {
		return nil, errconfig.ErrConfig
	}
	dir := filepath.Dir(path)
	directoryIdentity, err := MaintenancePath(dir, false)
	if err != nil {
		return nil, err
	}
	parentIdentity, err := os.Stat(filepath.Dir(dir))
	if err != nil {
		return nil, err
	}
	if !directoryIdentity.IsDir() || !parentIdentity.IsDir() {
		return nil, errconfig.ErrConfig
	}
	if err := ValidateEvidencePath(dir, directoryIdentity); err != nil {
		return nil, unavailable(err)
	}
	file, info, err := ExistingFile(path, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, file.Close())
		}
	}()
	if err := ValidateEvidenceFile(file, info); err != nil {
		return nil, unavailable(err)
	}
	raw, err := io.ReadAll(io.NewSectionReader(file, 0, info.Size()))
	if err != nil {
		return nil, unavailable(err)
	}
	var manifest Manifest
	if err := StrictMaintenanceJSON(raw, &manifest, "manifest_version", "schema", "namespace", "image_sha256", "image_bytes"); err != nil {
		return nil, schema(err)
	}
	if manifest.ManifestVersion != 1 || (manifest.Schema != SchemaV5 && manifest.Schema != SchemaV6) || !IsCanonicalHex(manifest.Namespace, 16) || !IsCanonicalHex(manifest.ImageSHA256, 32) || manifest.ImageBytes <= 0 {
		return nil, credential.ErrSchema
	}
	original, originalIdentity, err := ExistingFile(filepath.Join(dir, "original.db"), true)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, original.Close())
		}
	}()
	if err := ValidateEvidenceFile(original, originalIdentity); err != nil {
		return nil, unavailable(err)
	}
	digest, length, err := HashFile(original)
	if err != nil {
		return nil, err
	}
	if length != manifest.ImageBytes || digest != manifest.ImageSHA256 {
		return nil, credential.ErrSchema
	}
	p := &Incident{Manifest: manifest, Incident: fmt.Sprintf("%x", sha256.Sum256(raw)), Dir: dir, Original: original, ManifestFile: file, OriginalIdentity: originalIdentity, ManifestIdentity: info, DirectoryIdentity: directoryIdentity, ParentIdentity: parentIdentity}
	if err := p.ValidatePaths(); err != nil {
		return nil, err
	}
	if err := original.Sync(); err != nil {
		return nil, unavailable(err)
	}
	if err := file.Sync(); err != nil {
		return nil, unavailable(err)
	}
	if err := SyncIncidentDirectories(dir); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Incident) Close() error {
	return errors.Join(p.Original.Close(), p.ManifestFile.Close())
}

func (p *Incident) ValidatePaths() error {
	// The trusted parent itself may be an alias; compare its resolved identity again.
	parent, err := os.Stat(filepath.Dir(p.Dir))
	if err != nil || !os.SameFile(p.ParentIdentity, parent) {
		return conflict(err)
	}
	for path, info := range map[string]os.FileInfo{p.Dir: p.DirectoryIdentity, filepath.Join(p.Dir, "original.db"): p.OriginalIdentity, filepath.Join(p.Dir, "manifest.json"): p.ManifestIdentity} {
		if err := SamePath(path, info); err != nil {
			return err
		}
	}
	return nil
}

type Manifest struct {
	ManifestVersion int    `json:"manifest_version"`
	Schema          string `json:"schema"`
	Namespace       string `json:"namespace"`
	ImageSHA256     string `json:"image_sha256"`
	ImageBytes      int64  `json:"image_bytes"`
}

type CopyDiagnosis struct {
	Envelope  recordcodec.Envelope
	Good      []byte
	BadBucket string
}

type Diagnosis struct {
	Namespace  string
	Schema     string
	Targets    map[credential.ID]CopyDiagnosis
	Problems   []string
	PayloadErr error
}

type Incident struct {
	Manifest          Manifest
	Incident          string
	Dir               string
	Original          *os.File
	ManifestFile      *os.File
	OriginalIdentity  os.FileInfo
	ManifestIdentity  os.FileInfo
	DirectoryIdentity os.FileInfo
	ParentIdentity    os.FileInfo
}

type Receipt struct {
	Incident     string        `json:"incident"`
	Namespace    string        `json:"namespace"`
	ID           credential.ID `json:"id"`
	AddedVersion uint64        `json:"added_version"`
	Version      uint64        `json:"version"`
	Codec        string        `json:"codec"`
	Digest       string        `json:"digest"`
}

func unavailable(err error) error { return errors.Join(porterr.ErrUnavailable, err) }

func schema(err error) error { return errors.Join(credential.ErrSchema, err) }

func conflict(err error) error { return errors.Join(storage.ErrConflict, err) }

// ValidateImage binds the locked reader and current manifest bytes to the pinned protected image.
func (p *Incident) ValidateImage(file *os.File, info os.FileInfo) error {
	for _, path := range []string{p.ManifestFile.Name(), p.Original.Name()} {
		if err := ValidatePath(path, false); err != nil {
			return err
		}
	}
	if err := p.ValidatePaths(); err != nil {
		return err
	}
	if !os.SameFile(p.OriginalIdentity, info) {
		return storage.ErrConflict
	}
	digest, length, err := HashFile(file)
	if err != nil {
		return err
	}
	if digest != p.Manifest.ImageSHA256 || length != p.Manifest.ImageBytes {
		return storage.ErrConflict
	}
	raw, err := io.ReadAll(io.NewSectionReader(p.ManifestFile, 0, 1<<20))
	if err != nil {
		return unavailable(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != p.Incident {
		return storage.ErrConflict
	}
	return nil
}
