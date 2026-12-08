//go:build !wasip1

// Package maintenance inspects and repairs offline bbolt images.
package maintenance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/storage"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"

	"go.etcd.io/bbolt"
)

// Inspection reports a retained image; repairable targets do not imply global health.
type Inspection struct {
	Manifest   string          `json:"manifest"`
	Repairable []credential.ID `json:"repairable"`
	Problems   []string        `json:"problems"`
}

// RepairReceipt identifies one committed exact-copy repair, including its incarnation.
type RepairReceipt struct {
	Incident     string        `json:"incident"`
	Namespace    string        `json:"namespace"`
	ID           credential.ID `json:"id"`
	AddedVersion uint64        `json:"added_version"`
	Version      uint64        `json:"version"`
	Codec        string        `json:"codec"`
	Digest       string        `json:"digest"`
}

type maintenanceError struct {
	operation string
	cause     error
}

func (e *maintenanceError) Error() string {
	classification := "unavailable"
	switch {
	case errors.Is(e.cause, errconfig.ErrConfig):
		classification = "invalid_arguments"
	case errors.Is(e.cause, storage.ErrConflict):
		classification = "conflict_fresh_inspection_required"
	case errors.Is(e.cause, credential.ErrSchema):
		classification = "invalid_storage"
	}
	return "bolt: " + e.operation + ": " + classification
}
func (e *maintenanceError) Unwrap() error { return e.cause }
func maintenanceResult(operation string, err *error) {
	if *err != nil {
		if !errors.Is(*err, errconfig.ErrConfig) && !errors.Is(*err, storage.ErrConflict) && !errors.Is(*err, credential.ErrSchema) && !errors.Is(*err, porterr.ErrUnavailable) {
			*err = unavailable(*err)
		}
		*err = &maintenanceError{operation, *err}
	}
}
func unavailable(err error) error { return errors.Join(porterr.ErrUnavailable, err) }
func conflict(err error) error    { return errors.Join(storage.ErrConflict, err) }

// Inspect captures before bbolt Open. Callers must isolate this operation in a supervised process.
func Inspect(path, evidenceDir string) (inspection Inspection, resultErr error) {
	defer maintenanceResult("inspect", &resultErr)
	info, err := boltimage.MaintenancePath(evidenceDir, true)
	if err != nil {
		return inspection, err
	}
	if info != nil {
		return inspection, errconfig.ErrConfig
	}
	if err := boltimage.CreateEvidenceDirectory(evidenceDir); err != nil {
		return inspection, unavailable(err)
	}
	source, sourceInfo, err := boltimage.ExistingFile(path, false)
	if err != nil {
		return inspection, err
	}
	defer func() { resultErr = errors.Join(resultErr, source.Close()) }()
	imagePath := filepath.Join(evidenceDir, "original.db")
	image, err := boltimage.CreateEvidenceFile(imagePath)
	if err != nil {
		return inspection, unavailable(err)
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(image, hash), io.NewSectionReader(source, 0, sourceInfo.Size()))
	if err == nil && n != sourceInfo.Size() {
		err = io.ErrUnexpectedEOF
	}
	if err == nil {
		err = image.Sync()
	}
	err = errors.Join(err, image.Close())
	if err != nil {
		return inspection, unavailable(err)
	}
	if err := boltimage.SyncIncidentDirectories(evidenceDir); err != nil {
		return inspection, err
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	db, locked, lockedInfo, err := boltimage.OpenMaintenance(path, false)
	if err != nil {
		return inspection, err
	}
	defer func() { resultErr = errors.Join(resultErr, db.Close()) }()
	currentHash, length, err := boltimage.HashFile(locked)
	if err != nil {
		return inspection, err
	}
	if !os.SameFile(sourceInfo, lockedInfo) || currentHash != digest || length != n {
		return inspection, storage.ErrConflict
	}
	captured, _, _, err := boltimage.OpenMaintenance(imagePath, false)
	if err != nil {
		return inspection, err
	}
	var diagnosis boltimage.Diagnosis
	err = captured.View(func(tx *bbolt.Tx) error { var err error; diagnosis, err = boltimage.Diagnose(tx); return err })
	err = errors.Join(err, captured.Close())
	if err != nil {
		inspection.Problems = []string{"structural_or_metadata_damage"}
		return inspection, err
	}
	if err := boltimage.SamePath(path, lockedInfo); err != nil {
		return inspection, err
	}
	manifest := boltimage.Manifest{ManifestVersion: 1, Schema: diagnosis.Schema, Namespace: diagnosis.Namespace, ImageSHA256: digest, ImageBytes: n}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return inspection, unavailable(err)
	}
	temporary := filepath.Join(evidenceDir, ".Manifest.tmp")
	file, err := boltimage.CreateEvidenceFile(temporary)
	if err != nil {
		return inspection, unavailable(err)
	}
	defer func() { resultErr = errors.Join(resultErr, os.Remove(temporary)) }()
	_, err = file.Write(raw)
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err != nil {
		return inspection, unavailable(err)
	}
	manifestPath := filepath.Join(evidenceDir, "manifest.json")
	if err := os.Link(temporary, manifestPath); err != nil {
		return inspection, unavailable(err)
	}
	if err := boltimage.SyncIncidentDirectories(evidenceDir); err != nil {
		return inspection, err
	}
	inspection.Manifest, inspection.Problems = manifestPath, diagnosis.Problems
	for id := range diagnosis.Targets {
		inspection.Repairable = append(inspection.Repairable, id)
	}
	slices.Sort(inspection.Repairable)
	if len(inspection.Problems) > 0 {
		return inspection, diagnosis.PayloadErr
	}
	return inspection, nil
}

func expectedReceipt(p *boltimage.Incident, id credential.ID, envelope recordcodec.Envelope) RepairReceipt {
	return RepairReceipt{p.Incident, p.Manifest.Namespace, id, envelope.AddedVersion, envelope.Version, envelope.PayloadCodec, envelope.PayloadSHA256}
}

func equalReceipt(got, want RepairReceipt) bool {
	return got.Incident == want.Incident && got.Namespace == want.Namespace && got.ID == want.ID && got.AddedVersion == want.AddedVersion && got.Version == want.Version && got.Codec == want.Codec && got.Digest == want.Digest
}

func retryReceipt(tx *bbolt.Tx, p *boltimage.Incident, id credential.ID) (RepairReceipt, bool, error) {
	key := []byte(p.Incident + ":" + string(id))
	raw := tx.Bucket([]byte(boltimage.ReceiptsBucket)).Get(key)
	if raw == nil {
		return RepairReceipt{}, false, nil
	}
	decoded, err := boltimage.DecodeReceipt(key, raw)
	receipt := RepairReceipt(decoded)
	if err != nil {
		return RepairReceipt{}, true, err
	}
	decodeEnvelope := recordcodec.DecodeEnvelope
	if p.Manifest.Schema == "5" {
		decodeEnvelope = recordcodec.DecodeLegacyEnvelope
	}
	if string(tx.Bucket([]byte(boltimage.MetadataBucket)).Get([]byte(boltimage.SchemaKey))) != p.Manifest.Schema {
		return RepairReceipt{}, true, storage.ErrConflict
	}
	envelope, err := decodeEnvelope(id, tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id)))
	if err != nil {
		return RepairReceipt{}, true, conflict(err)
	}
	if !equalReceipt(receipt, expectedReceipt(p, id, envelope)) {
		return RepairReceipt{}, true, storage.ErrConflict
	}
	if p.Manifest.Schema == "5" {
		if _, err := boltimage.HistoricalRecord(tx, id); err != nil {
			return RepairReceipt{}, true, err
		}
	} else if _, _, err := boltimage.LoadRecord(tx, id); err != nil {
		return RepairReceipt{}, true, err
	}
	return receipt, true, nil
}

// Repair repairs one current copy; a commit error has unknown outcome. Use the same incident on retry.
// Callers must stop the host and isolate this operation in a supervised process.
func Repair(path, manifest, id string) (receipt RepairReceipt, resultErr error) {
	defer maintenanceResult("repair", &resultErr)
	if !boltimage.IsCanonicalID(id) || path == "" || manifest == "" {
		return receipt, errconfig.ErrConfig
	}
	p, err := boltimage.LoadIncident(manifest)
	if err != nil {
		return receipt, err
	}
	defer func() { resultErr = errors.Join(resultErr, p.Close()) }()
	original, _, _, err := boltimage.OpenMaintenance(filepath.Join(p.Dir, "original.db"), false)
	if err != nil {
		return receipt, err
	}
	var captured boltimage.Diagnosis
	err = original.View(func(tx *bbolt.Tx) error { var err error; captured, err = boltimage.Diagnose(tx); return err })
	err = errors.Join(err, original.Close())
	if err != nil {
		return receipt, err
	}
	target := credential.ID(id)
	if captured.Namespace != p.Manifest.Namespace || captured.Schema != p.Manifest.Schema {
		return receipt, storage.ErrConflict
	}
	if _, ok := captured.Targets[target]; !ok {
		return receipt, credential.ErrSchema
	}
	if err := p.ValidatePaths(); err != nil {
		return receipt, err
	}
	liveInfo, err := boltimage.MaintenancePath(path, false)
	if err != nil {
		return receipt, err
	}
	if os.SameFile(liveInfo, p.OriginalIdentity) || os.SameFile(liveInfo, p.ManifestIdentity) {
		return receipt, errconfig.ErrConfig
	}
	db, locked, info, err := boltimage.OpenMaintenance(path, true)
	if err != nil {
		return receipt, err
	}
	defer func() { resultErr = errors.Join(resultErr, db.Close()) }()
	var live boltimage.Diagnosis
	var found bool
	err = db.View(func(tx *bbolt.Tx) error {
		var err error
		live, err = boltimage.Diagnose(tx)
		if err != nil {
			return err
		}
		if live.Namespace != p.Manifest.Namespace || live.Schema != p.Manifest.Schema {
			return storage.ErrConflict
		}
		receipt, found, err = retryReceipt(tx, p, target)
		return err
	})
	if err != nil {
		return RepairReceipt{}, err
	}
	if found {
		return receipt, boltimage.SamePath(path, info)
	}
	digest, length, err := boltimage.HashFile(locked)
	if err != nil {
		return receipt, err
	}
	if digest != p.Manifest.ImageSHA256 || length != p.Manifest.ImageBytes {
		return RepairReceipt{}, storage.ErrConflict
	}
	if err := boltimage.SamePath(path, info); err != nil {
		return receipt, err
	}
	if err := p.ValidatePaths(); err != nil {
		return receipt, err
	}
	if _, ok := live.Targets[target]; !ok {
		return receipt, credential.ErrSchema
	}
	db.MaxSize = 0
	db.NoFreelistSync = false
	var decisionErr error
	err = db.Update(func(tx *bbolt.Tx) error {
		// Recheck inside the same transaction that replaces the copy and records its receipt.
		current, err := boltimage.Diagnose(tx)
		if err != nil {
			decisionErr = err
			return err
		}
		if current.Namespace != p.Manifest.Namespace || current.Schema != p.Manifest.Schema {
			decisionErr = storage.ErrConflict
			return decisionErr
		}
		previous, exists, err := retryReceipt(tx, p, target)
		if err != nil {
			decisionErr = err
			return err
		}
		if exists {
			receipt = previous
			return nil
		}
		candidate, ok := current.Targets[target]
		if !ok {
			decisionErr = credential.ErrSchema
			return decisionErr
		}
		if err := boltimage.SamePath(path, info); err != nil {
			decisionErr = err
			return err
		}
		receipt = expectedReceipt(p, target, candidate.Envelope)
		raw, err := json.Marshal(receipt)
		if err != nil {
			decisionErr = err
			return err
		}
		if err := tx.Bucket([]byte(candidate.BadBucket)).Put([]byte(candidate.Envelope.PayloadSHA256), candidate.Good); err != nil {
			return err
		}
		return tx.Bucket([]byte(boltimage.ReceiptsBucket)).Put([]byte(receipt.Incident+":"+id), raw)
	})
	if err != nil {
		if decisionErr != nil {
			return RepairReceipt{}, decisionErr
		}
		return RepairReceipt{}, unavailable(err)
	}
	err = db.View(func(tx *bbolt.Tx) error {
		if err := boltimage.ValidateStructure(tx); err != nil {
			return err
		}
		if err := boltimage.ValidateFormat(tx, p.Manifest.Schema); err != nil {
			return err
		}
		actual, exists, err := retryReceipt(tx, p, target)
		if err != nil {
			return err
		}
		if !exists || !equalReceipt(actual, receipt) {
			return credential.ErrSchema
		}
		return nil
	})
	if err != nil {
		return RepairReceipt{}, err
	}
	if err := boltimage.SamePath(path, info); err != nil {
		return RepairReceipt{}, err
	}
	return receipt, nil
}

// Verify requires structural and complete logical success. Callers must supply process isolation.
func Verify(path string) (resultErr error) {
	defer maintenanceResult("verify", &resultErr)
	db, _, info, err := boltimage.OpenMaintenance(path, false)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, db.Close()) }()
	err = db.View(func(tx *bbolt.Tx) error {
		diagnosis, err := boltimage.Diagnose(tx)
		if err != nil {
			return err
		}
		if len(diagnosis.Problems) != 0 {
			return diagnosis.PayloadErr
		}
		return nil
	})
	if err != nil {
		return err
	}
	return boltimage.SamePath(path, info)
}
