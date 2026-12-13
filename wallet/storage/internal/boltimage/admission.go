//go:build !wasip1

package boltimage

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

// SuccessorSchema stores admission state beside the schema 1.0.0 buckets. The
// admissions bucket's sequence is the admission allocator, separate from the
// metadata sequence that holds the data version. Every row repeats the store
// namespace so a row copied from another store cannot pass as this one's.
const (
	AdmissionsBucket   = "admissions"
	CreationsBucket    = "admission_creations"
	ReservationsBucket = "admission_reservations"
	// AdmissionGenerationKey holds the writer generation as 8 big-endian bytes.
	AdmissionGenerationKey = "admission_generation"
	// AdmissionHighTimeKey holds the high time in RFC 3339 UTC; it is absent while zero.
	AdmissionHighTimeKey = "admission_high_time"
)

// AdmissionBuckets are the buckets SuccessorSchema adds to schema 1.
var AdmissionBuckets = []string{AdmissionsBucket, CreationsBucket, ReservationsBucket}

type admissionRow struct {
	Namespace       string                     `json:"namespace"`
	ID              string                     `json:"id"`
	Origin          time.Time                  `json:"origin"`
	Deadline        time.Time                  `json:"deadline"`
	Kind            storage.AdmissionKind      `json:"kind"`
	GrantID         string                     `json:"grant_id"`
	GrantVersion    uint64                     `json:"grant_version"`
	GrantDatasets   []credential.DatasetID     `json:"grant_datasets"`
	Dataset         credential.DatasetID       `json:"dataset"`
	Generation      uint64                     `json:"generation"`
	Status          storage.AdmissionStatus    `json:"status"`
	RecoveryPending bool                       `json:"recovery_pending"`
	Refresh         *refreshReceipt            `json:"refresh"`
	Adds            map[issuance.ID]addReceipt `json:"adds"`
	// Targets is absent before a plan, so rows without one keep their encoding.
	Targets *targetProgress `json:"targets,omitempty"`
}

type targetProgress struct {
	FlowID string       `json:"flow_id,omitempty"`
	Plan   []target     `json:"plan"`
	Slots  []targetSlot `json:"slots,omitempty"`
}

type target struct {
	Issuer        string                  `json:"issuer"`
	Configuration string                  `json:"configuration"`
	Kind          repository.SelectorKind `json:"kind"`
	Selector      string                  `json:"selector"`
	Format        string                  `json:"format"`
	Types         []string                `json:"types"`
	PolicyDigest  string                  `json:"policy_digest"`
}

type targetSlot struct {
	Child       issuance.Record            `json:"child"`
	Phase       repository.TargetPhase     `json:"phase"`
	Attempt     uint64                     `json:"attempt,omitempty"`
	Dispatch    string                     `json:"dispatch,omitempty"`
	Answer      repository.OutcomeKind     `json:"answer,omitempty"`
	Operation   repository.TargetOperation `json:"operation,omitempty"`
	Transaction string                     `json:"transaction,omitempty"`
	NotBefore   *time.Time                 `json:"not_before,omitempty"`
	Response    string                     `json:"response,omitempty"`
	Outcome     issuance.State             `json:"outcome,omitempty"`
}

type refreshReceipt struct {
	Request string `json:"request"`
	Version uint64 `json:"version"`
}

type addReceipt struct {
	FirstAddedVersion uint64               `json:"first_added_version,omitempty"`
	Request           string               `json:"request"`
	Dataset           credential.DatasetID `json:"dataset"`
	Credentials       []credential.ID      `json:"credentials"`
	GrantID           string               `json:"grant_id"`
	GrantVersion      uint64               `json:"grant_version"`
}

type creationMemo struct {
	Namespace string                `json:"namespace"`
	RetryID   string                `json:"retry_id"`
	NotAfter  time.Time             `json:"not_after"`
	Kind      storage.AdmissionKind `json:"kind"`
	Dataset   credential.DatasetID  `json:"dataset"`
	Admission string                `json:"admission"`
}

type reservation struct {
	Namespace string `json:"namespace"`
	Admission string `json:"admission"`
	Version   uint64 `json:"version"`
}

// InitializeAdmission writes the admission metadata of a new SuccessorSchema
// image: writer generation 0, no high time and allocator 0.
func InitializeAdmission(tx *bbolt.Tx) error {
	return tx.Bucket([]byte(MetadataBucket)).Put([]byte(AdmissionGenerationKey), binary.BigEndian.AppendUint64(nil, 0))
}

// LoadAdmission decodes the admission state of a SuccessorSchema image whose
// format was validated. Each row must be the one canonical encoding of its
// key; cross-row and store relationships are left to ValidateAdmissionState.
func LoadAdmission(tx *bbolt.Tx) (repository.AdmissionState, error) {
	metadata := tx.Bucket([]byte(MetadataBucket))
	a := repository.AdmissionState{
		Namespace:    string(metadata.Get([]byte(NamespaceKey))),
		Allocator:    tx.Bucket([]byte(AdmissionsBucket)).Sequence(),
		Admissions:   make(map[string]repository.AdmissionRow),
		Creations:    make(map[string]repository.CreationMemo),
		Reservations: make(map[string]repository.Reservation),
	}
	generation := metadata.Get([]byte(AdmissionGenerationKey))
	if len(generation) != 8 {
		return repository.AdmissionState{}, admissionSchema("writer generation")
	}
	a.Generation = binary.BigEndian.Uint64(generation)
	if raw := metadata.Get([]byte(AdmissionHighTimeKey)); raw != nil {
		high, err := time.Parse(time.RFC3339Nano, string(raw))
		if err != nil || high.IsZero() || high.Location() != time.UTC || high.Format(time.RFC3339Nano) != string(raw) {
			return repository.AdmissionState{}, admissionSchema("high time")
		}
		a.HighTime = high
	}
	err := tx.Bucket([]byte(AdmissionsBucket)).ForEach(func(k, raw []byte) error {
		var stored admissionRow
		if err := canonical(raw, &stored); err != nil || stored.ID != string(k) || stored.Namespace != a.Namespace {
			return admissionSchema("admission %q", k)
		}
		row, err := stored.decode()
		if err != nil {
			return err
		}
		a.Admissions[string(k)] = row
		return nil
	})
	if err != nil {
		return repository.AdmissionState{}, err
	}
	err = tx.Bucket([]byte(CreationsBucket)).ForEach(func(k, raw []byte) error {
		var stored creationMemo
		if err := canonical(raw, &stored); err != nil || stored.RetryID != string(k) || stored.Namespace != a.Namespace {
			return admissionSchema("creation memo %q", k)
		}
		a.Creations[string(k)] = stored.memo()
		return nil
	})
	if err != nil {
		return repository.AdmissionState{}, err
	}
	err = tx.Bucket([]byte(ReservationsBucket)).ForEach(func(k, raw []byte) error {
		var stored reservation
		if err := canonical(raw, &stored); err != nil || stored.Namespace != a.Namespace {
			return admissionSchema("reservation %q", k)
		}
		a.Reservations[string(k)] = repository.Reservation{Admission: stored.Admission, Version: stored.Version}
		return nil
	})
	if err != nil {
		return repository.AdmissionState{}, err
	}
	return a, nil
}

// PutAdmission writes one decision's admission rows against the state it was
// decided from. The allocator and high time never move backwards.
func PutAdmission(tx *bbolt.Tx, a repository.AdmissionState, change repository.AdmissionChange) error {
	metadata := tx.Bucket([]byte(MetadataBucket))
	admissions := tx.Bucket([]byte(AdmissionsBucket))
	for _, id := range slices.Sorted(maps.Keys(change.Admissions)) {
		row := change.Admissions[id]
		if row == nil {
			if err := admissions.Delete([]byte(id)); err != nil {
				return err
			}
			continue
		}
		raw, err := json.Marshal(encodeRow(a.Namespace, *row))
		if err != nil {
			return fmt.Errorf("boltimage: encode admission: %w", err)
		}
		var stored admissionRow
		if err := canonical(raw, &stored); err != nil || stored.ID != id {
			return admissionSchema("admission %q does not survive encoding", id)
		}
		if decoded, err := stored.decode(); err != nil || !reflect.DeepEqual(decoded, comparableRow(*row)) {
			return admissionSchema("admission %q does not survive encoding", id)
		}
		if err := admissions.Put([]byte(id), raw); err != nil {
			return err
		}
	}
	creations := tx.Bucket([]byte(CreationsBucket))
	for _, retry := range slices.Sorted(maps.Keys(change.Creations)) {
		memo := change.Creations[retry]
		if memo == nil {
			if err := creations.Delete([]byte(retry)); err != nil {
				return err
			}
			continue
		}
		request := memo.Request
		stored := creationMemo{Namespace: a.Namespace, RetryID: request.RetryID, NotAfter: request.NotAfter, Kind: request.Kind, Dataset: request.Dataset, Admission: memo.Admission}
		raw, err := json.Marshal(stored)
		if err != nil {
			return fmt.Errorf("boltimage: encode creation memo: %w", err)
		}
		var decoded creationMemo
		if err := canonical(raw, &decoded); err != nil || decoded.RetryID != retry || !reflect.DeepEqual(decoded.memo(), *memo) {
			return admissionSchema("creation memo %q does not survive encoding", retry)
		}
		if err := creations.Put([]byte(retry), raw); err != nil {
			return err
		}
	}
	reservations := tx.Bucket([]byte(ReservationsBucket))
	for _, id := range slices.Sorted(maps.Keys(change.Reservations)) {
		held := change.Reservations[id]
		if held == nil {
			if err := reservations.Delete([]byte(id)); err != nil {
				return err
			}
			continue
		}
		raw, err := json.Marshal(reservation{Namespace: a.Namespace, Admission: held.Admission, Version: held.Version})
		if err != nil {
			return fmt.Errorf("boltimage: encode reservation: %w", err)
		}
		if err := reservations.Put([]byte(id), raw); err != nil {
			return err
		}
	}
	if change.Allocator != 0 {
		if change.Allocator <= admissions.Sequence() {
			return admissionSchema("allocator moves backwards")
		}
		if err := admissions.SetSequence(change.Allocator); err != nil {
			return err
		}
	}
	if !change.HighTime.IsZero() {
		if !change.HighTime.After(a.HighTime) || change.HighTime.Location() != time.UTC {
			return admissionSchema("high time moves backwards")
		}
		if err := metadata.Put([]byte(AdmissionHighTimeKey), []byte(change.HighTime.Format(time.RFC3339Nano))); err != nil {
			return err
		}
	}
	return nil
}

func (stored creationMemo) memo() repository.CreationMemo {
	return repository.CreationMemo{
		Request:   storage.CreationRequest{Namespace: stored.Namespace, RetryID: stored.RetryID, NotAfter: stored.NotAfter, Kind: stored.Kind, Dataset: stored.Dataset},
		Admission: stored.Admission,
	}
}

// comparableRow spells row as decode returns it: receipts are never nil.
func comparableRow(row repository.AdmissionRow) repository.AdmissionRow {
	if row.Adds == nil {
		row.Adds = map[issuance.ID]storage.AddReceipt{}
	}
	return row
}

// encodeRow keeps only what the store implies once: the namespace and the
// keys. PutAdmission refuses a row that differs from its decoded form, so a
// mismatch the memory adapter would refuse cannot vanish in encoding.
func encodeRow(namespace string, row repository.AdmissionRow) admissionRow {
	admission := row.Admission
	stored := admissionRow{
		Namespace: namespace, ID: admission.Ref.ID, Origin: admission.Origin, Deadline: admission.Deadline, Kind: admission.Kind,
		GrantID: admission.GrantID, GrantVersion: admission.GrantVersion, GrantDatasets: admission.GrantDatasets, Dataset: admission.Dataset,
		Generation: admission.Generation, Status: row.Status, RecoveryPending: row.RecoveryPending,
	}
	if row.Refresh != nil {
		stored.Refresh = &refreshReceipt{Request: hex.EncodeToString(row.Refresh.Request[:]), Version: row.Refresh.Version}
	}
	if row.Targets != nil {
		stored.Targets = encodeTargets(*row.Targets)
	}
	if len(row.Adds) > 0 {
		stored.Adds = make(map[issuance.ID]addReceipt, len(row.Adds))
		for child, receipt := range row.Adds {
			stored.Adds[child] = addReceipt{
				Request: hex.EncodeToString(receipt.Request[:]), Dataset: receipt.Dataset, Credentials: receipt.Credentials,
				FirstAddedVersion: row.FirstAddedVersions[child],
				GrantID:           receipt.GrantID, GrantVersion: receipt.GrantVersion,
			}
		}
	}
	return stored
}

func (stored admissionRow) decode() (repository.AdmissionRow, error) {
	if stored.Adds != nil && len(stored.Adds) == 0 {
		return repository.AdmissionRow{}, admissionSchema("admission %q empty receipts", stored.ID)
	}
	row := repository.AdmissionRow{
		Admission: storage.Admission{
			Ref: issuance.AdmissionRef{Namespace: stored.Namespace, ID: stored.ID}, Origin: stored.Origin, Deadline: stored.Deadline, Kind: stored.Kind,
			GrantID: stored.GrantID, GrantVersion: stored.GrantVersion, GrantDatasets: stored.GrantDatasets, Dataset: stored.Dataset, Generation: stored.Generation,
		},
		Status: stored.Status, RecoveryPending: stored.RecoveryPending,
		Adds: make(map[issuance.ID]storage.AddReceipt, len(stored.Adds)),
	}
	if stored.Refresh != nil {
		request, ok := digest(stored.Refresh.Request)
		if !ok {
			return repository.AdmissionRow{}, admissionSchema("admission %q refresh receipt", stored.ID)
		}
		row.Refresh = &storage.RefreshReceipt{Request: request, Version: stored.Refresh.Version}
	}
	if stored.Targets != nil {
		progress, err := stored.Targets.decode()
		if err != nil {
			return repository.AdmissionRow{}, admissionSchema("admission %q targets", stored.ID)
		}
		row.Targets = &progress
	}
	for child, receipt := range stored.Adds {
		request, ok := digest(receipt.Request)
		if !ok {
			return repository.AdmissionRow{}, admissionSchema("admission %q add receipt", stored.ID)
		}
		if receipt.FirstAddedVersion != 0 {
			if row.FirstAddedVersions == nil {
				row.FirstAddedVersions = make(map[issuance.ID]uint64)
			}
			row.FirstAddedVersions[child] = receipt.FirstAddedVersion
		}
		row.Adds[child] = storage.AddReceipt{
			Request: request, Issuance: child, Dataset: receipt.Dataset, Credentials: receipt.Credentials,
			GrantID: receipt.GrantID, GrantVersion: receipt.GrantVersion,
		}
	}
	return row, nil
}

// encodeTargets spells progress for the row. A zero NotBefore or Response is
// absent, so decoding gives back the zero value.
func encodeTargets(progress repository.TargetProgress) *targetProgress {
	stored := &targetProgress{FlowID: progress.FlowID, Plan: make([]target, len(progress.Plan))}
	for i, t := range progress.Plan {
		stored.Plan[i] = target{
			Issuer: t.Issuer, Configuration: t.Configuration, Kind: t.Kind, Selector: t.Selector,
			Format: t.Format, Types: t.Types, PolicyDigest: t.PolicyDigest,
		}
	}
	if progress.Slots != nil {
		stored.Slots = make([]targetSlot, len(progress.Slots))
	}
	for i, slot := range progress.Slots {
		encoded := targetSlot{
			Child: slot.Child, Phase: slot.Phase, Attempt: slot.Attempt, Dispatch: slot.Dispatch, Answer: slot.Answer, Operation: slot.Operation,
			Transaction: slot.Transaction, Outcome: slot.Outcome,
		}
		if !slot.NotBefore.IsZero() {
			notBefore := slot.NotBefore
			encoded.NotBefore = &notBefore
		}
		if slot.Response != ([32]byte{}) {
			encoded.Response = hex.EncodeToString(slot.Response[:])
		}
		stored.Slots[i] = encoded
	}
	return stored
}

func (stored targetProgress) decode() (repository.TargetProgress, error) {
	progress := repository.TargetProgress{FlowID: stored.FlowID, Plan: make([]repository.Target, len(stored.Plan))}
	for i, t := range stored.Plan {
		progress.Plan[i] = repository.Target{
			Issuer: t.Issuer, Configuration: t.Configuration, Kind: t.Kind, Selector: t.Selector,
			Format: t.Format, Types: t.Types, PolicyDigest: t.PolicyDigest,
		}
	}
	if stored.Slots != nil {
		progress.Slots = make([]repository.TargetSlot, len(stored.Slots))
	}
	for i, encoded := range stored.Slots {
		slot := repository.TargetSlot{
			Child: encoded.Child, Phase: encoded.Phase, Attempt: encoded.Attempt, Dispatch: encoded.Dispatch, Answer: encoded.Answer, Operation: encoded.Operation,
			Transaction: encoded.Transaction, Outcome: encoded.Outcome,
		}
		if encoded.NotBefore != nil {
			if encoded.NotBefore.IsZero() {
				return repository.TargetProgress{}, fmt.Errorf("zero next attempt")
			}
			slot.NotBefore = *encoded.NotBefore
		}
		if encoded.Response != "" {
			response, ok := digest(encoded.Response)
			if !ok || response == ([32]byte{}) {
				return repository.TargetProgress{}, fmt.Errorf("response digest")
			}
			slot.Response = response
		}
		progress.Slots[i] = slot
	}
	return progress, nil
}

func digest(value string) ([32]byte, bool) {
	var decoded [32]byte
	if !IsCanonicalHex(value, 32) {
		return decoded, false
	}
	_, err := hex.Decode(decoded[:], []byte(value))
	return decoded, err == nil
}

// canonical decodes raw strictly and requires it to be the one encoding of the value.
func canonical(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.More() {
		return fmt.Errorf("trailing data")
	}
	again, err := json.Marshal(target)
	if err != nil {
		return err
	}
	if !bytes.Equal(again, raw) {
		return fmt.Errorf("noncanonical encoding")
	}
	return nil
}

func admissionSchema(format string, args ...any) error {
	return fmt.Errorf("%w: admission image: %s", credential.ErrSchema, fmt.Sprintf(format, args...))
}
