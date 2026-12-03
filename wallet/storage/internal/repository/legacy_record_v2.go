package repository

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
)

const legacyPayloadCodec = "record-payload-json-1"

type legacyRecordPayload struct {
	Raw           []byte
	Format        string
	Verification  credential.Verification
	Status        []credential.StatusCheck
	Issuance      credential.IssuanceSnapshot
	LastPresented time.Time
	PolicyDigest  string
}

// DecodeLegacyEnvelope validates metadata independently of the payload copies.
func DecodeLegacyEnvelope(id credential.ID, raw []byte) (Envelope, error) {
	var e Envelope
	err := requiredMembers(raw, nil, "id", "record_schema", "dataset", "bound_key", "added_version", "version", "payload_codec", "payload_sha256")
	if err == nil {
		err = jsonv2.Unmarshal(raw, &e, jsonv2.RejectUnknownMembers(true))
	}
	if err == nil {
		err = storage.ValidateGrantKey(string(e.Dataset))
	}
	digest, hexErr := hex.DecodeString(e.PayloadSHA256)
	if err == nil && (e.ID != id || e.RecordSchema != 2 || e.AddedVersion == 0 || e.AddedVersion > e.Version || e.PayloadCodec != legacyPayloadCodec || hexErr != nil || len(digest) != sha256.Size || strings.ToLower(e.PayloadSHA256) != e.PayloadSHA256) {
		err = errors.Join(fmt.Errorf("invalid envelope identity, schema, versions or codec/digest"), hexErr)
	}
	if err != nil {
		return Envelope{}, fmt.Errorf("%w: record envelope: %w", credential.ErrSchema, err)
	}
	return e, nil
}

// EncodeLegacyRecord serializes the payload once and hashes those exact bytes.
func EncodeLegacyRecord(id credential.ID, record Record2) (EncodedRecord, error) {
	if err := record.Validate(); err != nil {
		return EncodedRecord{}, err
	}
	if err := ValidateRecord2(record); err != nil {
		return EncodedRecord{}, err
	}
	if id != ID(record.Raw) {
		return EncodedRecord{}, fmt.Errorf("%w: record key differs from Raw", credential.ErrSchema)
	}
	payload, err := json.Marshal(legacyRecordPayload{record.Raw, record.Format, record.Verification, record.Status, record.Issuance, record.LastPresented, record.PolicyDigest})
	if err != nil {
		return EncodedRecord{}, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(payload))
	envelope, err := json.Marshal(Envelope{id, record.Schema, record.Dataset, record.BoundKey, record.AddedVersion, record.Version, legacyPayloadCodec, digest})
	if err != nil {
		return EncodedRecord{}, err
	}
	return EncodedRecord{Envelope: envelope, Payload: payload, Digest: digest}, nil
}

// DecodeLegacyRecord refuses damaged bytes while retaining decoding and validation causes.
func DecodeLegacyRecord(id credential.ID, envelope, payload []byte) (Record2, error) {
	e, err := DecodeLegacyEnvelope(id, envelope)
	if err != nil {
		return Record2{}, err
	}
	var p legacyRecordPayload
	shapeErr := requiredMembers(payload, map[string]bool{"Raw": true, "Status": true}, "Raw", "Format", "Verification", "Status", "Issuance", "LastPresented", "PolicyDigest")
	decodeErr := json.Unmarshal(payload, &p)
	err = errors.Join(shapeErr, decodeErr)
	if fmt.Sprintf("%x", sha256.Sum256(payload)) != e.PayloadSHA256 {
		err = errors.Join(err, fmt.Errorf("payload digest differs"))
	}
	if err != nil {
		return Record2{}, fmt.Errorf("%w: record payload: %w", credential.ErrSchema, err)
	}
	record := Record2{Schema: e.RecordSchema, Dataset: e.Dataset, BoundKey: e.BoundKey, AddedVersion: e.AddedVersion, Version: e.Version, Raw: p.Raw, Format: p.Format, Verification: p.Verification, Status: p.Status, Issuance: p.Issuance, LastPresented: p.LastPresented, PolicyDigest: p.PolicyDigest}
	if id != ID(record.Raw) {
		return Record2{}, fmt.Errorf("%w: record key differs from Raw", credential.ErrSchema)
	}
	if err := errors.Join(ValidateRecord2(record), record.Validate()); err != nil {
		return Record2{}, fmt.Errorf("%w: stored record: %w", credential.ErrSchema, err)
	}
	return record, nil
}

// Record2 freezes the historical domain shape; it is never admitted to the live wallet.
type Record2 struct {
	Schema        int
	Version       uint64
	AddedVersion  uint64
	Raw           []byte
	Format        string
	Verification  credential.Verification
	Status        []credential.StatusCheck
	Dataset       credential.DatasetID
	BoundKey      string
	Issuance      credential.IssuanceSnapshot
	LastPresented time.Time
	PolicyDigest  string
}

func ValidateRecord2(r Record2) error {
	if r.Schema != 2 || r.Version == 0 || r.AddedVersion == 0 || r.AddedVersion > r.Version {
		return credential.ErrSchema
	}
	if err := storage.ValidateGrantKey(string(r.Dataset)); err != nil {
		return fmt.Errorf("%w: %w", credential.ErrSchema, err)
	}
	return nil
}

// Validate retains schema-2 encoding and normalization without the current Record validator.
func (r Record2) Validate() (resultErr error) {
	defer func() {
		if resultErr != nil {
			resultErr = errors.New("credential: invalid historical record: " + resultErr.Error())
		}
	}()
	if r.Schema != 2 {
		return credential.ErrSchema
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	var decoded Record2
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	left, err := normalizeRecord2(r)
	if err != nil {
		return err
	}
	right, err := normalizeRecord2(decoded)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(left, right) {
		return fmt.Errorf("historical record changes during storage encoding")
	}
	return nil
}

func normalizeRecord2(r Record2) (Record2, error) {
	// Copy path slices before normalizing historical JSON numbers.
	displays := [][]credential.ClaimDisplay{r.Verification.ClaimDisplay, r.Issuance.ClaimDisplay}
	normalized := make([][]credential.ClaimDisplay, len(displays))
	for i, entries := range displays {
		if entries == nil {
			continue
		}
		normalized[i] = append([]credential.ClaimDisplay{}, entries...)
		for j, d := range entries {
			if d.Path == nil {
				continue
			}
			path := append(credential.ClaimPath{}, d.Path...)
			for n, value := range path {
				switch v := value.(type) {
				case string, nil:
				case int:
					if v < 0 {
						return Record2{}, credential.ErrMalformed
					}
				case json.Number:
					index, err := v.Int64()
					if err != nil || index < 0 || index > math.MaxInt {
						return Record2{}, credential.ErrMalformed
					}
					path[n] = int(index)
				case float64:
					if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v >= float64(math.MaxInt) {
						return Record2{}, credential.ErrMalformed
					}
					path[n] = int(v)
				default:
					return Record2{}, credential.ErrMalformed
				}
			}
			normalized[i][j].Path = path
		}
	}
	r.Verification.ClaimDisplay, r.Issuance.ClaimDisplay = normalized[0], normalized[1]
	r.Verification.At, r.LastPresented = r.Verification.At.UTC(), r.LastPresented.UTC()
	if r.Status != nil {
		r.Status = append([]credential.StatusCheck{}, r.Status...)
	}
	for i := range r.Status {
		r.Status[i].CheckedAt = r.Status[i].CheckedAt.UTC()
		r.Status[i].ValidUntil = r.Status[i].ValidUntil.UTC()
		r.Status[i].RecheckAfter = r.Status[i].RecheckAfter.UTC()
	}
	return r, nil
}

// LegacyState holds every historical row and the store high-water mark.
type LegacyState = Snapshot[Record2]

func ValidateLegacyState(s LegacyState) error {
	metadata := State{Records: make(map[credential.ID]credential.Record), Grants: s.Grants, Version: s.Version, GrantKeys: s.GrantKeys, Ends: s.Ends}
	for id, r := range s.Records {
		if err := errors.Join(ValidateRecord2(r), r.Validate()); err != nil {
			return err
		}
		// Only relationship facts enter the shared snapshot validator, never a live Record.
		metadata.Records[id] = credential.Record{Raw: r.Raw, Dataset: r.Dataset, BoundKey: r.BoundKey, Version: r.Version}
	}
	return validateStateRelationships(metadata)
}
