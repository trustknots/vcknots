// Package recordcodec defines the stored byte formats for credential records.
package recordcodec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

const (
	payloadCodec   = "record-payload-json"
	payloadVersion = "1.0.0"
)

// Envelope holds the sole metadata authority for a stored record.
type Envelope struct {
	ID            credential.ID        `json:"id"`
	RecordSchema  string               `json:"record_version"`
	FormatVersion string               `json:"version"`
	Dataset       credential.DatasetID `json:"dataset"`
	BoundKey      string               `json:"bound_key"`
	AddedVersion  uint64               `json:"added_version"`
	Version       uint64               `json:"revision"`
	PayloadCodec  string               `json:"payload_codec"`
	PayloadSHA256 string               `json:"payload_sha256"`
}

// EncodedRecord contains an envelope and the exact bytes for both payload copies.
type EncodedRecord struct {
	Envelope, Payload []byte
	Digest            string
}

type recordPayload struct {
	Raw           []byte
	Format        string
	Verification  credential.Verification
	Status        []credential.StatusCheck
	Issuance      credential.IssuanceSnapshot
	LastPresented time.Time
	PolicyDigest  string
	HolderPublic  json.RawMessage
}

func requiredMembers(raw []byte, nullable map[string]bool, names ...string) error {
	var fields map[string]jsontext.Value
	if err := jsonv2.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if len(fields) != len(names) {
		return fmt.Errorf("incorrect stored member count")
	}
	for _, name := range names {
		value, ok := fields[name]
		if !ok || !nullable[name] && strings.TrimSpace(string(value)) == "null" {
			return fmt.Errorf("stored row requires %s", name)
		}
	}
	return nil
}

// ValidateMetadata refuses a stored record from another schema or without its store-assigned versions.
func ValidateMetadata(record credential.Record) error {
	if record.Schema != credential.RecordSchema || record.Version == 0 || record.AddedVersion == 0 || record.AddedVersion > record.Version {
		return fmt.Errorf("%w: record schema %q, version %d, added version %d", credential.ErrSchema, record.Schema, record.Version, record.AddedVersion)
	}
	if err := storage.ValidateID(string(record.Dataset)); err != nil {
		return fmt.Errorf("%w: record dataset: %w", credential.ErrSchema, err)
	}
	return nil
}

// DecodeEnvelope validates metadata independently of the payload copies.
func DecodeEnvelope(id credential.ID, raw []byte) (Envelope, error) {
	return decodeEnvelope(id, raw, credential.RecordSchema, payloadCodec)
}

func decodeEnvelope(id credential.ID, raw []byte, schema string, codec string) (Envelope, error) {
	var e Envelope
	err := requiredMembers(raw, nil, "id", "record_version", "version", "dataset", "bound_key", "added_version", "revision", "payload_codec", "payload_sha256")
	if err == nil {
		err = jsonv2.Unmarshal(raw, &e, jsonv2.RejectUnknownMembers(true))
	}
	if err == nil {
		err = storage.ValidateID(string(e.Dataset))
	}
	digest, hexErr := hex.DecodeString(e.PayloadSHA256)
	if err == nil && (e.ID != id || e.RecordSchema != schema || e.FormatVersion != payloadVersion || e.AddedVersion == 0 || e.AddedVersion > e.Version || e.PayloadCodec != codec || hexErr != nil || len(digest) != sha256.Size || strings.ToLower(e.PayloadSHA256) != e.PayloadSHA256) {
		err = errors.Join(fmt.Errorf("invalid envelope identity, schema, versions or codec/digest"), hexErr)
	}
	if err != nil {
		return Envelope{}, fmt.Errorf("%w: record envelope: %w", credential.ErrSchema, err)
	}
	return e, nil
}

// EncodeRecord serializes the payload once and hashes those exact bytes.
func EncodeRecord(id credential.ID, record credential.Record) (EncodedRecord, error) {
	if err := record.Validate(); err != nil {
		return EncodedRecord{}, err
	}
	if err := ValidateMetadata(record); err != nil {
		return EncodedRecord{}, err
	}
	if id != credential.IDFromRaw(record.Raw) {
		return EncodedRecord{}, fmt.Errorf("%w: record key differs from Raw", credential.ErrSchema)
	}
	public, err := MarshalHolderPublic(record.HolderPublic)
	if err != nil {
		return EncodedRecord{}, err
	}
	payload, err := json.Marshal(recordPayload{record.Raw, record.Format, record.Verification, record.StatusChecks, record.Issuance, record.LastPresentationPreparedAt, record.PolicyDigest, public})
	if err != nil {
		return EncodedRecord{}, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(payload))
	envelope, err := json.Marshal(Envelope{id, record.Schema, payloadVersion, record.Dataset, record.BoundKey, record.AddedVersion, record.Version, payloadCodec, digest})
	if err != nil {
		return EncodedRecord{}, err
	}
	return EncodedRecord{Envelope: envelope, Payload: payload, Digest: digest}, nil
}

// DecodeRecord refuses damaged bytes while retaining decoding and validation causes.
func DecodeRecord(id credential.ID, envelope, payload []byte) (credential.Record, error) {
	e, err := DecodeEnvelope(id, envelope)
	if err != nil {
		return credential.Record{}, err
	}
	return decodePayload(e, payload)
}

func decodePayload(e Envelope, payload []byte) (credential.Record, error) {
	var p recordPayload
	shapeErr := requiredMembers(payload, map[string]bool{"Raw": true, "Status": true, "HolderPublic": true}, "Raw", "Format", "Verification", "Status", "Issuance", "LastPresented", "PolicyDigest", "HolderPublic")
	decodeErr := json.Unmarshal(payload, &p)
	err := errors.Join(shapeErr, decodeErr)
	if fmt.Sprintf("%x", sha256.Sum256(payload)) != e.PayloadSHA256 {
		err = errors.Join(err, fmt.Errorf("payload digest differs"))
	}
	if err != nil {
		return credential.Record{}, fmt.Errorf("%w: record payload: %w", credential.ErrSchema, err)
	}
	record := credential.Record{Schema: e.RecordSchema, Dataset: e.Dataset, BoundKey: e.BoundKey, AddedVersion: e.AddedVersion, Version: e.Version, Raw: p.Raw, Format: p.Format, Verification: p.Verification, StatusChecks: p.Status, Issuance: p.Issuance, LastPresentationPreparedAt: p.LastPresented, PolicyDigest: p.PolicyDigest}
	if !bytes.Equal(bytes.TrimSpace(p.HolderPublic), []byte("null")) {
		var wrapper map[string]json.RawMessage
		if !jsontext.Value(p.HolderPublic).IsValid() {
			return credential.Record{}, fmt.Errorf("%w: invalid holder public JSON", credential.ErrSchema)
		}
		if err := json.Unmarshal(p.HolderPublic, &wrapper); err != nil || len(wrapper) != 1 || wrapper["JWK"] == nil {
			return credential.Record{}, fmt.Errorf("%w: invalid holder public wrapper", credential.ErrSchema)
		}
	}
	if err := json.Unmarshal(p.HolderPublic, &record.HolderPublic); err != nil {
		return credential.Record{}, fmt.Errorf("%w: holder public: %w", credential.ErrSchema, err)
	}
	if e.ID != credential.IDFromRaw(record.Raw) {
		return credential.Record{}, fmt.Errorf("%w: record key differs from Raw", credential.ErrSchema)
	}
	if err := errors.Join(ValidateMetadata(record), record.Validate()); err != nil {
		return credential.Record{}, fmt.Errorf("%w: stored record: %w", credential.ErrSchema, err)
	}
	return record, nil
}

// ReadReplicas validates current metadata before fetching and decoding its payload copies.
// It reports a copy mismatch only after the envelope passes validation.
func ReadReplicas(id credential.ID, raw []byte, copies func(digest string) (a, b []byte)) (Envelope, credential.Record, bool, error) {
	e, err := DecodeEnvelope(id, raw)
	if err != nil {
		return Envelope{}, credential.Record{}, false, err
	}
	a, b := copies(e.PayloadSHA256)
	record, errA := decodePayload(e, a)
	differ := !bytes.Equal(a, b)
	if !differ && errA == nil {
		return e, record, false, nil
	}
	_, errB := decodePayload(e, b)
	return e, record, differ, errors.Join(errA, errB)
}

// MarshalHolderPublic encodes the canonical holder JWK stored in the record payload.
func MarshalHolderPublic(public *key.PublicKey) ([]byte, error) {
	public, err := credential.NormalizeHolderPublic(public)
	if err != nil {
		return nil, err
	}
	return json.Marshal(public)
}
