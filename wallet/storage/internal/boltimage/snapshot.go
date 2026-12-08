//go:build !wasip1

package boltimage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

func GrantByID(tx *bbolt.Tx, id string) (storage.Grant, bool, error) {
	raw := tx.Bucket([]byte(GrantsBucket)).Get([]byte(id))
	if raw == nil {
		if tx.Bucket([]byte(GrantsBucket)).Bucket([]byte(id)) != nil {
			return storage.Grant{}, false, credential.ErrSchema
		}
		return storage.Grant{}, false, nil
	}
	var grant storage.Grant
	if err := json.Unmarshal(raw, &grant); err != nil {
		return storage.Grant{}, false, fmt.Errorf("%w: bolt: decode grant: %w", credential.ErrSchema, err)
	}
	if err := repository.ValidateGrant(grant); err != nil {
		return storage.Grant{}, false, err
	}
	if grant.ClientInstanceKeyID != "" {
		metadata := tx.Bucket([]byte(MetadataBucket))
		if metadata == nil || !bytes.Equal(metadata.Get([]byte(ClientInstanceKeysKey)), []byte{1}) {
			return storage.Grant{}, false, fmt.Errorf("%w: client instance key requires format marker", credential.ErrSchema)
		}
	}
	if grant.ID != id {
		return storage.Grant{}, false, fmt.Errorf("%w: grant key differs", credential.ErrSchema)
	}
	return grant, true, nil
}

func LoadSnapshot[R any](tx *bbolt.Tx, decode func(*bbolt.Tx, credential.ID) (R, error)) (repository.Snapshot[R], error) {
	snapshot := repository.Snapshot[R]{Records: make(map[credential.ID]R), Grants: make(map[string]storage.Grant), GrantKeys: make(map[string]bool), Ends: make(map[issuance.ID]storage.IssuanceEnd), Version: tx.Bucket([]byte(MetadataBucket)).Sequence()}
	err := tx.Bucket([]byte(RecordsBucket)).ForEach(func(id, _ []byte) error {
		record, err := decode(tx, credential.ID(id))
		if err != nil {
			return err
		}
		snapshot.Records[credential.ID(id)] = record
		return nil
	})
	if err != nil {
		return repository.Snapshot[R]{}, err
	}
	err = tx.Bucket([]byte(GrantsBucket)).ForEach(func(dataset, _ []byte) error {
		grant, _, err := GrantByID(tx, string(dataset))
		if err != nil {
			return err
		}
		snapshot.Grants[string(dataset)] = grant
		return nil
	})
	if err != nil {
		return repository.Snapshot[R]{}, err
	}
	err = tx.Bucket([]byte(GrantKeysBucket)).ForEach(func(id, raw []byte) error {
		if !bytes.Equal(raw, []byte{1}) {
			return credential.ErrSchema
		}
		snapshot.GrantKeys[string(id)] = true
		return nil
	})
	if err != nil {
		return repository.Snapshot[R]{}, err
	}
	if ends := tx.Bucket([]byte(EndsBucket)); ends != nil {
		err = ends.ForEach(func(id, raw []byte) error {
			end, err := repository.UnmarshalEnd(issuance.ID(id), raw)
			if err != nil {
				return err
			}
			snapshot.Ends[issuance.ID(id)] = end
			return nil
		})
	}
	if err != nil {
		return repository.Snapshot[R]{}, err
	}
	if allocations := tx.Bucket([]byte(KeyAllocationsBucket)); allocations != nil {
		snapshot.Allocations = make(map[key.AllocationID]storage.KeyAllocation)
		err = allocations.ForEach(func(id, raw []byte) error {
			a, err := repository.UnmarshalAllocation(key.AllocationID(id), raw)
			if err != nil {
				return err
			}
			snapshot.Allocations[key.AllocationID(id)] = a
			return nil
		})
	}
	if err != nil {
		return repository.Snapshot[R]{}, err
	}
	if snapshot.Members, err = loadMembers(tx); err != nil {
		return repository.Snapshot[R]{}, err
	}
	return snapshot, nil
}

// loadMembers decodes the optional member buckets; ValidateSchema has
// checked that both exist exactly when the marker does.
func loadMembers(tx *bbolt.Tx) (repository.Members, error) {
	retirements, histories := tx.Bucket([]byte(KeyMemberRetirementsBucket)), tx.Bucket([]byte(KeyMemberHistoriesBucket))
	if retirements == nil || histories == nil {
		if retirements != histories {
			return repository.Members{}, fmt.Errorf("%w: key member buckets disagree", credential.ErrSchema)
		}
		return repository.Members{}, nil
	}
	members := repository.Members{Retirements: make(map[string]repository.MemberRetirement), Histories: make(map[key.AllocationID]bool)}
	err := retirements.ForEach(func(id, raw []byte) error {
		fact, err := repository.UnmarshalMemberRetirement(string(id), raw)
		if err != nil {
			return err
		}
		members.Retirements[string(id)] = fact
		return nil
	})
	if err != nil {
		return repository.Members{}, err
	}
	err = histories.ForEach(func(id, raw []byte) error {
		if err := repository.ValidateMemberHistory(key.AllocationID(id), raw); err != nil {
			return err
		}
		members.Histories[key.AllocationID(id)] = true
		return nil
	})
	return members, err
}

func loadLegacyState(tx *bbolt.Tx, decode func(*bbolt.Tx, credential.ID) (recordcodec.Record2, error)) (repository.LegacyState, error) {
	s, err := LoadSnapshot(tx, decode)
	if err == nil {
		err = repository.ValidateLegacyState(s)
	}
	return s, err
}

// InlineLegacyState loads a schema-3 or schema-4 image whose records are stored inline.
func InlineLegacyState(tx *bbolt.Tx) (repository.LegacyState, error) {
	return loadLegacyState(tx, inlineLegacyRecord)
}

func inlineLegacyRecord(tx *bbolt.Tx, id credential.ID) (recordcodec.Record2, error) {
	var stored recordcodec.Record2
	raw := tx.Bucket([]byte(RecordsBucket)).Get([]byte(id))
	if err := json.Unmarshal(raw, &stored); err != nil {
		return recordcodec.Record2{}, fmt.Errorf("%w: legacy record: %w", credential.ErrSchema, err)
	}
	if err := errors.Join(recordcodec.ValidateLegacyMetadata(stored), stored.Validate()); err != nil {
		return recordcodec.Record2{}, fmt.Errorf("%w: legacy record: %w", credential.ErrSchema, err)
	}
	if credential.IDFromRaw(stored.Raw) != id {
		return recordcodec.Record2{}, fmt.Errorf("%w: legacy record key differs", credential.ErrSchema)
	}
	return stored, nil
}

func HistoricalRecord(tx *bbolt.Tx, id credential.ID) (recordcodec.Record2, error) {
	raw := tx.Bucket([]byte(RecordsBucket)).Get([]byte(id))
	e, err := recordcodec.DecodeLegacyEnvelope(id, raw)
	if err != nil {
		return recordcodec.Record2{}, err
	}
	a := tx.Bucket([]byte(PayloadABucket)).Get([]byte(e.PayloadSHA256))
	b := tx.Bucket([]byte(PayloadBBucket)).Get([]byte(e.PayloadSHA256))
	stored, errA := recordcodec.DecodeLegacyRecord(id, raw, a)
	_, errB := recordcodec.DecodeLegacyRecord(id, raw, b)
	err = errors.Join(errA, errB)
	if !bytes.Equal(a, b) || e.Version > tx.Bucket([]byte(MetadataBucket)).Sequence() {
		err = errors.Join(err, credential.ErrSchema)
	}
	return stored, err
}

func HistoricalState(tx *bbolt.Tx) (repository.LegacyState, error) {
	diagnosis, err := Diagnose(tx)
	if err != nil {
		return repository.LegacyState{}, err
	}
	if diagnosis.Schema != SchemaV5 {
		return repository.LegacyState{}, credential.ErrSchema
	}
	return loadLegacyState(tx, HistoricalRecord)
}
