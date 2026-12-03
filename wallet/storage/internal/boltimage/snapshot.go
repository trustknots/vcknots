//go:build !wasip1

package boltimage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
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
	return snapshot, nil
}

func LoadLegacyState(tx *bbolt.Tx, decode func(*bbolt.Tx, credential.ID) (repository.Record2, error)) (repository.LegacyState, error) {
	s, err := LoadSnapshot(tx, decode)
	if err == nil {
		err = repository.ValidateLegacyState(s)
	}
	return s, err
}

func HistoricalRecord(tx *bbolt.Tx, id credential.ID) (repository.Record2, error) {
	raw := tx.Bucket([]byte(RecordsBucket)).Get([]byte(id))
	e, err := repository.DecodeLegacyEnvelope(id, raw)
	if err != nil {
		return repository.Record2{}, err
	}
	a := tx.Bucket([]byte(PayloadABucket)).Get([]byte(e.PayloadSHA256))
	b := tx.Bucket([]byte(PayloadBBucket)).Get([]byte(e.PayloadSHA256))
	stored, errA := repository.DecodeLegacyRecord(id, raw, a)
	_, errB := repository.DecodeLegacyRecord(id, raw, b)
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
	if diagnosis.Schema != "5" {
		return repository.LegacyState{}, credential.ErrSchema
	}
	return LoadLegacyState(tx, HistoricalRecord)
}
