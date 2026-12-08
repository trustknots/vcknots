//go:build !wasip1

package boltimage

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

// DatasetIndexBucket projects each Dataset to its credential IDs and the
// grant naming it. Records and grants stay authoritative; the bucket is
// derived from them and written in their transaction.
//
// It stays flat. A key is a tag byte and the SHA-256 of the Dataset: a
// Dataset may be as long as bbolt's largest key, and a fixed-size digest is
// never a prefix of another:
//   - member: 'm' | digest | credential ID, value {1}, one per Record;
//   - header: 'd' | digest, value count (8 bytes BE) | grant length (4 bytes
//     BE) | grant | Dataset, present exactly when the Dataset has a Record.
//     Readers compare the Dataset, so a digest names no other Dataset.
const DatasetIndexBucket = "dataset_index"

const (
	memberTag = 'm'
	headerTag = 'd'
)

var memberValue = []byte{1}

// DatasetHeader is a Dataset's member count and the grant naming it, or "".
type DatasetHeader struct {
	Dataset credential.DatasetID
	Count   uint64
	Grant   string
}

func datasetKey(tag byte, dataset credential.DatasetID) []byte {
	digest := sha256.Sum256([]byte(dataset))
	return append([]byte{tag}, digest[:]...)
}

// MemberPrefix is the key prefix of every member row of dataset.
func MemberPrefix(dataset credential.DatasetID) []byte { return datasetKey(memberTag, dataset) }

// HeaderKey is the key of dataset's header row.
func HeaderKey(dataset credential.DatasetID) []byte { return datasetKey(headerTag, dataset) }

func memberKey(dataset credential.DatasetID, id credential.ID) []byte {
	return append(MemberPrefix(dataset), id...)
}

// MemberID decodes the credential ID of a member row under prefix.
func MemberID(prefix, key, value []byte) (credential.ID, error) {
	if !bytes.HasPrefix(key, prefix) || len(key) == len(prefix) || !bytes.Equal(value, memberValue) {
		return "", fmt.Errorf("%w: bolt: dataset index member row", credential.ErrSchema)
	}
	return credential.ID(key[len(prefix):]), nil
}

func encodeHeader(h DatasetHeader) []byte {
	raw := binary.BigEndian.AppendUint64(nil, h.Count)
	raw = binary.BigEndian.AppendUint32(raw, uint32(len(h.Grant)))
	return append(append(raw, h.Grant...), h.Dataset...)
}

// DecodeHeader decodes the header row of dataset; a header names at least
// one member and repeats its Dataset.
func DecodeHeader(dataset credential.DatasetID, raw []byte) (DatasetHeader, error) {
	invalid := fmt.Errorf("%w: bolt: dataset index header", credential.ErrSchema)
	if len(raw) < 12 || binary.BigEndian.Uint64(raw) == 0 {
		return DatasetHeader{}, invalid
	}
	n := binary.BigEndian.Uint32(raw[8:])
	if uint64(len(raw)-12) < uint64(n) {
		return DatasetHeader{}, invalid
	}
	h := DatasetHeader{Count: binary.BigEndian.Uint64(raw), Grant: string(raw[12 : 12+n]), Dataset: credential.DatasetID(raw[12+n:])}
	if h.Dataset != dataset {
		return DatasetHeader{}, invalid
	}
	if h.Grant != "" {
		if err := storage.ValidateID(h.Grant); err != nil {
			return DatasetHeader{}, fmt.Errorf("%w: bolt: dataset index grant: %w", credential.ErrSchema, err)
		}
	}
	return h, nil
}

// projectDatasets derives every index row from canonical state.
func projectDatasets(s repository.State) map[string][]byte {
	headers := make(map[credential.DatasetID]DatasetHeader)
	rows := make(map[string][]byte, 2*len(s.Records))
	for id, record := range s.Records {
		rows[string(memberKey(record.Dataset, id))] = memberValue
		h := headers[record.Dataset]
		h.Count++
		headers[record.Dataset] = h
	}
	for id, grant := range s.Grants {
		for _, dataset := range grant.Datasets {
			h := headers[dataset]
			h.Grant = id
			headers[dataset] = h
		}
	}
	for dataset, h := range headers {
		h.Dataset = dataset
		rows[string(HeaderKey(dataset))] = encodeHeader(h)
	}
	return rows
}

// WriteDatasetIndex fills an empty index bucket from s.
func WriteDatasetIndex(tx *bbolt.Tx, s repository.State) error {
	bucket := tx.Bucket([]byte(DatasetIndexBucket))
	rows := projectDatasets(s)
	for _, key := range slices.Sorted(maps.Keys(rows)) {
		if err := bucket.Put([]byte(key), rows[key]); err != nil {
			return err
		}
	}
	return nil
}

// ValidateDatasetIndex requires the index to equal the projection of s,
// the validated canonical state of the same transaction.
func ValidateDatasetIndex(tx *bbolt.Tx, s repository.State) error {
	want := projectDatasets(s)
	seen := 0
	err := tx.Bucket([]byte(DatasetIndexBucket)).ForEach(func(key, value []byte) error {
		expected, ok := want[string(key)]
		if !ok || !bytes.Equal(value, expected) {
			return fmt.Errorf("%w: bolt: dataset index differs from records and grants", credential.ErrSchema)
		}
		seen++
		return nil
	})
	if err == nil && seen != len(want) {
		err = fmt.Errorf("%w: bolt: dataset index misses rows", credential.ErrSchema)
	}
	return err
}

// IndexChange collects what one apply changes in the index: member rows to
// remove and add, and the grants it writes, which decide new owners.
type IndexChange struct {
	Removed, Added map[credential.ID]credential.DatasetID
	Grants         map[string]*storage.Grant
	touched        map[credential.DatasetID]bool
}

// Touch marks a Dataset whose header must be recomputed.
func (c *IndexChange) Touch(datasets ...credential.DatasetID) {
	if c.touched == nil {
		c.touched = make(map[credential.DatasetID]bool)
	}
	for _, d := range datasets {
		c.touched[d] = true
	}
}

// ApplyDatasetIndex writes c after the canonical rows of the same
// transaction. A header keeps its grant unless c writes that grant; a grant c
// writes owns each Dataset its new value names.
func ApplyDatasetIndex(tx *bbolt.Tx, c IndexChange) error {
	bucket := tx.Bucket([]byte(DatasetIndexBucket))
	for id, dataset := range c.Removed {
		if err := bucket.Delete(memberKey(dataset, id)); err != nil {
			return err
		}
	}
	for id, dataset := range c.Added {
		if err := bucket.Put(memberKey(dataset, id), memberValue); err != nil {
			return err
		}
	}
	for dataset := range c.touched {
		h := DatasetHeader{Dataset: dataset}
		if raw := bucket.Get(HeaderKey(dataset)); raw != nil {
			previous, err := DecodeHeader(dataset, raw)
			if err != nil {
				return err
			}
			if _, rewritten := c.Grants[previous.Grant]; !rewritten {
				h.Grant = previous.Grant
			}
		}
		for id, grant := range c.Grants {
			if grant != nil && slices.Contains(grant.Datasets, dataset) {
				h.Grant = id
			}
		}
		prefix := MemberPrefix(dataset)
		cursor := bucket.Cursor()
		for k, _ := cursor.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = cursor.Next() {
			h.Count++
		}
		var err error
		if h.Count == 0 {
			err = bucket.Delete(HeaderKey(dataset))
		} else {
			err = bucket.Put(HeaderKey(dataset), encodeHeader(h))
		}
		if err != nil {
			return err
		}
	}
	return nil
}
