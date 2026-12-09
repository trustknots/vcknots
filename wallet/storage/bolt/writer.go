//go:build !wasip1

package bolt

import (
	"encoding/binary"
	"math"

	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"go.etcd.io/bbolt"
)

type writerIdentity struct {
	namespace  string
	generation uint64
}

func writerPhase(tx *bbolt.Tx) string {
	return string(tx.Bucket([]byte(boltimage.MetadataBucket)).Get([]byte(boltimage.WriterPhaseKey)))
}

// storedWriter requires a validated admitting format.
func storedWriter(tx *bbolt.Tx) writerIdentity {
	metadata := tx.Bucket([]byte(boltimage.MetadataBucket))
	return writerIdentity{
		namespace:  string(metadata.Get([]byte(boltimage.NamespaceKey))),
		generation: binary.BigEndian.Uint64(metadata.Get([]byte(boltimage.AdmissionGenerationKey))),
	}
}

func checkWriter(tx *bbolt.Tx, captured writerIdentity) error {
	phase := writerPhase(tx)
	if phase == "" && captured == (writerIdentity{}) {
		return nil
	}
	if phase != "active" || captured.namespace == "" || storedWriter(tx) != captured {
		return storage.ErrStaleWriter
	}
	return nil
}

func sealNext(tx *bbolt.Tx, previous writerIdentity) error {
	if previous.generation == math.MaxUint64 {
		return storage.ErrStaleWriter
	}
	metadata := tx.Bucket([]byte(boltimage.MetadataBucket))
	if err := metadata.Put([]byte(boltimage.AdmissionGenerationKey), binary.BigEndian.AppendUint64(nil, previous.generation+1)); err != nil {
		return err
	}
	return metadata.Put([]byte(boltimage.WriterPhaseKey), []byte("sealed"))
}
