package mem

import (
	"errors"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"github.com/trustknots/vcknots/wallet/credential"
)

func FuzzStoredRecord(f *testing.F) {
	sample := credential.Record{Schema: credential.RecordSchema, Raw: []byte("credential"), Dataset: "dataset", Version: 1, AddedVersion: 1, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
	id := repository.ID(sample.Raw)
	encoded, err := recordcodec.EncodeRecord(id, sample)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(encoded.Envelope, encoded.Payload)
	f.Add([]byte("null"), []byte("{"))
	f.Fuzz(func(t *testing.T, envelope, payload []byte) {
		r := &Repository{records: map[credential.ID][]byte{id: envelope}, payloadA: map[string][]byte{encoded.Digest: payload}, payloadB: map[string][]byte{encoded.Digest: payload}, version: 1}
		stored, err := r.Get(t.Context(), id)
		if err != nil {
			if !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("unclassified stored record: %v", err)
			}
			return
		}
		again, err := recordcodec.EncodeRecord(id, stored)
		if err != nil {
			t.Fatal(err)
		}
		r.records[id], r.payloadA, r.payloadB = again.Envelope, map[string][]byte{again.Digest: again.Payload}, map[string][]byte{again.Digest: again.Payload}
		restored, err := r.Get(t.Context(), id)
		if err != nil || !reflect.DeepEqual(stored, restored) {
			t.Fatalf("round trip differs: %v", err)
		}
	})
}
