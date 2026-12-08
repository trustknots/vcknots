package recordcodec_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
)

func TestFrozenRecord2Codec(t *testing.T) {
	r := recordcodec.Record2{Schema: 2, Raw: []byte{0, 255}, Dataset: "historical", BoundKey: "old-handle", Version: 80, AddedVersion: 19, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}, ClaimDisplay: []credential.ClaimDisplay{{Path: credential.ClaimPath{"name", json.Number("1")}}}, At: time.Unix(10, 0).UTC()}}
	encoded, err := recordcodec.EncodeLegacyRecord(credential.IDFromRaw(r.Raw), r)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded.Payload, []byte("HolderPublic")) || !bytes.Contains(encoded.Envelope, []byte(`"record_schema":2`)) || !bytes.Contains(encoded.Envelope, []byte("record-payload-json-1")) {
		t.Fatal("historical codec adopted current shape")
	}
	restored, err := recordcodec.DecodeLegacyRecord(credential.IDFromRaw(r.Raw), encoded.Envelope, encoded.Payload)
	if err != nil {
		t.Fatal(err)
	}
	left, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	right, err := json.Marshal(restored)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(left, right) {
		t.Fatal("historical facts changed")
	}
	if _, err := recordcodec.DecodeRecord(credential.IDFromRaw(r.Raw), encoded.Envelope, encoded.Payload); !errors.Is(err, credential.ErrSchema) {
		t.Fatal("current codec admitted legacy identity", err)
	}
	old := repository.LegacyState{Records: map[credential.ID]recordcodec.Record2{credential.IDFromRaw(r.Raw): r}, Version: 900}
	if err := repository.ValidateLegacyState(old); err != nil {
		t.Fatal(err)
	}
	old.Records[credential.IDFromRaw(r.Raw)] = restored
	if err := repository.ValidateLegacyState(old); err != nil {
		t.Fatal(err)
	}
	// Current validator remains strict even though historical diagnosis succeeds.
	if err := (credential.Record{Schema: 2}).Validate(); err == nil {
		t.Fatal("current validator accepts Record2")
	}
	if !reflect.DeepEqual(r.Raw, restored.Raw) {
		t.Fatal("historical raw changed")
	}
}
