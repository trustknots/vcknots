//go:build !wasip1

package boltimage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

// image writes an empty image of version, then applies extra in the same transaction.
func image(t *testing.T, version string, extra func(*bbolt.Tx) error) *bbolt.DB {
	t.Helper()
	db, err := bbolt.Open(filepath.Join(t.TempDir(), "image.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := db.Update(func(tx *bbolt.Tx) error {
		for _, name := range SchemaBuckets(version) {
			if _, err := tx.CreateBucket([]byte(name)); err != nil {
				return err
			}
		}
		if err := PutVersionMetadata(tx, version); err != nil {
			return err
		}
		if version == SuccessorSchema {
			if err := InitializeAdmission(tx); err != nil {
				return err
			}
		}
		if extra != nil {
			return extra(tx)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return db
}

func validate(db *bbolt.DB, version string) error {
	return db.View(func(tx *bbolt.Tx) error { return ValidateFormat(tx, version) })
}

// Schemas 5 and 6 keep their bucket sets, and each image validates only as
// its own version, so recovery and conversion read exactly what they did.
func TestHistoricalFormatsStayDistinct(t *testing.T) {
	historical := []string{MetadataBucket, RecordsBucket, GrantsBucket, GrantKeysBucket, EndsBucket, PayloadABucket, PayloadBBucket, ReceiptsBucket}
	for _, version := range []string{SchemaV5, SchemaV6} {
		if got := SchemaBuckets(version); !slices.Equal(got, historical) {
			t.Fatalf("schema %s buckets = %v", version, got)
		}
	}
	if got := SchemaBuckets(SuccessorSchema); !slices.Equal(got, append(slices.Clone(historical), AdmissionBuckets...)) {
		t.Fatalf("successor buckets = %v", got)
	}
	if SchemaVersion != SchemaV6 {
		t.Fatalf("ordinary Open selects schema %s", SchemaVersion)
	}
	for _, written := range []string{SchemaV5, SchemaV6, SuccessorSchema} {
		db := image(t, written, nil)
		for _, read := range []string{SchemaV5, SchemaV6, SuccessorSchema} {
			if err := validate(db, read); (err == nil) != (read == written) {
				t.Fatalf("image %s validated as %s: %v", written, read, err)
			}
		}
	}
}

// Admission buckets and metadata belong to the successor alone, and the
// successor requires its writer generation.
func TestAdmissionStateOnlyInSuccessor(t *testing.T) {
	for name, extra := range map[string]func(*bbolt.Tx) error{
		"admission bucket": func(tx *bbolt.Tx) error { _, err := tx.CreateBucket([]byte(AdmissionsBucket)); return err },
		"generation key": func(tx *bbolt.Tx) error {
			return tx.Bucket([]byte(MetadataBucket)).Put([]byte(AdmissionGenerationKey), make([]byte, 8))
		},
	} {
		if err := validate(image(t, SchemaV6, extra), SchemaV6); !errors.Is(err, credential.ErrSchema) {
			t.Fatalf("schema 6 with %s = %v", name, err)
		}
	}
	missing := image(t, SuccessorSchema, func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(MetadataBucket)).Delete([]byte(AdmissionGenerationKey))
	})
	if err := validate(missing, SuccessorSchema); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("successor without generation = %v", err)
	}
	if err := missing.View(func(tx *bbolt.Tx) error { _, err := Diagnose(tx); return err }); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("diagnosis of a successor image = %v", err)
	}
}

// Every admission row reads back exactly as written, and any other spelling
// of a row is refused.
func TestAdmissionRowsRoundTrip(t *testing.T) {
	epoch := time.Date(2026, 12, 1, 0, 0, 0, 1, time.UTC)
	var namespace string
	var request [sha256.Size]byte
	request[0] = 1
	db := image(t, SuccessorSchema, func(tx *bbolt.Tx) error {
		namespace = string(tx.Bucket([]byte(MetadataBucket)).Get([]byte(NamespaceKey)))
		return nil
	})
	refresh := storage.Admission{
		Ref: issuance.AdmissionRef{Namespace: namespace, ID: "a/2"}, Origin: epoch, Deadline: epoch.Add(time.Hour), Kind: storage.AdmissionRefresh,
		GrantID: "g", GrantVersion: 3, GrantDatasets: []credential.DatasetID{"d1", "d2"}, Dataset: "d1", Generation: 4,
	}
	initial := storage.Admission{Ref: issuance.AdmissionRef{Namespace: namespace, ID: "a/1"}, Origin: epoch, Deadline: epoch.Add(time.Hour), Kind: storage.AdmissionInitial, GrantID: namespace + "/g/1"}
	change := repository.AdmissionChange{
		Admissions: map[string]*repository.AdmissionRow{
			"a/1": {Admission: initial, Status: storage.AdmissionActive, RecoveryPending: true, Adds: map[issuance.ID]storage.AddReceipt{}},
			"a/2": {
				Admission: refresh, Status: storage.AdmissionExpired, Refresh: &storage.RefreshReceipt{Request: request, Version: 5},
				Adds: map[issuance.ID]storage.AddReceipt{"c": {Request: request, Issuance: "c", Dataset: "d1", Credentials: []credential.ID{"x", "y"}, GrantID: "g", GrantVersion: 5}},
			},
		},
		Creations:    map[string]*repository.CreationMemo{"r": {Request: storage.CreationRequest{Namespace: namespace, RetryID: "r", NotAfter: epoch.Add(time.Minute), Kind: storage.AdmissionRefresh, Dataset: "d1"}, Admission: "a/2"}},
		Reservations: map[string]*repository.Reservation{initial.GrantID: {Admission: "a/1", Version: 2}},
		Allocator:    2,
		HighTime:     epoch.Add(time.Hour),
	}
	var empty repository.AdmissionState
	if err := db.Update(func(tx *bbolt.Tx) error {
		var err error
		if empty, err = LoadAdmission(tx); err != nil {
			return err
		}
		return PutAdmission(tx, empty, change)
	}); err != nil {
		t.Fatal(err)
	}
	var loaded repository.AdmissionState
	if err := db.View(func(tx *bbolt.Tx) error { var err error; loaded, err = LoadAdmission(tx); return err }); err != nil {
		t.Fatal(err)
	}
	want := repository.AdmissionState{
		Namespace: namespace, Allocator: 2, HighTime: change.HighTime,
		Admissions:   map[string]repository.AdmissionRow{"a/1": *change.Admissions["a/1"], "a/2": *change.Admissions["a/2"]},
		Creations:    map[string]repository.CreationMemo{"r": *change.Creations["r"]},
		Reservations: map[string]repository.Reservation{initial.GrantID: *change.Reservations[initial.GrantID]},
	}
	if !reflect.DeepEqual(loaded, want) {
		t.Fatalf("loaded %+v\nwant %+v", loaded, want)
	}
	if err := db.Update(func(tx *bbolt.Tx) error {
		if err := PutAdmission(tx, loaded, repository.AdmissionChange{Allocator: 1}); !errors.Is(err, credential.ErrSchema) {
			t.Errorf("allocator moved back: %v", err)
		}
		if err := PutAdmission(tx, loaded, repository.AdmissionChange{HighTime: epoch}); !errors.Is(err, credential.ErrSchema) {
			t.Errorf("high time moved back: %v", err)
		}
		return errors.New("roll back")
	}); err == nil {
		t.Fatal("rollback did not happen")
	}
	for name, respell := range map[string]func([]byte) []byte{
		"unknown field":  func(raw []byte) []byte { return append(bytes.TrimSuffix(raw, []byte("}")), []byte(`,"extra":1}`)...) },
		"whitespace":     func(raw []byte) []byte { return append(raw, ' ') },
		"empty receipts": func(raw []byte) []byte { return bytes.Replace(raw, []byte(`"adds":null`), []byte(`"adds":{}`), 1) },
		"short digest":   func(raw []byte) []byte { return bytes.Replace(raw, []byte(`"request":"01`), []byte(`"request":"1`), 1) },
	} {
		id := "a/2"
		if name == "empty receipts" {
			id = "a/1"
		}
		err := db.Update(func(tx *bbolt.Tx) error {
			bucket := tx.Bucket([]byte(AdmissionsBucket))
			raw := bucket.Get([]byte(id))
			changed := respell(bytes.Clone(raw))
			if bytes.Equal(changed, raw) {
				t.Fatalf("%s did not change the row", name)
			}
			if err := bucket.Put([]byte(id), changed); err != nil {
				return err
			}
			if _, err := LoadAdmission(tx); !errors.Is(err, credential.ErrSchema) {
				t.Errorf("%s = %v", name, err)
			}
			return errors.New("roll back")
		})
		if err == nil {
			t.Fatal("rollback did not happen")
		}
	}
}

// OpenDescriptor opens only the checked file: when the path names another
// file by the time bbolt has opened, both maintenance and successor options
// are refused and neither file changes.
func TestOpenDescriptorRefusesASwappedPath(t *testing.T) {
	for name, options := range map[string]bbolt.Options{
		"read-only maintenance": {ReadOnly: true, NoFreelistSync: true, Timeout: time.Second},
		"writable successor":    {NoFreelistSync: true, Timeout: time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			checked := image(t, SchemaV6, nil)
			path := checked.Path()
			if err := checked.Close(); err != nil {
				t.Fatal(err)
			}
			other := image(t, SchemaV6, nil)
			otherPath := other.Path()
			if err := other.Close(); err != nil {
				t.Fatal(err)
			}
			file, info, err := ExistingFile(path, !options.ReadOnly)
			if err != nil {
				t.Fatal(err)
			}
			otherBytes := read(t, otherPath)
			if err := os.Rename(otherPath, path); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenDescriptor(path, file, info, options); !errors.Is(err, storage.ErrConflict) {
				t.Fatalf("OpenDescriptor after a swap = %v", err)
			}
			if !bytes.Equal(read(t, path), otherBytes) {
				t.Fatal("the file now at the path changed")
			}
		})
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Target progress survives encoding exactly, a row without a plan keeps the
// encoding it had before targets existed, and every spelling the encoder
// would not write is refused.
func TestAdmissionTargetsRoundTrip(t *testing.T) {
	epoch := time.Date(2026, 12, 1, 0, 0, 0, 1, time.UTC)
	var namespace string
	db := image(t, SuccessorSchema, func(tx *bbolt.Tx) error {
		namespace = string(tx.Bucket([]byte(MetadataBucket)).Get([]byte(NamespaceKey)))
		return nil
	})
	policy := credential.Policy{Formats: []string{"dc+sd-jwt"}, RequireKeyBinding: true}
	begin := func(id issuance.ID, types []string) issuance.Record {
		child, err := issuance.Begin(id, "https://issuer.example", types, policy)
		if err != nil {
			t.Fatal(err)
		}
		return child.Record()
	}
	refreshChild := begin("c3", nil)
	refreshChild.Refresh = &issuance.RefreshContext{GrantID: "g", ConfigurationID: "pid", Format: "dc+sd-jwt", Dataset: "d1", Version: 3}
	response := sha256.Sum256([]byte("response"))
	plan := []repository.Target{
		{Issuer: "https://issuer.example", Configuration: "pid", Kind: repository.SelectorIdentifier, Selector: "one", Format: "dc+sd-jwt", Types: []string{"urn:pid"}, PolicyDigest: "p"},
		{Issuer: "https://issuer.example", Configuration: "pid", Kind: repository.SelectorConfiguration, Selector: "pid", Format: "dc+sd-jwt", PolicyDigest: "p"},
	}
	planned := &repository.TargetProgress{Plan: plan, Slots: []repository.TargetSlot{
		{Child: begin("c1", []string{"urn:pid"}), Phase: repository.TargetEnded, Attempt: 1, Dispatch: "s1", Answer: repository.OutcomeReceived, Operation: repository.OperationRequest, Response: response, Outcome: issuance.StateFailed},
		{Child: begin("c2", nil), Phase: repository.TargetDeferred, Attempt: 2, Dispatch: "s2", Answer: repository.OutcomeDeferred, Operation: repository.OperationRequest, Transaction: "tx", NotBefore: epoch},
	}}
	initial := storage.Admission{Ref: issuance.AdmissionRef{Namespace: namespace, ID: "a/1"}, Origin: epoch, Deadline: epoch.Add(time.Hour), Kind: storage.AdmissionInitial, GrantID: namespace + "/g/1"}
	second := initial
	second.Ref.ID, second.GrantID = "a/2", namespace+"/g/2"
	third := initial
	third.Ref.ID, third.GrantID = "a/3", namespace+"/g/3"
	change := repository.AdmissionChange{Admissions: map[string]*repository.AdmissionRow{
		"a/1": {Admission: initial, Status: storage.AdmissionActive, RecoveryPending: true, Adds: map[issuance.ID]storage.AddReceipt{}},
		"a/2": {Admission: second, Status: storage.AdmissionActive, RecoveryPending: true, Adds: map[issuance.ID]storage.AddReceipt{}, Targets: planned},
		"a/3": {
			Admission: third, Status: storage.AdmissionActive, RecoveryPending: true, Adds: map[issuance.ID]storage.AddReceipt{},
			Targets: &repository.TargetProgress{Plan: plan[1:], Slots: []repository.TargetSlot{{Child: refreshChild, Phase: repository.TargetReserved}}},
		},
		"a/4": {Admission: third, Status: storage.AdmissionActive, RecoveryPending: true, Adds: map[issuance.ID]storage.AddReceipt{}, Targets: &repository.TargetProgress{Plan: plan[:1]}},
	}}
	fourth := *change.Admissions["a/4"]
	fourth.Admission.Ref.ID = "a/4"
	change.Admissions["a/4"] = &fourth
	if err := db.Update(func(tx *bbolt.Tx) error {
		empty, err := LoadAdmission(tx)
		if err != nil {
			return err
		}
		return PutAdmission(tx, empty, change)
	}); err != nil {
		t.Fatal(err)
	}
	var loaded repository.AdmissionState
	if err := db.View(func(tx *bbolt.Tx) error {
		var err error
		loaded, err = LoadAdmission(tx)
		if raw := tx.Bucket([]byte(AdmissionsBucket)).Get([]byte("a/1")); bytes.Contains(raw, []byte("targets")) {
			t.Errorf("a row without a plan spells targets: %s", raw)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for id, row := range change.Admissions {
		if !reflect.DeepEqual(loaded.Admissions[id], *row) {
			t.Errorf("%s loaded %+v\nwant %+v", id, loaded.Admissions[id], *row)
		}
	}
	notBefore, err := json.Marshal(epoch)
	if err != nil {
		t.Fatal(err)
	}
	responseHex := hex.EncodeToString(response[:])
	for name, respell := range map[string]func([]byte) []byte{
		"zero next attempt": func(raw []byte) []byte {
			return bytes.Replace(raw, append([]byte(`"not_before":`), notBefore...), []byte(`"not_before":"0001-01-01T00:00:00Z"`), 1)
		},
		"zero response": func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(responseHex), bytes.Repeat([]byte("0"), 64), 1)
		},
		"upper-case response": func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(responseHex), bytes.ToUpper([]byte(responseHex)), 1)
		},
		"unknown slot field": func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`"phase":`), []byte(`"extra":1,"phase":`), 1)
		},
		"empty slots": func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`"plan":[`), []byte(`"slots":[],"plan":[`), 1)
		},
	} {
		err := db.Update(func(tx *bbolt.Tx) error {
			bucket := tx.Bucket([]byte(AdmissionsBucket))
			raw := bucket.Get([]byte("a/2"))
			changed := respell(bytes.Clone(raw))
			if bytes.Equal(changed, raw) {
				t.Fatalf("%s did not change the row", name)
			}
			if err := bucket.Put([]byte("a/2"), changed); err != nil {
				return err
			}
			if _, err := LoadAdmission(tx); !errors.Is(err, credential.ErrSchema) {
				t.Errorf("%s = %v", name, err)
			}
			return errors.New("roll back")
		})
		if err == nil {
			t.Fatal("rollback did not happen")
		}
	}
}

func TestCandidateReadsRecoveryReceiptField(t *testing.T) {
	const raw = `{"request":"0123456789012345678901234567890123456789012345678901234567890123","dataset":"d","credentials":["c"],"grant_id":"","grant_version":0,"first_added_version":2}`
	legacy := strings.Replace(raw, `,"first_added_version":2`, "", 1)
	for _, test := range []struct {
		raw   string
		first uint64
	}{{legacy, 0}, {raw, 2}} {
		var receipt addReceipt
		// Strict JSON is the same decoder both generations use for this private field.
		d := json.NewDecoder(strings.NewReader(test.raw))
		d.DisallowUnknownFields()
		if err := d.Decode(&receipt); err != nil {
			t.Fatal(err)
		}
		var row admissionRow
		row.Adds = map[issuance.ID]addReceipt{"child": receipt}
		decoded, err := row.decode()
		if err != nil || decoded.FirstAddedVersions["child"] != test.first {
			t.Fatalf("decoded receipt incarnation %d, want %d: %v", decoded.FirstAddedVersions["child"], test.first, err)
		}
	}
}
