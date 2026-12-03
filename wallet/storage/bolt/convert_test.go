//go:build !wasip1

package bolt

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

func schemaThree(t *testing.T, path string) {
	t.Helper()
	db, err := bbolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, name := range []string{boltimage.MetadataBucket, boltimage.RecordsBucket, boltimage.GrantsBucket, boltimage.GrantKeysBucket} {
			if _, err := tx.CreateBucket([]byte(name)); err != nil {
				return err
			}
		}
		if err := tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.SchemaKey), []byte("3")); err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.MetadataBucket)).SetSequence(900); err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.GrantsBucket)).Put([]byte("retired"), []byte(`{"ID":"retired","KeyID":"","Datasets":null,"Value":null,"Version":47}`)); err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.GrantsBucket)).Put([]byte("live"), []byte(`{"ID":"live","KeyID":"live-key","Datasets":["dataset"],"Value":"AP8=","Version":73}`)); err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.GrantKeysBucket)).Put([]byte("pending-key"), []byte{1}); err != nil {
			return err
		}
		return tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(repository.ID([]byte{0, 255})), []byte(`{"Schema":2,"Version":80,"AddedVersion":19,"Raw":"AP8=","Format":"opaque","Verification":{"Issuer":{"Kind":"url"}},"Dataset":"dataset"}`))
	})
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
}

func TestConversionPreservesFacts(t *testing.T) {
	source, target := filepath.Join(t.TempDir(), "source.db"), filepath.Join(t.TempDir(), "target.db")
	schemaThree(t, source)
	before, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(source); !errors.Is(err, credential.ErrSchema) {
		t.Fatal("ordinary Open migrated schema3", err)
	}
	if err := WriteConversion(ConversionOptions{Source: source, Target: target}); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(source)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("converter changed source", err)
	}
	original, err := bbolt.Open(source, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := original.Close(); err != nil {
			t.Error(err)
		}
	}()
	retained, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := Open(target); !errors.Is(err, credential.ErrSchema) || opened != nil {
		t.Fatal("ordinary Open admitted historical5", err)
	}
	unchanged, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(retained, unchanged) {
		t.Fatal("Open5 changed historical file", err)
	}
	converted, err := bbolt.Open(target, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := converted.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := original.View(func(read *bbolt.Tx) error {
		return converted.View(func(write *bbolt.Tx) error {
			if write.Bucket([]byte(boltimage.MetadataBucket)).Sequence() != 900 {
				t.Error("conversion lost sequence holes")
			}
			for _, name := range []string{boltimage.GrantsBucket, boltimage.GrantKeysBucket} {
				if err := read.Bucket([]byte(name)).ForEach(func(k, v []byte) error {
					if !bytes.Equal(v, write.Bucket([]byte(name)).Get(k)) {
						t.Errorf("opaque %s/%s changed", name, k)
					}
					return nil
				}); err != nil {
					return err
				}
			}
			if k, _ := write.Bucket([]byte(boltimage.EndsBucket)).Cursor().First(); k != nil {
				t.Error("converter fabricated history")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := converted.View(func(tx *bbolt.Tx) error {
		got, err := boltimage.HistoricalState(tx)
		if err != nil {
			return err
		}
		if len(got.Records) != 1 || len(got.Grants) != 2 || got.Version != 900 || !got.GrantKeys["pending-key"] {
			t.Fatal("historical facts lost", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestConversionFailuresPreservePaths(t *testing.T) {
	for _, failure := range []string{"existing target", "corrupt source", "locked source"} {
		t.Run(failure, func(t *testing.T) {
			dir := t.TempDir()
			source, target := filepath.Join(dir, "source.db"), filepath.Join(dir, "target.db")
			schemaThree(t, source)
			if failure == "corrupt source" {
				db, err := bbolt.Open(source, 0o600, nil)
				if err != nil {
					t.Fatal(err)
				}
				err = db.Update(func(tx *bbolt.Tx) error {
					return tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(repository.ID([]byte{0, 255})), []byte("{"))
				})
				if err := errors.Join(err, db.Close()); err != nil {
					t.Fatal(err)
				}
			}
			if failure == "existing target" {
				if err := os.WriteFile(target, []byte("retained target"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}
			if failure == "locked source" {
				db, err := bbolt.Open(source, 0o600, &bbolt.Options{Timeout: time.Second})
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := db.Close(); err != nil {
						t.Error(err)
					}
				}()
			}
			if err := WriteConversion(ConversionOptions{Source: source, Target: target}); err == nil {
				t.Fatal("invalid conversion succeeded")
			}
			after, err := os.ReadFile(source)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("failure damaged source", err)
			}
			raw, err := os.ReadFile(target)
			if failure == "existing target" {
				if err != nil || string(raw) != "retained target" {
					t.Fatal("failure damaged target", err)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("partial target published", err)
			}
			files, err := filepath.Glob(filepath.Join(dir, ".wallet-convert-*"))
			if err != nil || len(files) != 0 {
				t.Fatal("failed conversion left staged files", files, err)
			}
		})
	}
}

func TestTerminalReopenAndCorruptTransaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.db")
	repo, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	is, err := issuance.Begin("terminal", "https://issuer.example", nil, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := is.Policy().Digest()
	if err != nil {
		t.Fatal(err)
	}
	record := credential.Record{Schema: credential.RecordSchema, Raw: []byte("owned"), Dataset: is.Dataset(""), PolicyDigest: digest, Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}}}
	rec := is.Record()
	rec.Issued = []issuance.IssuedCredential{{ID: repository.ID(record.Raw), PolicyDigest: digest}}
	if _, err := repo.Add(t.Context(), []credential.Record{record}, wallet.GrantWrite{ID: "grant", KeyID: "key", Value: []byte("opaque")}, is.ID()); err != nil {
		t.Fatal(err)
	}
	end, err := repo.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true})
	if err != nil || len(end.GrantKeys) != 1 {
		t.Fatal(end, err)
	}
	beforeClose := inventory(t, repo.db)
	if len(beforeClose[boltimage.RecordsBucket].Values) != 0 || len(beforeClose[boltimage.PayloadABucket].Values) != 0 || len(beforeClose[boltimage.PayloadBBucket].Values) != 0 || beforeClose[boltimage.MetadataBucket].Sequence != 2 {
		t.Fatal("terminal removal left copies or allocated version")
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	repo, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := repo.Close(); err != nil {
			t.Error(err)
		}
	}()
	if _, err := repo.Add(t.Context(), nil, wallet.GrantWrite{}, is.ID()); !errors.Is(err, issuance.ErrTransition) {
		t.Fatal("reopen lost empty Add fence", err)
	}
	if err := repo.DeleteIssuanceKeys(t.Context(), wallet.IssuanceKeys{ID: is.ID(), GrantKeys: []string{"key"}}); err != nil {
		t.Fatal(err)
	}
	if err := repo.db.View(func(tx *bbolt.Tx) error {
		stored, err := repository.UnmarshalEnd(is.ID(), tx.Bucket([]byte(boltimage.EndsBucket)).Get([]byte(is.ID())))
		if err != nil {
			return err
		}
		if len(stored.GrantKeys) != 1 || stored.GrantKeys[0] != "key" {
			t.Fatal("ack erased required grant reference")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"terminal", "terminal fields", "record", "marker"} {
		t.Run(fault, func(t *testing.T) {
			var bucket, key string
			switch fault {
			case "terminal", "terminal fields":
				bucket, key = boltimage.EndsBucket, string(is.ID())
			case "record":
				bucket, key = boltimage.RecordsBucket, "broken"
			case "marker":
				bucket, key = boltimage.MetadataBucket, boltimage.SchemaKey
			}
			var original []byte
			if err := repo.db.Update(func(tx *bbolt.Tx) error {
				b := tx.Bucket([]byte(bucket))
				original = bytes.Clone(b.Get([]byte(key)))
				if fault == "terminal fields" {
					raw := bytes.Replace(original, []byte(`"observed_failure"`), []byte(`"none"`), 1)
					return b.Put([]byte(key), raw)
				}
				return b.Put([]byte(key), []byte("{"))
			}); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			calls := []func() error{
				func() error {
					_, err := repo.Add(t.Context(), []credential.Record{record}, wallet.GrantWrite{}, is.ID())
					return err
				},
				func() error { _, err := repo.Add(t.Context(), nil, wallet.GrantWrite{}, is.ID()); return err },
				func() error { _, err := repo.Put(t.Context(), record, 1); return err },
				func() error { return repo.Delete(t.Context(), repository.ID(record.Raw), 1) },
				func() error {
					_, err := repo.PutGrant(t.Context(), wallet.GrantUpdate{ID: "grant", Expect: 1, ExpectDatasets: []credential.DatasetID{record.Dataset}, Value: []byte("new")})
					return err
				},
				func() error { return repo.DeleteGrant(t.Context(), record.Dataset, 1) },
				func() error {
					_, err := repo.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeReconcile})
					return err
				},
				func() error { _, _, err := repo.LookupIssuanceEnd(t.Context(), is.ID()); return err },
				func() error {
					return repo.DeleteIssuanceKeys(t.Context(), wallet.IssuanceKeys{ID: is.ID(), GrantKeys: []string{"key"}})
				},
			}
			for _, call := range calls {
				if err := call(); !errors.Is(err, credential.ErrSchema) {
					t.Fatal("corruption did not refuse transaction", err)
				}
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("refusal changed database", err)
			}
			if err := repo.db.Update(func(tx *bbolt.Tx) error {
				b := tx.Bucket([]byte(bucket))
				if original == nil {
					return b.Delete([]byte(key))
				}
				return b.Put([]byte(key), original)
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTransactionFormatBoundaries(t *testing.T) {
	for _, bucket := range []string{boltimage.RecordsBucket, boltimage.GrantsBucket, boltimage.GrantKeysBucket, boltimage.EndsBucket, "unexpected"} {
		t.Run(bucket, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "new.db")
			repo, err := Open(target)
			if err != nil {
				t.Fatal(err)
			}
			if err := repo.db.Update(func(tx *bbolt.Tx) error {
				if bucket == "unexpected" {
					_, err := tx.CreateBucket([]byte(bucket))
					return err
				}
				_, err := tx.Bucket([]byte(bucket)).CreateBucket([]byte("nested"))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if bucket == boltimage.RecordsBucket {
				if _, err := repo.Get(t.Context(), repository.ID([]byte{0, 255})); !errors.Is(err, credential.ErrSchema) {
					t.Fatal("point read ignored nested layout", err)
				}
				if _, err := repo.Get(t.Context(), "nested"); !errors.Is(err, credential.ErrSchema) {
					t.Fatal("nested requested record became absent", err)
				}
			} else if bucket == "unexpected" {
				if _, err := repo.Get(t.Context(), repository.ID([]byte{0, 255})); !errors.Is(err, credential.ErrSchema) {
					t.Fatal("transaction ignored bucket set", err)
				}
			}
			before, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			is, err := issuance.Begin("new-terminal", "https://issuer.example", nil, credential.Policy{})
			if err != nil {
				t.Fatal(err)
			}
			for _, call := range []func() error{
				func() error { _, err := repo.Add(t.Context(), nil, wallet.GrantWrite{}, is.ID()); return err },
				func() error {
					_, err := repo.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: is.Record(), Mode: issuance.EndModeFail, HasCause: true})
					return err
				},
				func() error { return repo.DeleteIssuanceKeys(t.Context(), wallet.IssuanceKeys{ID: is.ID()}) },
			} {
				if err := call(); !errors.Is(err, credential.ErrSchema) {
					t.Fatal("nested state admitted transaction", err)
				}
			}
			if bucket == boltimage.GrantKeysBucket {
				if _, err := repo.ListGrantKeys(t.Context()); !errors.Is(err, credential.ErrSchema) {
					t.Fatal("nested grant key became an intent", err)
				}
			}
			after, err := os.ReadFile(target)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("nested-state refusal changed database", err)
			}
			if err := repo.Close(); err != nil {
				t.Fatal(err)
			}
			before, err = os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if opened, err := Open(target); !errors.Is(err, credential.ErrSchema) {
				if opened != nil {
					if err := opened.Close(); err != nil {
						t.Error(err)
					}
				}
				t.Fatal("Open accepted nested or unexpected bucket", err)
			}
			after, err = os.ReadFile(target)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("Open refusal changed database", err)
			}
		})
	}
}

func TestConversionRefusesNestedBuckets(t *testing.T) {
	for _, bucket := range []string{boltimage.RecordsBucket, boltimage.GrantsBucket, boltimage.GrantKeysBucket} {
		t.Run(bucket, func(t *testing.T) {
			dir := t.TempDir()
			source, target := filepath.Join(dir, "old.db"), filepath.Join(dir, "new.db")
			schemaThree(t, source)
			db, err := bbolt.Open(source, 0o600, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.Update(func(tx *bbolt.Tx) error {
				_, err := tx.Bucket([]byte(bucket)).CreateBucket([]byte("nested"))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}
			if err := WriteConversion(ConversionOptions{Source: source, Target: target}); !errors.Is(err, credential.ErrSchema) {
				t.Fatal("conversion accepted nested bucket", err)
			}
			after, err := os.ReadFile(source)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("conversion refusal changed source", err)
			}
			if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("conversion published refused target", err)
			}
		})
	}
}

func boltFixture(t *testing.T) (*Repository, credential.Record, credential.Record) {
	t.Helper()
	r, err := Open(filepath.Join(t.TempDir(), "wallet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	a := credential.Record{Schema: credential.RecordSchema, Raw: []byte("a"), Dataset: "dataset", BoundKey: "holder", Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}}}
	b := a
	b.Raw = []byte("b")
	b.BoundKey = "other"
	if _, err := r.Add(t.Context(), []credential.Record{a, b}, wallet.GrantWrite{ID: "grant", KeyID: "grant-key", Value: []byte("synthetic-token")}, ""); err != nil {
		t.Fatal(err)
	}
	a, err = r.Get(t.Context(), repository.ID(a.Raw))
	if err != nil {
		t.Fatal(err)
	}
	b, err = r.Get(t.Context(), repository.ID(b.Raw))
	if err != nil {
		t.Fatal(err)
	}
	return r, a, b
}

type bucketFacts struct {
	Sequence uint64
	Values   map[string][]byte
}

func inventory(t *testing.T, db *bbolt.DB) map[string]bucketFacts {
	t.Helper()
	facts := make(map[string]bucketFacts)
	if err := db.View(func(tx *bbolt.Tx) error {
		return tx.ForEach(func(name []byte, b *bbolt.Bucket) error {
			row := bucketFacts{Sequence: b.Sequence(), Values: make(map[string][]byte)}
			if err := b.ForEach(func(k, v []byte) error { row.Values[string(k)] = bytes.Clone(v); return nil }); err != nil {
				return err
			}
			facts[string(name)] = row
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	return facts
}

func TestPhysicalCopiesAndTransaction(t *testing.T) {
	r, a, _ := boltFixture(t)
	id := repository.ID(a.Raw)
	before := inventory(t, r.db)
	e, err := repository.DecodeEnvelope(id, before[boltimage.RecordsBucket].Values[string(id)])
	if err != nil {
		t.Fatal(err)
	}
	version, err := r.Put(t.Context(), a, a.Version)
	if err != nil {
		t.Fatal(err)
	}
	equal := inventory(t, r.db)
	next, err := repository.DecodeEnvelope(id, equal[boltimage.RecordsBucket].Values[string(id)])
	if err != nil {
		t.Fatal(err)
	}
	if version <= a.Version || next.AddedVersion != e.AddedVersion || next.PayloadSHA256 != e.PayloadSHA256 || !bytes.Equal(equal[boltimage.PayloadABucket].Values[e.PayloadSHA256], equal[boltimage.PayloadBBucket].Values[e.PayloadSHA256]) {
		t.Fatal("equal Put lost versions/copies")
	}
	a.PolicyDigest = "changed"
	a.Version = version
	if _, err := r.Put(t.Context(), a, version); err != nil {
		t.Fatal(err)
	}
	changed := inventory(t, r.db)
	for _, name := range []string{boltimage.PayloadABucket, boltimage.PayloadBBucket} {
		if _, ok := changed[name].Values[e.PayloadSHA256]; ok {
			t.Fatal("Put kept old digest")
		}
	}
	bad := a
	bad.LastPresented = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := r.write(t.Context(), func(s repository.State) (repository.Change, error) {
		return repository.Change{Records: map[credential.ID]*credential.Record{id: &bad}, GrantKeys: map[string]bool{"pending": true}, Version: s.Version + 1}, nil
	}); err == nil {
		t.Fatal("encode failure committed")
	}
	if !reflect.DeepEqual(changed, inventory(t, r.db)) {
		t.Fatal("failed transaction changed facts")
	}
	// End encoding fails after earlier writes have entered the same bbolt transaction.
	a.Version = changed[boltimage.MetadataBucket].Sequence + 1
	if _, err := r.write(t.Context(), func(s repository.State) (repository.Change, error) {
		return repository.Change{Records: map[credential.ID]*credential.Record{id: &a}, Grants: map[string]*wallet.Grant{"grant": {ID: "grant", Version: a.Version, Datasets: []credential.DatasetID{"dataset"}, Value: []byte("replacement")}}, GrantKeys: map[string]bool{"pending": true}, Ends: map[issuance.ID]wallet.IssuanceEnd{"invalid": {}}, Version: a.Version}, nil
	}); err == nil {
		t.Fatal("invalid end committed")
	}
	if !reflect.DeepEqual(changed, inventory(t, r.db)) {
		t.Fatal("late failed transaction left partial facts")
	}
	if err := r.Delete(t.Context(), id, a.AddedVersion); err != nil {
		t.Fatal(err)
	}
	deleted := inventory(t, r.db)
	if len(deleted[boltimage.PayloadABucket].Values) != 1 || len(deleted[boltimage.PayloadBBucket].Values) != 1 {
		t.Fatal("Delete removed sibling copies or retained dead payload")
	}
}

func TestCorruptReplicaRefusalsAndABI(t *testing.T) {
	for _, fault := range []string{"envelope", "A", "B", "missing A", "missing B", "orphan", "highwater", "grant identity", "grant version", "grant dataset", "pending bytes", "pending live key", "namespace", "nested", "codec", "duplicate key", "duplicate owner", "retired value", "invalid pending key"} {
		t.Run(fault, func(t *testing.T) {
			r, a, b := boltFixture(t)
			id := repository.ID(a.Raw)
			if err := r.db.Update(func(tx *bbolt.Tx) error {
				e, err := repository.DecodeEnvelope(id, tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id)))
				if err != nil {
					return err
				}
				switch fault {
				case "envelope":
					return tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(id), []byte("{"))
				case "A", "B", "missing A", "missing B":
					name := boltimage.PayloadABucket
					if strings.HasSuffix(fault, "B") {
						name = boltimage.PayloadBBucket
					}
					bucket := tx.Bucket([]byte(name))
					if strings.HasPrefix(fault, "missing") {
						return bucket.Delete([]byte(e.PayloadSHA256))
					}
					return bucket.Put([]byte(e.PayloadSHA256), []byte("{"))
				case "orphan":
					return tx.Bucket([]byte(boltimage.PayloadABucket)).Put([]byte("orphan"), []byte("{}"))
				case "highwater":
					return tx.Bucket([]byte(boltimage.MetadataBucket)).SetSequence(1)
				case "grant identity", "grant version", "grant dataset":
					grant, _, err := boltimage.GrantByID(tx, "grant")
					if err != nil {
						return err
					}
					if fault == "grant identity" {
						grant.ID = "different"
					}
					if fault == "grant version" {
						grant.Version = 999
					}
					if fault == "grant dataset" {
						grant.Datasets = []credential.DatasetID{"absent"}
					}
					raw, err := json.Marshal(grant)
					if err != nil {
						return err
					}
					return tx.Bucket([]byte(boltimage.GrantsBucket)).Put([]byte("grant"), raw)
				case "pending bytes":
					return tx.Bucket([]byte(boltimage.GrantKeysBucket)).Put([]byte("pending"), []byte{2})
				case "pending live key":
					return tx.Bucket([]byte(boltimage.GrantKeysBucket)).Put([]byte("grant-key"), []byte{1})
				case "codec", "duplicate key":
					if fault == "codec" {
						e.PayloadCodec = "future"
					} else {
						e.BoundKey = b.BoundKey
					}
					raw, err := json.Marshal(e)
					if err != nil {
						return err
					}
					return tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(id), raw)
				case "duplicate owner":
					return tx.Bucket([]byte(boltimage.GrantsBucket)).Put([]byte("duplicate"), []byte(`{"ID":"duplicate","Version":1,"Datasets":["dataset"],"Value":"AA=="}`))
				case "retired value":
					return tx.Bucket([]byte(boltimage.GrantsBucket)).Put([]byte("retired"), []byte(`{"ID":"retired","Version":1,"Value":"AA=="}`))
				case "invalid pending key":
					return tx.Bucket([]byte(boltimage.GrantKeysBucket)).Put([]byte{0xff}, []byte{1})
				case "namespace":
					return tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.NamespaceKey), []byte("broken"))
				case "nested":
					_, err := tx.Bucket([]byte(boltimage.PayloadABucket)).CreateBucket([]byte("nested"))
					return err
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if list, err := r.List(t.Context()); list != nil || !errors.Is(err, credential.ErrSchema) {
				t.Fatal("partial List", list, err)
			}
			if fault == "envelope" || fault == "A" || fault == "B" || fault == "missing A" || fault == "missing B" {
				if _, err := r.Get(t.Context(), repository.ID(b.Raw)); err != nil {
					t.Fatal("unrelated Get", err)
				}
			}
			before := inventory(t, r.db)
			is, err := issuance.Begin("unfinished", "https://issuer.example", nil, credential.Policy{})
			if err != nil {
				t.Fatal(err)
			}
			for _, call := range []func() error{
				func() error { _, err := r.Add(t.Context(), nil, wallet.GrantWrite{}, is.ID()); return err },
				func() error {
					_, err := r.Add(t.Context(), []credential.Record{a}, wallet.GrantWrite{}, "")
					return err
				},
				func() error { _, err := r.Put(t.Context(), b, b.Version); return err },
				func() error { return r.Delete(t.Context(), repository.ID(b.Raw), b.AddedVersion) },
				func() error {
					_, err := r.PutGrant(t.Context(), wallet.GrantUpdate{ID: "grant", Expect: 3, ExpectDatasets: []credential.DatasetID{"dataset"}, Value: []byte("new")})
					return err
				},
				func() error {
					_, err := r.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: is.Record(), Mode: issuance.EndModeFail, HasCause: true})
					return err
				},
				func() error { return r.DeleteIssuanceKeys(t.Context(), wallet.IssuanceKeys{ID: is.ID()}) },
			} {
				if err := call(); !errors.Is(err, credential.ErrSchema) {
					t.Fatal("corrupt state admitted write", err)
				}
			}
			if _, err := r.Add(t.Context(), nil, wallet.GrantWrite{}, ""); err != nil {
				t.Fatal("empty import refused", err)
			}
			if !reflect.DeepEqual(before, inventory(t, r.db)) {
				t.Fatal("refusal changed facts")
			}
			if fault == "A" {
				_, localErr := r.Get(t.Context(), id)
				var syntax *json.SyntaxError
				var strict *jsontext.SyntacticError
				if !errors.As(localErr, &syntax) || !errors.As(localErr, &strict) {
					t.Fatal("lost decoder cause", localErr)
				}
				proxy := abi.NewRepository(func(ctx context.Context, method string, data []byte) ([]byte, error) {
					var request abi.RepositoryRequest
					if err := abi.Unmarshal(data, &request); err != nil {
						return nil, err
					}
					if err := abi.ValidateRepositoryRequest(method, request); err != nil {
						return nil, err
					}
					var value any
					var err error
					if method == "repository.capabilities" {
						value = struct {
							Version         int  `json:"repository_version"`
							RetireHolderKey bool `json:"retire_holder_key"`
						}{2, true}
					} else if method == "repository.list" {
						value, err = r.List(ctx)
					} else {
						return nil, errors.New("unexpected method")
					}
					response := abi.Response{Error: abi.NewError(err)}
					if err == nil {
						response.Output, err = abi.Marshal(value)
						if err != nil {
							return nil, err
						}
					}
					return abi.Marshal(response)
				})
				list, err := proxy.List(t.Context())
				if list != nil || !errors.Is(err, credential.ErrSchema) || !slices.Contains(abi.NewError(err).Codes, "schema") || !strings.Contains(err.Error(), "payload") || strings.Contains(err.Error(), "synthetic-token") {
					t.Fatal("ABI schema classification/diagnostic lost", list, err)
				}
				malformed := abi.NewRepository(func(context.Context, string, []byte) ([]byte, error) { return []byte("{"), nil })
				if _, err := malformed.List(t.Context()); err == nil || errors.Is(err, credential.ErrSchema) {
					t.Fatal("wire framing became storage schema", err)
				}
			}
		})
	}
}

func schemaFour(t *testing.T, path string, highwater uint64) {
	t.Helper()
	schemaThree(t, path)
	db, err := bbolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		if err := tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.SchemaKey), []byte("4")); err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.MetadataBucket)).SetSequence(highwater); err != nil {
			return err
		}
		ends, err := tx.CreateBucket([]byte(boltimage.EndsBucket))
		if err != nil {
			return err
		}
		for _, end := range []wallet.IssuanceEnd{
			{ID: "complete", Mode: issuance.EndModeReconcile, State: issuance.StateCompleted, Dataset: "historical", CredentialIDs: []credential.ID{repository.ID([]byte("gone"))}, Failure: issuance.EndFailureNone},
			{ID: "failed", Mode: issuance.EndModeFail, State: issuance.StateFailed, Dataset: "historical", Failure: issuance.EndFailureObservedFailure, HolderKeys: []string{"holder-a", "holder-b"}, GrantKeys: []string{"acknowledged", "pending-key"}},
			{ID: "by-user", Mode: issuance.EndModeFailByUser, State: issuance.StateFailed, Dataset: "historical", ByUser: true, Failure: issuance.EndFailureObservedFailure, GrantKeys: []string{"acknowledged"}},
		} {
			raw, err := repository.MarshalEnd(end)
			if err != nil {
				return err
			}
			if err := ends.Put([]byte(end.ID), raw); err != nil {
				return err
			}
		}
		r := repository.Record2{Schema: 2, Raw: []byte("reused"), Dataset: "second", Version: 800, AddedVersion: 700, BoundKey: "reused-key", Format: "opaque", Verification: credential.Verification{Issuer: credential.IssuerID{Kind: credential.IssuerKindURL}}}
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(repository.ID(r.Raw)), raw); err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.GrantsBucket)).Put([]byte("live"), []byte(`{"ID":"live","KeyID":"live-key","Datasets":["dataset","second"],"Value":"AP8=","Version":899}`)); err != nil {
			return err
		}
		for index, name := range []string{boltimage.RecordsBucket, boltimage.GrantsBucket, boltimage.GrantKeysBucket, boltimage.EndsBucket} {
			if err := tx.Bucket([]byte(name)).SetSequence(uint64(index + 11)); err != nil {
				return err
			}
		}
		return nil
	})
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
}

func TestConversionSchemaFourAllFacts(t *testing.T) {
	for _, highwater := range []uint64{900, ^uint64(0)} {
		t.Run(fmt.Sprint(highwater), func(t *testing.T) {
			dir := t.TempDir()
			source, target := filepath.Join(dir, "old.db"), filepath.Join(dir, "new.db")
			schemaFour(t, source, highwater)
			before, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}
			if opened, err := Open(source); !errors.Is(err, credential.ErrSchema) || opened != nil {
				if opened != nil {
					if err := opened.Close(); err != nil {
						t.Error(err)
					}
				}
				t.Fatal("normal Open admitted schema4", err)
			}
			if err := WriteConversion(ConversionOptions{Source: source, Target: target}); err != nil {
				t.Fatal(err)
			}
			old, err := bbolt.Open(source, 0o600, &bbolt.Options{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := old.Close(); err != nil {
					t.Error(err)
				}
			}()
			var expected repository.LegacyState
			if err := old.View(func(tx *bbolt.Tx) error {
				var err error
				expected, err = boltimage.LoadLegacyState(tx, legacyRecord)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			rawFacts := inventory(t, old)
			fresh, err := bbolt.Open(target, 0o600, &bbolt.Options{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := fresh.Close(); err != nil {
					t.Error(err)
				}
			}()
			if err := fresh.View(func(tx *bbolt.Tx) error {
				got, err := boltimage.HistoricalState(tx)
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(expected, got) {
					t.Fatal("complete fact inventory changed")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			converted := inventory(t, fresh)
			for _, name := range []string{boltimage.GrantsBucket, boltimage.GrantKeysBucket, boltimage.EndsBucket} {
				if !reflect.DeepEqual(rawFacts[name], converted[name]) {
					t.Fatal("opaque authority or sequence changed", name)
				}
			}
			if converted[boltimage.MetadataBucket].Sequence != highwater || converted[boltimage.RecordsBucket].Sequence != rawFacts[boltimage.RecordsBucket].Sequence {
				t.Fatal("sequence changed")
			}
			if len(converted[boltimage.ReceiptsBucket].Values) != 0 || converted[boltimage.ReceiptsBucket].Sequence != 0 || converted[boltimage.PayloadABucket].Sequence != 0 || converted[boltimage.PayloadBBucket].Sequence != 0 {
				t.Fatal("new buckets invented facts")
			}
			if err := fresh.View(func(tx *bbolt.Tx) error {
				snapshot, err := boltimage.HistoricalState(tx)
				if err != nil {
					return err
				}
				historical := snapshot.Ends["failed"]
				if !slices.Equal(historical.GrantKeys, []string{"acknowledged", "pending-key"}) || !slices.Equal(historical.HolderKeys, []string{"holder-a", "holder-b"}) {
					t.Fatal("historical key authority changed", historical)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(source)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("source changed", err)
			}
		})
	}
}

func TestConversionValidationRefusals(t *testing.T) {
	for _, fault := range []string{"equal", "source symlink", "target symlink", "parent symlink", "hardlink", "schema", "metadata", "nested", "record", "id", "highwater", "zero", "missing"} {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			source, target := filepath.Join(dir, "old.db"), filepath.Join(dir, "new.db")
			schemaFour(t, source, 900)
			switch fault {
			case "equal":
				target = source
			case "source symlink":
				link := filepath.Join(dir, "source-link")
				if err := os.Symlink(source, link); err != nil {
					t.Skip(err)
				}
				source = link
			case "target symlink":
				if err := os.Symlink(source, target); err != nil {
					t.Skip(err)
				}
			case "parent symlink":
				link := filepath.Join(dir, "parent-link")
				if err := os.Symlink(dir, link); err != nil {
					t.Skip(err)
				}
				target = filepath.Join(link, "new.db")
			case "hardlink":
				if err := os.Link(source, target); err != nil {
					t.Fatal(err)
				}
			case "zero":
				if err := os.Truncate(source, 0); err != nil {
					t.Fatal(err)
				}
			case "missing":
				source = filepath.Join(dir, "missing.db")
			default:
				db, err := bbolt.Open(source, 0o600, nil)
				if err != nil {
					t.Fatal(err)
				}
				err = db.Update(func(tx *bbolt.Tx) error {
					switch fault {
					case "schema":
						return tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.SchemaKey), []byte("6"))
					case "metadata":
						return tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte("future"), []byte("value"))
					case "nested":
						_, err := tx.Bucket([]byte(boltimage.EndsBucket)).CreateBucket([]byte("nested"))
						return err
					case "record":
						return tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(repository.ID([]byte{0, 255})), []byte(`{"Schema":2,"Version":80,"AddedVersion":19,"Raw":"AP8=","Dataset":"dataset","Verification":{"Issuer":{"Kind":"future"}}}`))
					case "id":
						return tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte("different"), bytes.Clone(tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(repository.ID([]byte{0, 255})))))
					case "highwater":
						return tx.Bucket([]byte(boltimage.MetadataBucket)).SetSequence(1)
					}
					return nil
				})
				if err := errors.Join(err, db.Close()); err != nil {
					t.Fatal(err)
				}
			}
			before, readErr := os.ReadFile(source)
			existing, existingErr := os.ReadFile(target)
			if err := WriteConversion(ConversionOptions{Source: source, Target: target}); err == nil {
				t.Fatal("invalid conversion admitted")
			}
			after, err := os.ReadFile(source)
			if readErr == nil && (err != nil || !bytes.Equal(before, after)) {
				t.Fatal("refusal changed source", err)
			}
			if fault == "missing" && !errors.Is(err, os.ErrNotExist) {
				t.Fatal("created missing source")
			}
			got, err := os.ReadFile(target)
			if existingErr == nil {
				if err != nil || !bytes.Equal(existing, got) {
					t.Fatal("refusal changed target", err)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("validation published target", err)
			}
		})
	}
}

func TestConversionAllocatesIndependentNamespaces(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "old.db")
	schemaThree(t, source)
	namespaces := make(map[string]bool)
	for _, name := range []string{"first.db", "second.db"} {
		path := filepath.Join(dir, name)
		if err := WriteConversion(ConversionOptions{Source: source, Target: path}); err != nil {
			t.Fatal(err)
		}
		repo, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		namespace := string(inventory(t, repo)[boltimage.MetadataBucket].Values[boltimage.NamespaceKey])
		if namespaces[namespace] || len(namespace) != 32 {
			t.Fatal("namespace reused")
		}
		namespaces[namespace] = true
		if err := repo.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHistoricalFiveMaintenance(t *testing.T) {
	source, target := filepath.Join(t.TempDir(), "schema4.db"), filepath.Join(t.TempDir(), "schema5.db")
	schemaFour(t, source, 900)
	original, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteConversion(ConversionOptions{Source: source, Target: target}); err != nil {
		t.Fatal(err)
	}
	if err := Verify(target); err != nil {
		t.Fatal("historical Verify", err)
	}
	db, err := bbolt.Open(target, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	var before repository.LegacyState
	var damagedID credential.ID
	if err := db.View(func(tx *bbolt.Tx) error { var err error; before, err = boltimage.HistoricalState(tx); return err }); err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bbolt.Tx) error {
		key, _ := tx.Bucket([]byte(boltimage.RecordsBucket)).Cursor().First()
		damagedID = credential.ID(key)
		envelope, err := repository.DecodeLegacyEnvelope(damagedID, tx.Bucket([]byte(boltimage.RecordsBucket)).Get(key))
		if err != nil {
			return err
		}
		return tx.Bucket([]byte(boltimage.PayloadABucket)).Put([]byte(envelope.PayloadSHA256), []byte("damaged"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	incident := filepath.Join(t.TempDir(), "incident")
	inspection, err := Inspect(target, incident)
	if !errors.Is(err, credential.ErrSchema) || inspection.Manifest == "" {
		t.Fatal(err)
	}
	if len(inspection.Problems) != 1 {
		t.Fatal("historical corruption not diagnosed", inspection)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(incident, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest boltimage.Manifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || manifest.Schema != "5" {
		t.Fatal("historical manifest changed", manifest, err)
	}
	receipt, err := Repair(target, inspection.Manifest, string(damagedID))
	if err != nil || receipt.Codec != "record-payload-json-1" {
		t.Fatal("historical repair", receipt, err)
	}
	repeated, err := Repair(target, inspection.Manifest, string(damagedID))
	if err != nil || !reflect.DeepEqual(receipt, repeated) {
		t.Fatal("historical repair retry", repeated, err)
	}
	if err := Verify(target); err != nil {
		t.Fatal(err)
	}
	db, err = bbolt.Open(target, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.View(func(tx *bbolt.Tx) error {
		after, err := boltimage.HistoricalState(tx)
		if err == nil && !reflect.DeepEqual(before, after) {
			t.Fatal("historical repair changed rows/grants/ends/high-water")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	preserved, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := Open(target); !errors.Is(err, credential.ErrSchema) || opened != nil {
		t.Fatal("Open5 admitted after repair", err)
	}
	after, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(preserved, after) {
		t.Fatal("Open5 wrote repaired historical store", err)
	}
	// Matching namespace and row identity cannot authorize a cross-schema repair.
	currentPath := filepath.Join(t.TempDir(), "schema6.db")
	current, err := Open(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	old := before.Records[damagedID]
	candidate := credential.Record{Schema: credential.RecordSchema, Version: old.Version, AddedVersion: old.AddedVersion, Raw: old.Raw, Format: old.Format, Verification: old.Verification, Status: old.Status, Dataset: old.Dataset, BoundKey: old.BoundKey, Issuance: old.Issuance, LastPresented: old.LastPresented, PolicyDigest: old.PolicyDigest}
	encoded, err := repository.EncodeRecord(damagedID, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if err := current.db.Update(func(tx *bbolt.Tx) error {
		if err := tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.NamespaceKey), []byte(manifest.Namespace)); err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.MetadataBucket)).SetSequence(before.Version); err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(damagedID), encoded.Envelope); err != nil {
			return err
		}
		if err := tx.Bucket([]byte(boltimage.PayloadABucket)).Put([]byte(encoded.Digest), []byte("damaged")); err != nil {
			return err
		}
		return tx.Bucket([]byte(boltimage.PayloadBBucket)).Put([]byte(encoded.Digest), encoded.Payload)
	}); err != nil {
		t.Fatal(err)
	}
	if err := current.Close(); err != nil {
		t.Fatal(err)
	}
	currentBefore, err := os.ReadFile(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Repair(currentPath, inspection.Manifest, string(damagedID)); !errors.Is(err, wallet.ErrConflict) {
		t.Fatal("schema5 incident reached schema6 repair", err)
	}
	currentAfter, err := os.ReadFile(currentPath)
	if err != nil || !bytes.Equal(currentBefore, currentAfter) {
		t.Fatal("cross-schema repair wrote schema6", err)
	}
	after, err = os.ReadFile(source)
	if err != nil || !bytes.Equal(original, after) {
		t.Fatal("historical maintenance changed source", err)
	}
}
