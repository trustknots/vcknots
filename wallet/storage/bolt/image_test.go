//go:build !wasip1

package bolt

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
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
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage/imagetest"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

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
	record := credential.Record{Schema: credential.RecordSchema, Raw: []byte("owned"), Dataset: is.Dataset(""), PolicyDigest: digest, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
	rec := is.Record()
	rec.Issued = []issuance.IssuedCredential{{ID: repository.ID(record.Raw), PolicyDigest: digest}}
	if _, err := repo.Add(t.Context(), []credential.Record{record}, wallet.GrantWrite{ID: "grant", KeyID: "key", Value: []byte("opaque")}, is.ID()); err != nil {
		t.Fatal(err)
	}
	end, err := repo.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true})
	if err != nil || len(end.GrantKeys) != 1 {
		t.Fatal(end, err)
	}
	beforeClose := imagetest.Snapshot(t, repo.db)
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
	if err := repo.AcknowledgeIssuanceKeyDeletions(t.Context(), wallet.IssuanceKeyDeletions{ID: is.ID(), GrantKeys: []string{"key"}}); err != nil {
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
					return repo.AcknowledgeIssuanceKeyDeletions(t.Context(), wallet.IssuanceKeyDeletions{ID: is.ID(), GrantKeys: []string{"key"}})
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
				func() error {
					return repo.AcknowledgeIssuanceKeyDeletions(t.Context(), wallet.IssuanceKeyDeletions{ID: is.ID()})
				},
			} {
				if err := call(); !errors.Is(err, credential.ErrSchema) {
					t.Fatal("nested state admitted transaction", err)
				}
			}
			if bucket == boltimage.GrantKeysBucket {
				if _, err := repo.ListPendingKeyDeletions(t.Context()); !errors.Is(err, credential.ErrSchema) {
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
	a := credential.Record{Schema: credential.RecordSchema, Raw: []byte("a"), Dataset: "dataset", BoundKey: "holder", Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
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

func TestPhysicalCopiesAndTransaction(t *testing.T) {
	r, a, _ := boltFixture(t)
	id := repository.ID(a.Raw)
	before := imagetest.Snapshot(t, r.db)
	e, err := recordcodec.DecodeEnvelope(id, before[boltimage.RecordsBucket].Values[string(id)])
	if err != nil {
		t.Fatal(err)
	}
	version, err := r.Put(t.Context(), a, a.Version)
	if err != nil {
		t.Fatal(err)
	}
	equal := imagetest.Snapshot(t, r.db)
	next, err := recordcodec.DecodeEnvelope(id, equal[boltimage.RecordsBucket].Values[string(id)])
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
	changed := imagetest.Snapshot(t, r.db)
	for _, name := range []string{boltimage.PayloadABucket, boltimage.PayloadBBucket} {
		if _, ok := changed[name].Values[e.PayloadSHA256]; ok {
			t.Fatal("Put kept old digest")
		}
	}
	bad := a
	bad.LastPresentationPreparedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := r.write(t.Context(), func(s repository.State) (repository.Change, error) {
		return repository.Change{Records: map[credential.ID]*credential.Record{id: &bad}, GrantKeys: map[string]bool{"pending": true}, Version: s.Version + 1}, nil
	}); err == nil {
		t.Fatal("encode failure committed")
	}
	if !reflect.DeepEqual(changed, imagetest.Snapshot(t, r.db)) {
		t.Fatal("failed transaction changed facts")
	}
	// End encoding fails after earlier writes have entered the same bbolt transaction.
	a.Version = changed[boltimage.MetadataBucket].Sequence + 1
	if _, err := r.write(t.Context(), func(s repository.State) (repository.Change, error) {
		return repository.Change{Records: map[credential.ID]*credential.Record{id: &a}, Grants: map[string]*wallet.Grant{"grant": {ID: "grant", Version: a.Version, Datasets: []credential.DatasetID{"dataset"}, Value: []byte("replacement")}}, GrantKeys: map[string]bool{"pending": true}, Ends: map[issuance.ID]wallet.IssuanceEnd{"invalid": {}}, Version: a.Version}, nil
	}); err == nil {
		t.Fatal("invalid end committed")
	}
	if !reflect.DeepEqual(changed, imagetest.Snapshot(t, r.db)) {
		t.Fatal("late failed transaction left partial facts")
	}
	if err := r.Delete(t.Context(), id, a.AddedVersion); err != nil {
		t.Fatal(err)
	}
	deleted := imagetest.Snapshot(t, r.db)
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
				e, err := recordcodec.DecodeEnvelope(id, tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id)))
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
			before := imagetest.Snapshot(t, r.db)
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
				func() error {
					return r.AcknowledgeIssuanceKeyDeletions(t.Context(), wallet.IssuanceKeyDeletions{ID: is.ID()})
				},
			} {
				if err := call(); !errors.Is(err, credential.ErrSchema) {
					t.Fatal("corrupt state admitted write", err)
				}
			}
			if _, err := r.Add(t.Context(), nil, wallet.GrantWrite{}, ""); err != nil {
				t.Fatal("empty import refused", err)
			}
			if !reflect.DeepEqual(before, imagetest.Snapshot(t, r.db)) {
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
						value = map[string]any{"contract": abi.RepositoryWireContract, "repository_version": abi.RepositoryWireVersion}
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
