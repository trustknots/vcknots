//go:build !wasip1

package maintenance

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage/imagetest"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

func maintenanceFixture(t *testing.T) (string, credential.Record, credential.Record, map[string]imagetest.BucketContents) {
	t.Helper()
	return maintenanceFixtureAt(t, filepath.Join(t.TempDir(), "store.db"))
}

func maintenanceFixtureAt(t *testing.T, path string) (string, credential.Record, credential.Record, map[string]imagetest.BucketContents) {
	t.Helper()
	repo, err := bolt.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if repo == nil {
			return
		}
		if err := repo.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, id := range []issuance.ID{"pending-end", "acked-end", "complete-end"} {
		is, err := issuance.Begin(id, "https://issuer.example", nil, credential.Policy{})
		if err != nil {
			t.Fatal(err)
		}
		keys := &soft.Store{}
		refs, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding})
		if err != nil {
			t.Fatal(err)
		}
		if err := is.BindKeys(refs); err != nil {
			t.Fatal(err)
		}
		digest, err := is.Policy().Digest()
		if err != nil {
			t.Fatal(err)
		}
		record := credential.Record{Schema: credential.RecordSchema, Raw: []byte("terminal-" + id), Dataset: is.Dataset(""), PolicyDigest: digest, BoundKey: refs[0].ID, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
		if _, err := repo.Add(t.Context(), []credential.Record{record}, wallet.GrantWrite{ID: "grant-" + string(id), KeyID: "key-" + string(id), Value: []byte("synthetic-token")}, id); err != nil {
			t.Fatal(err)
		}
		rec := is.Record()
		rec.Issued = []issuance.IssuedCredential{{ID: repository.ID(record.Raw), PolicyDigest: digest, BoundKey: record.BoundKey}}
		mode := issuance.EndModeFailByUser
		if id == "complete-end" {
			mode = issuance.EndModeReconcile
		}
		end, err := repo.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: rec, Mode: mode, HasCause: mode != issuance.EndModeReconcile})
		if err != nil {
			t.Fatal(err)
		}
		if id == "acked-end" {
			if err := repo.AcknowledgeIssuanceKeyDeletions(t.Context(), wallet.IssuanceKeyDeletions{ID: id, HolderKeys: end.HolderKeys, GrantKeys: end.GrantKeys}); err != nil {
				t.Fatal(err)
			}
		}
	}
	a := credential.Record{Schema: credential.RecordSchema, Raw: []byte("synthetic-payload-a"), Format: "opaque", Dataset: "live", BoundKey: "live-a", Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
	b := a
	b.Raw = []byte("synthetic-payload-b")
	b.BoundKey = "live-b"
	if _, err := repo.Add(t.Context(), []credential.Record{a, b}, wallet.GrantWrite{ID: "live-grant", KeyID: "live-key", Value: []byte("synthetic-live-token")}, ""); err != nil {
		t.Fatal(err)
	}
	a, err = repo.Get(t.Context(), repository.ID(a.Raw))
	if err != nil {
		t.Fatal(err)
	}
	b, err = repo.Get(t.Context(), repository.ID(b.Raw))
	if err != nil {
		t.Fatal(err)
	}
	err = repo.Close()
	repo = nil
	if err != nil {
		t.Fatal(err)
	}
	return path, a, b, maintenanceInventory(t, path)
}

func maintenanceRaw(t *testing.T, path string, mutate func(*bbolt.Tx) error) {
	t.Helper()
	db, err := bbolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(db.Update(mutate), db.Close()); err != nil {
		t.Fatal(err)
	}
}

func maintenanceInventory(t *testing.T, path string) map[string]imagetest.BucketContents {
	t.Helper()
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	return imagetest.Snapshot(t, db)
}

func damageCopy(t *testing.T, path string, id credential.ID, bucket string, raw []byte) {
	t.Helper()
	maintenanceRaw(t, path, func(tx *bbolt.Tx) error {
		e, err := recordcodec.DecodeEnvelope(id, tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id)))
		if err != nil {
			return err
		}
		if raw == nil {
			return tx.Bucket([]byte(bucket)).Delete([]byte(e.PayloadSHA256))
		}
		return tx.Bucket([]byte(bucket)).Put([]byte(e.PayloadSHA256), raw)
	})
}

func fileBytes(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func assertFileBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	if !bytes.Equal(fileBytes(t, path), want) {
		t.Fatal("physical source changed")
	}
}

func inspected(t *testing.T, path string) Inspection {
	t.Helper()
	before := fileBytes(t, path)
	report, err := Inspect(path, filepath.Join(t.TempDir(), "incident"))
	if !errors.Is(err, credential.ErrSchema) || report.Manifest == "" || len(report.Repairable) == 0 {
		t.Fatalf("inspection=%+v err=%v", report, err)
	}
	assertFileBytes(t, path, before)
	if !bytes.Equal(fileBytes(t, filepath.Join(filepath.Dir(report.Manifest), "original.db")), before) {
		t.Fatal("capture not exact")
	}
	return report
}

func TestMaintenanceRepairPreservesFacts(t *testing.T) {
	for _, bucket := range []string{boltimage.PayloadABucket, boltimage.PayloadBBucket} {
		t.Run(bucket, func(t *testing.T) {
			path, a, b, before := maintenanceFixture(t)
			id := repository.ID(a.Raw)
			// A decodable altered copy must still fail its exact-byte digest.
			encoded, err := recordcodec.EncodeRecord(id, a)
			if err != nil {
				t.Fatal(err)
			}
			altered := bytes.Replace(encoded.Payload, []byte(`"PolicyDigest":""`), []byte(`"PolicyDigest":"altered"`), 1)
			if bytes.Equal(altered, encoded.Payload) {
				t.Fatal("fixture did not alter payload")
			}
			damageCopy(t, path, id, bucket, altered)
			report := inspected(t, path)
			if !reflect.DeepEqual(report.Repairable, []credential.ID{id}) {
				t.Fatal(report)
			}
			receipt, err := Repair(path, report.Manifest, string(id))
			if err != nil {
				t.Fatal(err)
			}
			repaired := fileBytes(t, path)
			again, err := Repair(path, report.Manifest, string(id))
			if err != nil || again != receipt {
				t.Fatal(again, receipt, err)
			}
			assertFileBytes(t, path, repaired)
			after := maintenanceInventory(t, path)
			delete(after, boltimage.ReceiptsBucket)
			delete(before, boltimage.ReceiptsBucket)
			if !reflect.DeepEqual(before, after) {
				t.Fatal("repair changed non-target facts or good bytes")
			}
			if err := Verify(path); err != nil {
				t.Fatal(err)
			}
			assertFileBytes(t, path, repaired)
			repo, err := bolt.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := repo.Close(); err != nil {
					t.Error(err)
				}
			}()
			for _, want := range []credential.Record{a, b} {
				got, err := repo.Get(t.Context(), repository.ID(want.Raw))
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatal(got, want, err)
				}
			}
			for _, is := range []issuance.ID{"pending-end", "acked-end", "complete-end"} {
				if _, err := repo.Add(t.Context(), nil, wallet.GrantWrite{}, is); !errors.Is(err, issuance.ErrTransition) {
					t.Fatal("empty stale Add lost terminal fence", err)
				}
				if _, err := repo.Add(t.Context(), []credential.Record{a}, wallet.GrantWrite{}, is); !errors.Is(err, issuance.ErrTransition) {
					t.Fatal("stale Add lost terminal fence", err)
				}
			}
		})
	}
}

func TestMaintenancePhysicalGuardAndMultipleTargets(t *testing.T) {
	path, a, b, _ := maintenanceFixture(t)
	aid, bid := repository.ID(a.Raw), repository.ID(b.Raw)
	damageCopy(t, path, aid, boltimage.PayloadABucket, nil)
	damageCopy(t, path, bid, boltimage.PayloadBBucket, []byte("{"))
	report := inspected(t, path)
	receipt, err := Repair(path, report.Manifest, string(aid))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(path); !errors.Is(err, credential.ErrSchema) {
		t.Fatal("Verify accepted remaining damage", err)
	}
	before := fileBytes(t, path)
	if _, err := Repair(path, report.Manifest, string(bid)); !errors.Is(err, wallet.ErrConflict) {
		t.Fatal("second target reused incident", err)
	}
	assertFileBytes(t, path, before)
	if retry, err := Repair(path, report.Manifest, string(aid)); err != nil || retry != receipt {
		t.Fatal(retry, err)
	}
	fresh := inspected(t, path)
	if _, err := Repair(path, fresh.Manifest, string(bid)); err != nil {
		t.Fatal(err)
	}
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
}

func TestMaintenanceUnrelatedWriteRefusesPhysicalStaleness(t *testing.T) {
	path, a, _, _ := maintenanceFixture(t)
	id := repository.ID(a.Raw)
	damageCopy(t, path, id, boltimage.PayloadABucket, nil)
	report := inspected(t, path)
	maintenanceRaw(t, path, func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(boltimage.GrantKeysBucket)).Put([]byte("unrelated-pending-key"), []byte{1})
	})
	before := fileBytes(t, path)
	if _, err := Repair(path, report.Manifest, string(id)); !errors.Is(err, wallet.ErrConflict) {
		t.Fatal(err)
	}
	assertFileBytes(t, path, before)
	if len(maintenanceInventory(t, path)[boltimage.ReceiptsBucket].Values) != 0 {
		t.Fatal("stale repair created receipt")
	}
}

func TestMaintenanceReceiptTuple(t *testing.T) {
	for _, field := range []string{"incident", "namespace", "id", "added_version", "version", "codec", "digest"} {
		t.Run(field, func(t *testing.T) {
			path, a, b, _ := maintenanceFixture(t)
			id := repository.ID(a.Raw)
			damageCopy(t, path, id, boltimage.PayloadABucket, nil)
			report := inspected(t, path)
			receipt, err := Repair(path, report.Manifest, string(id))
			if err != nil {
				t.Fatal(err)
			}
			changed := receipt
			switch field {
			case "incident":
				changed.Incident = strings.Repeat("a", 64)
			case "namespace":
				changed.Namespace = strings.Repeat("a", 32)
			case "id":
				changed.ID = repository.ID(b.Raw)
			case "added_version":
				changed.AddedVersion--
			case "version":
				changed.Version++
			case "codec":
				changed.Codec = "future"
			case "digest":
				changed.Digest = strings.Repeat("a", 64)
			}
			if changed.AddedVersion == 0 {
				t.Fatal("fixture version must permit independent AddedVersion mutation")
			}
			maintenanceRaw(t, path, func(tx *bbolt.Tx) error {
				raw, err := json.Marshal(changed)
				if err != nil {
					return err
				}
				return tx.Bucket([]byte(boltimage.ReceiptsBucket)).Put([]byte(receipt.Incident+":"+string(id)), raw)
			})
			before := fileBytes(t, path)
			if field == "incident" || field == "id" {
				if err := Verify(path); !errors.Is(err, credential.ErrSchema) {
					t.Fatal("Verify accepted mismatched receipt key/value", field, err)
				}
				assertFileBytes(t, path, before)
				reopened, err := bolt.Open(path)
				if reopened != nil {
					if err := reopened.Close(); err != nil {
						t.Error(err)
					}
				}
				if reopened != nil || !errors.Is(err, credential.ErrSchema) {
					t.Fatal("Open accepted mismatched receipt key/value", field, err)
				}
				assertFileBytes(t, path, before)
				if _, err := Repair(path, report.Manifest, string(id)); !errors.Is(err, credential.ErrSchema) {
					t.Fatal("repair accepted invalid receipt structure", field, err)
				}
			} else if _, err := Repair(path, report.Manifest, string(id)); !errors.Is(err, wallet.ErrConflict) {
				t.Fatal("receipt comparator did not refuse", field, err)
			}
			assertFileBytes(t, path, before)
		})
	}
}

func TestMaintenanceReceiptGeneration(t *testing.T) {
	for _, change := range []string{"equal-payload-put", "added-only", "delete-reimport", "delete"} {
		t.Run(change, func(t *testing.T) {
			path, a, _, _ := maintenanceFixture(t)
			id := repository.ID(a.Raw)
			damageCopy(t, path, id, boltimage.PayloadABucket, nil)
			report := inspected(t, path)
			if _, err := Repair(path, report.Manifest, string(id)); err != nil {
				t.Fatal(err)
			}
			if change == "added-only" {
				maintenanceRaw(t, path, func(tx *bbolt.Tx) error {
					raw := tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id))
					e, err := recordcodec.DecodeEnvelope(id, raw)
					if err != nil {
						return err
					}
					e.AddedVersion--
					next, err := json.Marshal(e)
					if err != nil {
						return err
					}
					return tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(id), next)
				})
			} else {
				repo, err := bolt.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				if change == "equal-payload-put" {
					_, err = repo.Put(t.Context(), a, a.Version)
				} else {
					err = repo.Delete(t.Context(), id, a.AddedVersion)
					if err == nil && change == "delete-reimport" {
						a.Version, a.AddedVersion = 0, 0
						_, err = repo.Add(t.Context(), []credential.Record{a}, wallet.GrantWrite{}, "")
					}
				}
				if err := errors.Join(err, repo.Close()); err != nil {
					t.Fatal(err)
				}
			}
			before := fileBytes(t, path)
			if _, err := Repair(path, report.Manifest, string(id)); !errors.Is(err, wallet.ErrConflict) {
				t.Fatal("stale incarnation retried", change, err)
			}
			assertFileBytes(t, path, before)
		})
	}
}

func TestMaintenanceUnsupportedDamage(t *testing.T) {
	for _, fault := range []string{"both", "envelope", "missing-envelope-field", "namespace", "receipt", "terminal", "grant", "nested", "orphan", "missing-bucket", "invalid-reference"} {
		t.Run(fault, func(t *testing.T) {
			path, a, _, _ := maintenanceFixture(t)
			id := repository.ID(a.Raw)
			damageCopy(t, path, id, boltimage.PayloadABucket, nil)
			maintenanceRaw(t, path, func(tx *bbolt.Tx) error {
				switch fault {
				case "both":
					e, err := recordcodec.DecodeEnvelope(id, tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id)))
					if err != nil {
						return err
					}
					return tx.Bucket([]byte(boltimage.PayloadBBucket)).Delete([]byte(e.PayloadSHA256))
				case "envelope":
					return tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(id), []byte("{"))
				case "missing-envelope-field":
					var fields map[string]json.RawMessage
					if err := json.Unmarshal(tx.Bucket([]byte(boltimage.RecordsBucket)).Get([]byte(id)), &fields); err != nil {
						return err
					}
					delete(fields, "version")
					raw, err := json.Marshal(fields)
					if err != nil {
						return err
					}
					return tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(id), raw)
				case "namespace":
					return tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.NamespaceKey), []byte("wrong"))
				case "receipt":
					return tx.Bucket([]byte(boltimage.ReceiptsBucket)).Put([]byte("invalid"), []byte("{}"))
				case "terminal":
					return tx.Bucket([]byte(boltimage.EndsBucket)).Put([]byte("pending-end"), []byte("{}"))
				case "grant":
					return tx.Bucket([]byte(boltimage.GrantsBucket)).Put([]byte("live-grant"), []byte("{}"))
				case "nested":
					_, err := tx.Bucket([]byte(boltimage.PayloadBBucket)).CreateBucket([]byte("nested"))
					return err
				case "orphan":
					return tx.Bucket([]byte(boltimage.PayloadABucket)).Put([]byte("orphan"), []byte("{}"))
				case "missing-bucket":
					return tx.DeleteBucket([]byte(boltimage.PayloadBBucket))
				case "invalid-reference":
					return tx.Bucket([]byte(boltimage.GrantsBucket)).Put([]byte("foreign"), []byte(`{"ID":"foreign","KeyID":"","Datasets":["absent"],"Value":"eA==","Version":1}`))
				}
				return nil
			})
			before := fileBytes(t, path)
			dir := filepath.Join(t.TempDir(), "incident")
			report, err := Inspect(path, dir)
			if !errors.Is(err, credential.ErrSchema) || report.Manifest != "" || len(report.Repairable) != 0 {
				t.Fatal(report, err)
			}
			assertFileBytes(t, path, before)
			if !bytes.Equal(fileBytes(t, filepath.Join(dir, "original.db")), before) {
				t.Fatal("lost original")
			}
			if err := Verify(path); !errors.Is(err, credential.ErrSchema) {
				t.Fatal(err)
			}
			assertFileBytes(t, path, before)
		})
	}
}

func TestMaintenanceMissingHistoricalRowOutsideGuarantee(t *testing.T) {
	path, _, _, _ := maintenanceFixture(t)
	maintenanceRaw(t, path, func(tx *bbolt.Tx) error { return tx.Bucket([]byte(boltimage.EndsBucket)).Delete([]byte("acked-end")) })
	// No independent completeness authority can detect this structurally valid historical loss.
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
}

func TestMaintenanceIncidentValidation(t *testing.T) {
	for _, fault := range []string{"manifest-field", "manifest-duplicate", "manifest-hash", "original-hash", "namespace", "existing-evidence", "missing-parent", "permissions"} {
		t.Run(fault, func(t *testing.T) {
			path, a, _, _ := maintenanceFixture(t)
			id := repository.ID(a.Raw)
			damageCopy(t, path, id, boltimage.PayloadABucket, nil)
			report := inspected(t, path)
			before := fileBytes(t, path)
			raw := fileBytes(t, report.Manifest)
			switch fault {
			case "manifest-field":
				raw = []byte(`{"manifest_version":1}`)
			case "manifest-duplicate":
				raw = append(raw[:len(raw)-1], []byte(`,"schema":"5"}`)...)
			case "manifest-hash":
				raw = bytes.Replace(raw, []byte(`"image_sha256":"`), []byte(`"image_sha256":"x`), 1)
			case "original-hash":
				image := filepath.Join(filepath.Dir(report.Manifest), "original.db")
				file, err := os.OpenFile(image, os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, err = file.WriteAt([]byte{255}, 0)
				if err := errors.Join(err, file.Close()); err != nil {
					t.Fatal(err)
				}
			case "namespace":
				raw = bytes.Replace(raw, []byte(`"namespace":"`), []byte(`"namespace":"a`), 1)
			case "existing-evidence":
				if _, err := Inspect(path, filepath.Dir(report.Manifest)); !errors.Is(err, wallet.ErrConfig) {
					t.Fatal(err)
				}
				return
			case "missing-parent":
				dir := filepath.Join(t.TempDir(), "missing", "incident")
				if _, err := Inspect(path, dir); err == nil {
					t.Fatal("created ancestors")
				}
				if _, err := os.Stat(filepath.Dir(dir)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
				return
			case "permissions":
				if runtime.GOOS == "windows" {
					t.Skip("native DACL case owned by platform test")
				}
				if err := os.Chmod(report.Manifest, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(raw, fileBytes(t, report.Manifest)) {
				if err := os.WriteFile(report.Manifest, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := Repair(path, report.Manifest, string(id)); err == nil {
				t.Fatal("accepted damaged incident", fault)
			}
			assertFileBytes(t, path, before)
		})
	}
}

func TestMaintenancePathGuards(t *testing.T) {
	for _, kind := range []string{"missing", "zero", "symlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "store.db")
			switch kind {
			case "zero":
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				original := filepath.Join(dir, "real.db")
				repo, err := bolt.Open(original)
				if err != nil {
					t.Fatal(err)
				}
				if err := repo.Close(); err != nil {
					t.Error(err)
				}
				if err := os.Symlink(original, path); err != nil {
					t.Skip(err)
				}
			case "directory":
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := Verify(path); err == nil {
				t.Fatal("Verify accepted", kind)
			}
			if report, err := Inspect(path, filepath.Join(dir, "incident")); err == nil || report.Manifest != "" || len(report.Repairable) != 0 {
				t.Fatal(report, err)
			}
			if _, err := Repair(path, filepath.Join(dir, "manifest.json"), "bad-id"); !errors.Is(err, wallet.ErrConfig) {
				t.Fatal(err)
			}
			if kind == "missing" {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("created missing file", err)
				}
			}
			if kind == "zero" {
				if info, err := os.Stat(path); err != nil || info.Size() != 0 {
					t.Fatal("initialized zero file", info, err)
				}
			}
		})
	}
	if _, err := Repair("missing", "missing", "="); !errors.Is(err, wallet.ErrConfig) {
		t.Fatal(err)
	}
}

var maintenanceBuild struct {
	sync.Once
	path string
	err  error
}

func maintenanceBinary(t *testing.T) string {
	t.Helper()
	maintenanceBuild.Do(func() {
		dir, err := os.MkdirTemp("", "wallet-maintenance-command-")
		if err != nil {
			maintenanceBuild.err = err
			return
		}
		maintenanceBuild.path = filepath.Join(dir, "convert")
		if runtime.GOOS == "windows" {
			maintenanceBuild.path += ".exe"
		}
		cmd := exec.Command("go", "build", "-o", maintenanceBuild.path, "../cmd/maintain")
		out, err := cmd.CombinedOutput()
		if err != nil {
			maintenanceBuild.err = fmt.Errorf("build: %w: %s", err, out)
		}
	})
	if maintenanceBuild.err != nil {
		t.Fatal(maintenanceBuild.err)
	}
	return maintenanceBuild.path
}

func maintenanceCommand(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command(maintenanceBinary(t), args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if strings.Contains(stdout.String()+stderr.String(), "synthetic-") {
		t.Fatal("command disclosed stored bytes")
	}
	t.Logf("command %v exit=%v stdout=%s stderr=%s", args, err, &stdout, &stderr)
	return stdout.Bytes(), err
}

func TestMaintenanceActualCommand(t *testing.T) {
	path, a, _, _ := maintenanceFixture(t)
	id := repository.ID(a.Raw)
	damageCopy(t, path, id, boltimage.PayloadABucket, nil)
	before := fileBytes(t, path)
	dir := filepath.Join(t.TempDir(), "incident")
	raw, err := maintenanceCommand(t, "inspect", "-store", path, "-evidence", dir)
	if err == nil {
		t.Fatal("unresolved inspection exit0")
	}
	var report struct {
		Result Inspection
		Error  string
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.Result.Manifest == "" || !reflect.DeepEqual(report.Result.Repairable, []credential.ID{id}) {
		t.Fatal(report)
	}
	assertFileBytes(t, path, before)
	first, err := maintenanceCommand(t, "repair", "-store", path, "-incident", report.Result.Manifest, "-id", string(id))
	if err != nil {
		t.Fatal(err)
	}
	// Discard the first result at the process boundary; retry must read the same committed receipt.
	after := fileBytes(t, path)
	second, err := maintenanceCommand(t, "repair", "-store", path, "-incident", report.Result.Manifest, "-id", string(id))
	if err != nil || !bytes.Equal(first, second) {
		t.Fatal(string(first), string(second), err)
	}
	assertFileBytes(t, path, after)
	if _, err := maintenanceCommand(t, "verify", "-store", path); err != nil {
		t.Fatal(err)
	}
	assertFileBytes(t, path, after)
}

// damageFreelist marks a live root page free without changing logical rows or meta checksums.
func damageFreelist(t *testing.T, path string) {
	t.Helper()
	raw := fileBytes(t, path)
	pageSize := int(binary.LittleEndian.Uint32(raw[24:28]))
	meta := raw[16:80]
	if binary.LittleEndian.Uint64(raw[pageSize+16+48:pageSize+16+56]) > binary.LittleEndian.Uint64(meta[48:56]) {
		meta = raw[pageSize+16 : pageSize+80]
	}
	root := binary.LittleEndian.Uint64(meta[16:24])
	free := binary.LittleEndian.Uint64(meta[32:40])
	offset := int(free) * pageSize
	count := binary.LittleEndian.Uint16(raw[offset+10 : offset+12])
	if count == 0 || count == 65535 {
		t.Fatal("fixture requires compact nonempty freelist", count)
	}
	binary.LittleEndian.PutUint64(raw[offset+16:offset+24], root)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMaintenanceStructuralRefusal(t *testing.T) {
	for _, fault := range []string{"live-free", "truncate"} {
		t.Run(fault, func(t *testing.T) {
			path, a, _, _ := maintenanceFixture(t)
			damageCopy(t, path, repository.ID(a.Raw), boltimage.PayloadABucket, nil)
			if fault == "live-free" {
				damageFreelist(t, path)
			} else {
				raw := fileBytes(t, path)
				if err := os.Truncate(path, int64(len(raw)/3)); err != nil {
					t.Fatal(err)
				}
			}
			before := fileBytes(t, path)
			dir := filepath.Join(t.TempDir(), "incident")
			raw, err := maintenanceCommand(t, "inspect", "-store", path, "-evidence", dir)
			if err == nil {
				t.Fatal("structural damage eligible", string(raw))
			}
			var report struct{ Result Inspection }
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &report); err != nil {
					t.Fatal(err)
				}
			}
			if report.Result.Manifest != "" || len(report.Result.Repairable) != 0 {
				t.Fatal(report)
			}
			assertFileBytes(t, path, before)
			if !bytes.Equal(fileBytes(t, filepath.Join(dir, "original.db")), before) {
				t.Fatal("structural fault lost capture")
			}
			if _, err := maintenanceCommand(t, "verify", "-store", path); err == nil {
				t.Fatal("Verify ignored structural damage")
			}
			assertFileBytes(t, path, before)
		})
	}
}

func TestMaintenanceRetryChecksStructure(t *testing.T) {
	path, a, _, _ := maintenanceFixture(t)
	id := repository.ID(a.Raw)
	damageCopy(t, path, id, boltimage.PayloadABucket, nil)
	report := inspected(t, path)
	if _, err := Repair(path, report.Manifest, string(id)); err != nil {
		t.Fatal(err)
	}
	damageFreelist(t, path)
	before := fileBytes(t, path)
	if _, err := maintenanceCommand(t, "repair", "-store", path, "-incident", report.Manifest, "-id", string(id)); err == nil {
		t.Fatal("receipt skipped structural check")
	}
	assertFileBytes(t, path, before)
}

func TestMaintenanceOriginalHash(t *testing.T) {
	path, a, _, _ := maintenanceFixture(t)
	damageCopy(t, path, repository.ID(a.Raw), boltimage.PayloadABucket, nil)
	report := inspected(t, path)
	raw := fileBytes(t, report.Manifest)
	var manifest boltimage.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	image := fileBytes(t, filepath.Join(filepath.Dir(report.Manifest), "original.db"))
	if manifest.ImageSHA256 != fmt.Sprintf("%x", sha256.Sum256(image)) || manifest.ImageBytes != int64(len(image)) {
		t.Fatal(manifest)
	}
}

// TestMaintenanceProtocolFixture is an external-process fixture driver, never a production fault hook.
func TestMaintenanceProtocolFixture(t *testing.T) {
	dir := os.Getenv("WALLET_PROTOCOL_FIXTURE")
	if dir == "" {
		t.Skip("external protocol fixture driver")
	}
	path := filepath.Join(dir, "store.db")
	action := os.Getenv("WALLET_PROTOCOL_ACTION")
	switch action {
	case "seed":
		_, a, _, _ := maintenanceFixtureAt(t, path)
		id := repository.ID(a.Raw)
		damageCopy(t, path, id, boltimage.PayloadABucket, nil)
		report, err := Inspect(path, filepath.Join(dir, "incident"))
		if !errors.Is(err, credential.ErrSchema) || report.Manifest == "" {
			t.Fatal(report, err)
		}
		raw, err := json.Marshal(struct {
			ID       credential.ID                       `json:"id"`
			Manifest string                              `json:"manifest"`
			Facts    map[string]imagetest.BucketContents `json:"facts"`
		}{id, report.Manifest, maintenanceInventory(t, path)})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "seed.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	case "old-state":
		var seed struct {
			Facts map[string]imagetest.BucketContents `json:"facts"`
		}
		if err := json.Unmarshal(fileBytes(t, filepath.Join(dir, "seed.json")), &seed); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(seed.Facts, maintenanceInventory(t, path)) {
			t.Fatal("pre-meta crash changed logical inventory or receipt")
		}
	case "snapshot":
		raw, err := json.Marshal(maintenanceInventory(t, path))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "snapshot.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	case "compete":
		maintenanceRaw(t, path, func(tx *bbolt.Tx) error {
			return tx.Bucket([]byte(boltimage.GrantKeysBucket)).Put([]byte("competing-writer"), []byte{1})
		})
	default:
		t.Fatal("unknown fixture action", action)
	}
}

func TestMaintenanceDiagnosticsRetainCause(t *testing.T) {
	path, a, _, _ := maintenanceFixture(t)
	damageCopy(t, path, repository.ID(a.Raw), boltimage.PayloadABucket, []byte("{"))
	report, err := Inspect(path, filepath.Join(t.TempDir(), "incident"))
	var syntax *json.SyntaxError
	if report.Manifest == "" || !errors.Is(err, credential.ErrSchema) || !errors.As(err, &syntax) {
		t.Fatal("inspection lost original decoder cause", report, err)
	}
	if err := Verify(path); !errors.Is(err, credential.ErrSchema) || !errors.As(err, &syntax) {
		t.Fatal("verification lost original decoder cause", err)
	}
	if strings.Contains(err.Error(), "Raw") || strings.Contains(err.Error(), "synthetic") {
		t.Fatal("unsafe diagnostic", err)
	}
}
