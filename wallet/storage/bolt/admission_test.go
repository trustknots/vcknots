//go:build !wasip1

package bolt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"

	"go.etcd.io/bbolt"
)

var epoch = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

const hour = time.Hour

func at(t time.Time) func() time.Time { return func() time.Time { return t } }

func retryID(n byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)) }

func rec(raw string, dataset credential.DatasetID, bound string) credential.Record {
	return credential.Record{
		Schema: credential.RecordSchema, Raw: []byte(raw), Dataset: dataset, BoundKey: bound,
		Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}},
	}
}

func createImage(t *testing.T) (*Repository, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "successor.db")
	r, err := createSuccessor(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDB(t, r.db) })
	return r, path
}

func reopen(t *testing.T, r *Repository, path string) *Repository {
	t.Helper()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := openSuccessor(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDB(t, again.db) })
	return again
}

func fileHash(t *testing.T, path string) [32]byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(raw)
}

// snapshot reads both states of the image without the format check, so a
// test can compare images that the successor route refuses.
func snapshot(t *testing.T, r *Repository) (repository.State, repository.AdmissionState) {
	t.Helper()
	var s repository.State
	var a repository.AdmissionState
	if err := r.db.View(func(tx *bbolt.Tx) error {
		var err error
		if s, err = boltimage.LoadSnapshot(tx, loadRecord); err != nil {
			return err
		}
		a, err = boltimage.LoadAdmission(tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return s, a
}

func allocate(t *testing.T, r *Repository, request storage.CreationRequest, now time.Time) repository.Decision {
	t.Helper()
	decision, _, err := r.allocateAdmission(t.Context(), at(now), 0, request, storage.AdmissionPolicy{})
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	return decision
}

func initial(t *testing.T, r *Repository, n byte, notAfter time.Time) storage.CreationRequest {
	t.Helper()
	namespace, err := r.namespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return storage.CreationRequest{Namespace: namespace, RetryID: retryID(n), NotAfter: notAfter, Kind: storage.AdmissionInitial}
}

// One Update writes the reservation's data version and the admission rows, an
// Add writes records, grant and receipt together, and a decision with a nil
// Store keeps the data version. All of it reads back after reopening.
func TestSuccessorCommitsStoreAndAdmissionTogether(t *testing.T) {
	r, path := createImage(t)
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
	s, a := snapshot(t, r)
	if s.Version != 1 || a.Allocator != 1 || a.Reservations[admission.GrantID].Version != 1 || len(a.Creations) != 1 || !a.HighTime.Equal(epoch) {
		t.Fatalf("after allocation: version %d, admission %+v", s.Version, a)
	}
	grant := storage.GrantWrite{ID: admission.GrantID, KeyID: "dpop", Value: []byte("token")}
	result, err := r.addAdmitted(ctx, at(epoch.Add(time.Minute)), 0, admission.Ref, []credential.Record{rec("one", "d1", "h1")}, grant, "child-1")
	if err != nil || result.Outcome != repository.AddCommitted || result.GrantVersion == 0 {
		t.Fatalf("add = %+v, %v", result, err)
	}
	s, a = snapshot(t, r)
	if len(s.Records) != 1 || s.Grants[admission.GrantID].Version != result.GrantVersion || len(a.Reservations) != 0 || a.Admissions[admission.Ref.ID].Adds["child-1"].GrantVersion != result.GrantVersion {
		t.Fatalf("after add: store %+v admission %+v", s, a)
	}
	version := s.Version
	decision, err := r.updateAdmissionStatus(ctx, at(epoch.Add(2*time.Minute)), 0, admission.Ref)
	if err != nil || decision.Disposition() != repository.DispositionNormal {
		t.Fatalf("admit = %+v, %v", decision, err)
	}
	r = reopen(t, r, path)
	s, a = snapshot(t, r)
	if s.Version != version || !a.HighTime.Equal(epoch.Add(2*time.Minute)) {
		t.Fatalf("a nil Store changed the data version or lost the time: %d != %d, %v", s.Version, version, a.HighTime)
	}
	receipt, ok, err := r.lookupAddReceipt(ctx, admission.Ref, "child-1")
	if err != nil || !ok || receipt.GrantID != admission.GrantID || len(receipt.Credentials) != 1 {
		t.Fatalf("receipt after reopen = %+v, %v, %v", receipt, ok, err)
	}
}

// The first expiry commits with its high time before the caller sees it, so a
// lost reply, a reopened file or a rolled-back clock all read the same result.
func TestSuccessorCommitsExpiryBeforeReturning(t *testing.T) {
	r, path := createImage(t)
	ctx := t.Context()
	request := initial(t, r, 1, epoch.Add(hour))
	admission := allocate(t, r, request, epoch).Result().Admission
	before, _ := snapshot(t, r)
	if _, err := r.updateAdmissionStatus(ctx, at(admission.Deadline), 0, admission.Ref); err != nil {
		t.Fatal(err) // The reply is dropped: only the committed state answers below.
	}
	r = reopen(t, r, path)
	observation, err := r.getAdmission(ctx, admission.Ref)
	if err != nil || observation.Status != storage.AdmissionExpired {
		t.Fatalf("lookup after lost reply = %+v, %v", observation, err)
	}
	retried, outcome, err := r.allocateAdmission(ctx, at(epoch), 0, request, storage.AdmissionPolicy{})
	if err != nil || outcome != repository.CreationIdentical || retried.Result().Admission.Ref != admission.Ref || retried.Result().Status != storage.AdmissionExpired {
		t.Fatalf("creation retry = %+v, %v, %v", retried, outcome, err)
	}
	result, err := r.addAdmitted(ctx, at(epoch), 0, admission.Ref, []credential.Record{rec("one", "d1", "h1")}, storage.GrantWrite{}, "child-1")
	if err != nil || result.Outcome != repository.AddExpired {
		t.Fatalf("add with a rolled-back clock = %+v, %v", result, err)
	}
	after, a := snapshot(t, r)
	if after.Version != before.Version || len(after.Records) != 0 || !a.HighTime.Equal(admission.Deadline) {
		t.Fatalf("expiry wrote data: version %d -> %d, records %d, high %v", before.Version, after.Version, len(after.Records), a.HighTime)
	}
}

// After a lost reply the committed Add receipt and refresh version answer an
// exact retry, also after an unrelated write moved the data version.
func TestSuccessorReplaysReceiptsAfterOtherWrites(t *testing.T) {
	r, path := createImage(t)
	ctx := t.Context()
	now := at(epoch.Add(time.Minute))
	first := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
	grant := storage.GrantWrite{ID: first.GrantID, KeyID: "dpop", Value: []byte("token")}
	records := []credential.Record{rec("one", "d1", "h1")}
	committed, err := r.addAdmitted(ctx, now, 0, first.Ref, records, grant, "child-1")
	if err != nil {
		t.Fatal(err)
	}
	namespace := mustNamespace(t, r)
	refresh := allocate(t, r, storage.CreationRequest{Namespace: namespace, RetryID: retryID(2), NotAfter: epoch.Add(hour), Kind: storage.AdmissionRefresh, Dataset: "d1"}, epoch.Add(time.Minute)).Result().Admission
	update := storage.GrantUpdate{ID: refresh.GrantID, Value: []byte("rotated"), Expect: refresh.GrantVersion, ExpectDatasets: refresh.GrantDatasets}
	version, err := r.putAdmittedRefreshGrant(ctx, now, 0, refresh.Ref, update)
	if err != nil || version <= refresh.GrantVersion {
		t.Fatalf("refresh = %d, %v", version, err)
	}
	other := allocate(t, r, initial(t, r, 3, epoch.Add(hour)), epoch.Add(time.Minute)).Result().Admission
	if _, err := r.addAdmitted(ctx, now, 0, other.Ref, []credential.Record{rec("two", "d2", "h2")}, storage.GrantWrite{}, "child-2"); err != nil {
		t.Fatal(err)
	}
	r = reopen(t, r, path)
	replayed, err := r.addAdmitted(ctx, now, 0, first.Ref, records, grant, "child-1")
	if err != nil || replayed.Outcome != repository.AddReplayed || replayed.GrantVersion != committed.GrantVersion {
		t.Fatalf("add replay = %+v, %v (committed %+v)", replayed, err, committed)
	}
	again, err := r.putAdmittedRefreshGrant(ctx, now, 0, refresh.Ref, update)
	if err != nil || again != version {
		t.Fatalf("refresh replay = %d, %v (committed %d)", again, err, version)
	}
	changed := update
	changed.Value = []byte("other")
	if _, err := r.putAdmittedRefreshGrant(ctx, now, 0, refresh.Ref, changed); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("a different refresh = %v", err)
	}
}

// A decision whose store change applies but whose admission rows are invalid
// rolls back the whole Update, and so does a refusal or a stale writer.
func TestSuccessorFailureLeavesFileUnchanged(t *testing.T) {
	r, path := createImage(t)
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
	hash := fileHash(t, path)
	inconsistent := func(a repository.AdmissionState, s repository.State, _ repository.Txn) (repository.AdmittedChange, error) {
		record := rec("one", "d1", "")
		record.Version, record.AddedVersion = s.Version+1, s.Version+1
		row := a.Admissions[admission.Ref.ID]
		row.Status = storage.AdmissionExpired // Expired before its deadline: no decision leaves this.
		return repository.AdmittedChange{
			Store:     &repository.Change{Records: map[credential.ID]*credential.Record{repository.ID(record.Raw): &record}, Version: s.Version + 1},
			Admission: repository.AdmissionChange{Admissions: map[string]*repository.AdmissionRow{admission.Ref.ID: &row}},
		}, nil
	}
	if err := r.transactAdmission(ctx, at(epoch), 0, inconsistent); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("inconsistent change = %v", err)
	}
	if _, err := r.addAdmitted(ctx, at(epoch), 1, admission.Ref, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, "child-1"); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("stale writer = %v", err)
	}
	if _, err := r.addAdmitted(ctx, at(epoch), 0, issuance.AdmissionRef{Namespace: admission.Ref.Namespace, ID: "a/9"}, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, "child-1"); !errors.Is(err, storage.ErrAdmissionClosed) {
		t.Fatalf("unknown admission = %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := r.updateAdmissionStatus(canceled, at(admission.Deadline), 0, admission.Ref); !errors.Is(err, porterr.ErrUnavailable) {
		t.Fatalf("canceled = %v", err)
	}
	if fileHash(t, path) != hash {
		t.Fatal("a refused decision changed the file")
	}
}

// A damaged snapshot refuses every admission decision before it writes.
func TestSuccessorRefusesDamagedSnapshotUnchanged(t *testing.T) {
	put := func(bucket, key string, value []byte) func(*bbolt.Tx) error {
		return func(tx *bbolt.Tx) error { return tx.Bucket([]byte(bucket)).Put([]byte(key), value) }
	}
	for name, damage := range map[string]func(admission storage.Admission) func(*bbolt.Tx) error{
		"noncanonical row": func(admission storage.Admission) func(*bbolt.Tx) error {
			return func(tx *bbolt.Tx) error {
				raw := tx.Bucket([]byte(boltimage.AdmissionsBucket)).Get([]byte(admission.Ref.ID))
				return put(boltimage.AdmissionsBucket, admission.Ref.ID, append([]byte(" "), raw...))(tx)
			}
		},
		"row from another namespace": func(admission storage.Admission) func(*bbolt.Tx) error {
			return func(tx *bbolt.Tx) error {
				raw := tx.Bucket([]byte(boltimage.AdmissionsBucket)).Get([]byte(admission.Ref.ID))
				return put(boltimage.AdmissionsBucket, admission.Ref.ID, bytes.Replace(raw, []byte(admission.Ref.Namespace), bytes.Repeat([]byte("0"), 32), 1))(tx)
			}
		},
		"memo without its row": func(storage.Admission) func(*bbolt.Tx) error {
			return func(tx *bbolt.Tx) error { return tx.Bucket([]byte(boltimage.AdmissionsBucket)).Delete([]byte("a/1")) }
		},
		"allocator behind a row": func(storage.Admission) func(*bbolt.Tx) error {
			return func(tx *bbolt.Tx) error { return tx.Bucket([]byte(boltimage.AdmissionsBucket)).SetSequence(0) }
		},
		"high time behind an origin": func(storage.Admission) func(*bbolt.Tx) error {
			return put(boltimage.MetadataBucket, boltimage.AdmissionHighTimeKey, []byte(epoch.Add(-time.Second).Format(time.RFC3339Nano)))
		},
		"short writer generation": func(storage.Admission) func(*bbolt.Tx) error {
			return put(boltimage.MetadataBucket, boltimage.AdmissionGenerationKey, []byte{0})
		},
		"data version behind stored rows": func(admission storage.Admission) func(*bbolt.Tx) error {
			return func(tx *bbolt.Tx) error { return tx.Bucket([]byte(boltimage.MetadataBucket)).SetSequence(0) }
		},
		"one payload copy differs": func(storage.Admission) func(*bbolt.Tx) error {
			return func(tx *bbolt.Tx) error {
				return tx.Bucket([]byte(boltimage.RecordsBucket)).ForEach(func(id, raw []byte) error {
					e, err := recordcodec.DecodeEnvelope(credential.ID(id), raw)
					if err != nil {
						return err
					}
					return put(boltimage.PayloadBBucket, e.PayloadSHA256, []byte("damaged"))(tx)
				})
			}
		},
		"malformed repair receipt": func(storage.Admission) func(*bbolt.Tx) error {
			return put(boltimage.ReceiptsBucket, "x", []byte("{}"))
		},
		"unknown bucket": func(storage.Admission) func(*bbolt.Tx) error {
			return func(tx *bbolt.Tx) error { _, err := tx.CreateBucket([]byte("unknown")); return err }
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, path := createImage(t)
			ctx := t.Context()
			admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
			if _, err := r.addAdmitted(ctx, at(epoch), 0, admission.Ref, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, "child-1"); err != nil {
				t.Fatal(err)
			}
			next := initial(t, r, 2, epoch.Add(hour))
			if err := r.db.Update(damage(admission)); err != nil {
				t.Fatal(err)
			}
			hash := fileHash(t, path)
			if _, err := r.updateAdmissionStatus(ctx, at(admission.Deadline), 0, admission.Ref); !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("admit on a damaged image = %v", err)
			}
			if _, _, err := r.allocateAdmission(ctx, at(epoch), 0, next, storage.AdmissionPolicy{}); !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("allocate on a damaged image = %v", err)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := openSuccessor(t.Context(), path); !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("reopen of a damaged image = %v", err)
			}
			if fileHash(t, path) != hash {
				t.Fatal("a damaged image changed")
			}
		})
	}
}

// A writer paused inside its Update holds the other one out until it commits,
// so expiry and normal progress are ordered by the commit, not by the clock.
func TestSuccessorSerializesPausedWriters(t *testing.T) {
	type outcome struct {
		add repository.AddResult
		err error
	}
	paused := func(sample time.Time) (func() time.Time, chan struct{}, chan struct{}) {
		inside, release := make(chan struct{}), make(chan struct{})
		return func() time.Time { close(inside); <-release; return sample }, inside, release
	}
	t.Run("expiry first", func(t *testing.T) {
		r, _ := createImage(t)
		ctx := t.Context()
		admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
		clock, inside, release := paused(admission.Deadline)
		expired := make(chan error, 1)
		go func() { _, err := r.updateAdmissionStatus(ctx, clock, 0, admission.Ref); expired <- err }()
		<-inside
		added := make(chan outcome, 1)
		sampled := make(chan struct{})
		go func() {
			result, err := r.addAdmitted(ctx, func() time.Time { close(sampled); return epoch }, 0, admission.Ref, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, "child-1")
			added <- outcome{result, err}
		}()
		select {
		case <-sampled:
			t.Fatal("the second writer entered while the first was paused")
		case <-time.After(100 * time.Millisecond):
		}
		close(release)
		if err := <-expired; err != nil {
			t.Fatal(err)
		}
		if got := <-added; got.err != nil || got.add.Outcome != repository.AddExpired {
			t.Fatalf("add after a committed expiry = %+v", got)
		}
		if s, _ := snapshot(t, r); len(s.Records) != 0 {
			t.Fatal("records written after expiry")
		}
	})
	t.Run("progress first", func(t *testing.T) {
		r, _ := createImage(t)
		ctx := t.Context()
		admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
		clock, inside, release := paused(epoch.Add(time.Minute))
		added := make(chan outcome, 1)
		go func() {
			result, err := r.addAdmitted(ctx, clock, 0, admission.Ref, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, "child-1")
			added <- outcome{result, err}
		}()
		<-inside
		expired := make(chan repository.Decision, 1)
		go func() {
			decision, err := r.updateAdmissionStatus(ctx, at(admission.Deadline), 0, admission.Ref)
			if err != nil {
				t.Error(err)
			}
			expired <- decision
		}()
		close(release)
		if got := <-added; got.err != nil || got.add.Outcome != repository.AddCommitted {
			t.Fatalf("add = %+v", got)
		}
		if decision := <-expired; decision.Result().Status != storage.AdmissionExpired {
			t.Fatalf("admit = %+v", decision)
		}
		receipt, ok, err := r.lookupAddReceipt(ctx, admission.Ref, "child-1")
		if err != nil || !ok || len(receipt.Credentials) != 1 {
			t.Fatalf("receipt after expiry = %+v, %v, %v", receipt, ok, err)
		}
	})
}

// The successor image keeps schema 6's other facts: its namespace survives
// reopening, distinct images get distinct namespaces, and a valid repair
// receipt stays readable beside admission rows.
func TestSuccessorKeepsNamespaceAndReceipts(t *testing.T) {
	r, path := createImage(t)
	other, _ := createImage(t)
	ctx := t.Context()
	namespace, err := r.namespace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if foreign := mustNamespace(t, other); foreign == namespace {
		t.Fatal("two images share a namespace")
	}
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
	receipt, err := json.Marshal(boltimage.Receipt{Incident: hex.EncodeToString(bytes.Repeat([]byte{1}, 32)), Namespace: namespace, ID: credential.ID(retryID(3)), AddedVersion: 1, Version: 1, Codec: "record-v1", Digest: hex.EncodeToString(bytes.Repeat([]byte{2}, 32))})
	if err != nil {
		t.Fatal(err)
	}
	key := hex.EncodeToString(bytes.Repeat([]byte{1}, 32)) + ":" + retryID(3)
	if err := r.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket([]byte(boltimage.ReceiptsBucket)).Put([]byte(key), receipt) }); err != nil {
		t.Fatal(err)
	}
	r = reopen(t, r, path)
	if again := mustNamespace(t, r); again != namespace {
		t.Fatalf("namespace %q became %q", namespace, again)
	}
	if _, err := r.updateAdmissionStatus(ctx, at(epoch.Add(time.Minute)), 0, admission.Ref); err != nil {
		t.Fatal(err)
	}
	if err := r.db.View(func(tx *bbolt.Tx) error {
		if !bytes.Equal(tx.Bucket([]byte(boltimage.ReceiptsBucket)).Get([]byte(key)), receipt) {
			return errors.New("receipt changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	foreign := issuance.AdmissionRef{Namespace: strings32('0'), ID: admission.Ref.ID}
	if _, err := r.updateAdmissionStatus(ctx, at(epoch), 0, foreign); !errors.Is(err, storage.ErrAdmissionClosed) {
		t.Fatalf("foreign namespace = %v", err)
	}
}

func strings32(c byte) string { return string(bytes.Repeat([]byte{c}, 32)) }

// Neither route crosses into the other's format: ordinary Open, schema-6
// methods and incident diagnosis refuse a successor image, and the successor
// route refuses schema 6, legacy, empty and missing files, all unchanged.
func TestFormatsRefuseEachOtherUnchanged(t *testing.T) {
	ctx := t.Context()
	r, path := createImage(t)
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
	// A schema-6 handle, as an older binary holds, refuses the image; the
	// successor handle serves the same methods at the successor format.
	older := &Repository{db: r.db}
	if _, err := older.List(ctx); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("a schema-6 read on a successor image = %v", err)
	}
	if _, err := older.Add(ctx, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, ""); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("a schema-6 write on a successor image = %v", err)
	}
	if err := r.db.View(func(tx *bbolt.Tx) error { _, err := boltimage.Diagnose(tx); return err }); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("diagnosis of a successor image = %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	hash := fileHash(t, path)
	if _, err := Open(path); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("Open of a successor image = %v", err)
	}
	if fileHash(t, path) != hash {
		t.Fatal("Open changed a successor image")
	}
	again, err := openSuccessor(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if observation, err := again.getAdmission(ctx, admission.Ref); err != nil || observation.Status != storage.AdmissionActive {
		t.Fatalf("lookup after a refused Open = %+v, %v", observation, err)
	}
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	current := filepath.Join(dir, "current.db")
	repo, err := Open(current)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Add(ctx, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(dir, "legacy.db")
	db, err := bbolt.Open(legacy, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bbolt.Tx) error { _, err := tx.CreateBucket([]byte("CredentialStorage")); return err }); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path string
		want error
	}{{current, credential.ErrSchema}, {legacy, ErrOldFormat}, {empty, credential.ErrSchema}} {
		hash := fileHash(t, c.path)
		if _, err := openSuccessor(t.Context(), c.path); !errors.Is(err, c.want) {
			t.Fatalf("openSuccessor(%s) = %v, want %v", filepath.Base(c.path), err, c.want)
		}
		if _, err := createSuccessor(t.Context(), c.path); !errors.Is(err, errconfig.ErrConfig) {
			t.Fatalf("createSuccessor(t.Context(), %s) = %v", filepath.Base(c.path), err)
		}
		if fileHash(t, c.path) != hash {
			t.Fatalf("%s changed", filepath.Base(c.path))
		}
	}
	missing := filepath.Join(dir, "missing.db")
	if _, err := openSuccessor(t.Context(), missing); !errors.Is(err, porterr.ErrUnavailable) {
		t.Fatalf("openSuccessor(t.Context(), missing) = %v", err)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("openSuccessor created a file")
	}
}

// The writer generation is read from the image itself, so a captured
// generation that a later cutover replaced is refused at commit.
func TestSuccessorFencesWriterGeneration(t *testing.T) {
	r, _ := createImage(t)
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
	if err := r.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(boltimage.MetadataBucket)).Put([]byte(boltimage.AdmissionGenerationKey), binary.BigEndian.AppendUint64(nil, 2))
	}); err != nil {
		t.Fatal(err)
	}
	before, beforeAdmission := snapshot(t, r)
	if _, err := r.updateAdmissionStatus(ctx, at(admission.Deadline), 0, admission.Ref); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("stale admit = %v", err)
	}
	if _, err := r.addAdmitted(ctx, at(epoch), 0, issuance.AdmissionRef{}, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, ""); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("stale import = %v", err)
	}
	after, afterAdmission := snapshot(t, r)
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(beforeAdmission, afterAdmission) {
		t.Fatal("a stale writer changed the image")
	}
	if _, err := r.addAdmitted(ctx, at(epoch), 2, issuance.AdmissionRef{}, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, ""); err != nil {
		t.Fatalf("current import = %v", err)
	}
}

// A call canceled while another writer holds the Update samples no clock and
// writes nothing once it enters; only a decision that began commits.
func TestSuccessorCanceledWhileWaitingWritesNothing(t *testing.T) {
	r, _ := createImage(t)
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
	inside, release := make(chan struct{}), make(chan struct{})
	first := make(chan error, 1)
	go func() {
		_, err := r.updateAdmissionStatus(ctx, func() time.Time { close(inside); <-release; return epoch.Add(time.Minute) }, 0, admission.Ref)
		first <- err
	}()
	<-inside
	waiting, cancel := context.WithCancel(ctx)
	sampled := make(chan struct{}, 1)
	second := make(chan error, 1)
	go func() {
		_, err := r.updateAdmissionStatus(waiting, func() time.Time { sampled <- struct{}{}; return admission.Deadline }, 0, admission.Ref)
		second <- err
	}()
	time.Sleep(50 * time.Millisecond) // Let the second call block on the writer lock.
	cancel()
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	before, beforeAdmission := snapshot(t, r)
	if err := <-second; !errors.Is(err, porterr.ErrUnavailable) {
		t.Fatalf("canceled while waiting = %v", err)
	}
	after, afterAdmission := snapshot(t, r)
	if len(sampled) != 0 || !reflect.DeepEqual(before, after) || !reflect.DeepEqual(beforeAdmission, afterAdmission) {
		t.Fatal("a canceled call sampled the clock or changed the image")
	}
	if afterAdmission.Admissions[admission.Ref.ID].Status != storage.AdmissionActive || !afterAdmission.HighTime.Equal(epoch.Add(time.Minute)) {
		t.Fatalf("state after the begun decision = %+v", afterAdmission)
	}
}

// lossy returns changes whose rows disagree with the keys or namespace they
// are stored under. No decision makes them; both adapters must refuse them the
// same way instead of letting the stored form repair them.
func lossy(admission storage.Admission) map[string]func(repository.AdmissionState, repository.State, repository.Txn) (repository.AdmittedChange, error) {
	foreign := string(bytes.Repeat([]byte("0"), 32))
	row := func(edit func(*repository.AdmissionRow)) func(repository.AdmissionState, repository.State, repository.Txn) (repository.AdmittedChange, error) {
		return func(a repository.AdmissionState, _ repository.State, _ repository.Txn) (repository.AdmittedChange, error) {
			changed := cloneTestRow(a.Admissions[admission.Ref.ID])
			edit(&changed)
			return repository.AdmittedChange{Admission: repository.AdmissionChange{Admissions: map[string]*repository.AdmissionRow{admission.Ref.ID: &changed}}}, nil
		}
	}
	memo := func(key string, edit func(*repository.CreationMemo)) func(repository.AdmissionState, repository.State, repository.Txn) (repository.AdmittedChange, error) {
		return func(a repository.AdmissionState, _ repository.State, _ repository.Txn) (repository.AdmittedChange, error) {
			var changed repository.CreationMemo
			for _, m := range a.Creations {
				changed = m
			}
			edit(&changed)
			return repository.AdmittedChange{Admission: repository.AdmissionChange{Creations: map[string]*repository.CreationMemo{key: &changed}}}, nil
		}
	}
	return map[string]func(repository.AdmissionState, repository.State, repository.Txn) (repository.AdmittedChange, error){
		"row in a foreign namespace": row(func(r *repository.AdmissionRow) { r.Admission.Ref.Namespace = foreign }),
		"row under another ID":       row(func(r *repository.AdmissionRow) { r.Admission.Ref.ID = "a/7" }),
		"receipt for another child": row(func(r *repository.AdmissionRow) {
			receipt := r.Adds["child-1"]
			receipt.Issuance = "child-2"
			r.Adds["child-1"] = receipt
		}),
		"memo in a foreign namespace": memo(retryID(1), func(m *repository.CreationMemo) { m.Request.Namespace = foreign }),
		"memo under another RetryID":  memo(retryID(9), func(*repository.CreationMemo) {}),
	}
}

func cloneTestRow(row repository.AdmissionRow) repository.AdmissionRow {
	clone := row
	clone.Adds = make(map[issuance.ID]storage.AddReceipt, len(row.Adds))
	for id, receipt := range row.Adds {
		clone.Adds[id] = receipt
	}
	return clone
}

func TestSuccessorRefusesRowsItCannotStoreExactly(t *testing.T) {
	for name, decide := range lossy(storage.Admission{Ref: issuance.AdmissionRef{ID: "a/1"}}) {
		t.Run(name, func(t *testing.T) {
			r, path := createImage(t)
			ctx := t.Context()
			admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
			if _, err := r.addAdmitted(ctx, at(epoch), 0, admission.Ref, []credential.Record{rec("one", "d1", "")}, storage.GrantWrite{}, "child-1"); err != nil {
				t.Fatal(err)
			}
			hash := fileHash(t, path)
			if err := r.transactAdmission(ctx, at(epoch), 0, decide); !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("lossy change = %v", err)
			}
			if fileHash(t, path) != hash {
				t.Fatal("a refused change altered the file")
			}
		})
	}
}

func mustNamespace(t *testing.T, r *Repository) string {
	t.Helper()
	namespace, err := r.namespace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return namespace
}

// closeDB closes a handle a test may already have closed; bbolt allows that.
func closeDB(t *testing.T, db *bbolt.DB) {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Error(err)
	}
}

// lateCancel reports cancellation from its nth Err call on, so a test can
// cancel at an exact check inside the adapter.
type lateCancel struct {
	context.Context
	calls, from int
}

func (c *lateCancel) Err() error {
	c.calls++
	if c.calls >= c.from {
		return context.Canceled
	}
	return nil
}

// A call canceled after its snapshot was read, but before its clock sample,
// decides and writes nothing.
func TestSuccessorCanceledBeforeClockWritesNothing(t *testing.T) {
	r, path := createImage(t)
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
	hash := fileHash(t, path)
	ctx := &lateCancel{Context: t.Context(), from: 3} // Before the Update, inside it, before the clock.
	sampled := false
	if _, err := r.updateAdmissionStatus(ctx, func() time.Time { sampled = true; return admission.Deadline }, 0, admission.Ref); !errors.Is(err, porterr.ErrUnavailable) {
		t.Fatalf("canceled before the clock = %v", err)
	}
	if sampled || ctx.calls != 3 || fileHash(t, path) != hash {
		t.Fatalf("sampled %t after %d checks, or the file changed", sampled, ctx.calls)
	}
}

// Exact retries and reads of a settled result stay serialized but commit no
// page; a first expiry and a time advance still commit.
func TestSuccessorSkipsCommitForUnchangedDecisions(t *testing.T) {
	r, path := createImage(t)
	ctx := t.Context()
	request := initial(t, r, 1, epoch.Add(hour))
	admission := allocate(t, r, request, epoch).Result().Admission
	records := []credential.Record{rec("one", "d1", "")}
	if _, err := r.addAdmitted(ctx, at(epoch), 0, admission.Ref, records, storage.GrantWrite{}, "child-1"); err != nil {
		t.Fatal(err)
	}
	unchanged := func(name string, call func() error) {
		t.Helper()
		hash := fileHash(t, path)
		if err := call(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fileHash(t, path) != hash {
			t.Fatalf("%s committed a page", name)
		}
	}
	changed := func(name string, call func() error) {
		t.Helper()
		hash := fileHash(t, path)
		if err := call(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fileHash(t, path) == hash {
			t.Fatalf("%s did not commit", name)
		}
	}
	unchanged("exact Add retry", func() error {
		result, err := r.addAdmitted(ctx, at(epoch), 0, admission.Ref, records, storage.GrantWrite{}, "child-1")
		if err == nil && result.Outcome != repository.AddReplayed {
			err = errors.New("not replayed")
		}
		return err
	})
	unchanged("exact creation retry", func() error {
		_, outcome, err := r.allocateAdmission(ctx, at(epoch), 0, request, storage.AdmissionPolicy{})
		if err == nil && outcome != repository.CreationIdentical {
			err = errors.New("not identical")
		}
		return err
	})
	changed("time advance", func() error {
		_, err := r.updateAdmissionStatus(ctx, at(epoch.Add(time.Minute)), 0, admission.Ref)
		return err
	})
	changed("first expiry", func() error {
		_, err := r.updateAdmissionStatus(ctx, at(admission.Deadline), 0, admission.Ref)
		return err
	})
	unchanged("read of a committed expiry", func() error {
		decision, err := r.updateAdmissionStatus(ctx, at(admission.Deadline.Add(time.Hour)), 0, admission.Ref)
		if err == nil && decision.Result().Status != storage.AdmissionExpired {
			err = errors.New("not expired")
		}
		return err
	})
}

// The successor route opens only the regular file it checked: a symlink is
// refused, and creation never follows a dangling link to make its target.
func TestSuccessorUsesTheCheckedDescriptor(t *testing.T) {
	r, path := createImage(t)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	hash := fileHash(t, path)
	if _, err := openSuccessor(t.Context(), link); !errors.Is(err, errconfig.ErrConfig) {
		t.Fatalf("openSuccessor(t.Context(), symlink) = %v", err)
	}
	if fileHash(t, path) != hash {
		t.Fatal("the link target changed")
	}
	target := filepath.Join(dir, "target.db")
	dangling := filepath.Join(dir, "dangling.db")
	if err := os.Symlink(target, dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := createSuccessor(t.Context(), dangling); !errors.Is(err, errconfig.ErrConfig) {
		t.Fatalf("createSuccessor(t.Context(), dangling link) = %v", err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("createSuccessor created the link target")
	}
}

// targetScript is one admission's two targets carried through every target
// route, with the facts each step needs.
type targetScript struct {
	ref    issuance.AdmissionRef
	plan   []repository.Target
	c1, c2 issuance.Record
	grant  storage.GrantWrite
	issued credential.Record
}

// received is child-1's answer to send-1: the response holding sc.issued.
func (sc targetScript) received() repository.TargetOutcome {
	response := storage.ReceivedResponse{Admission: sc.ref, Child: "child-1", Attempt: 1, Dispatch: "send-1", Credentials: []credential.ID{repository.ID(sc.issued.Raw)}}
	return repository.TargetOutcome{Kind: repository.OutcomeReceived, Response: response.Digest()}
}

func newTargetScript(t *testing.T, admission storage.Admission) targetScript {
	t.Helper()
	policy := credential.Policy{}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	target := repository.Target{Issuer: "https://issuer.example", Configuration: "pid", Kind: repository.SelectorIdentifier, Selector: "one", Format: "dc+sd-jwt", PolicyDigest: digest}
	second := target
	second.Selector = "two"
	begin := func(id issuance.ID) issuance.Record {
		child, err := issuance.Begin(id, target.Issuer, nil, policy)
		if err != nil {
			t.Fatal(err)
		}
		return child.Record()
	}
	c1 := begin("child-1")
	child, err := issuance.Restore(c1)
	if err != nil {
		t.Fatal(err)
	}
	issued := rec("issued-1", child.Dataset(target.Selector), "")
	issued.PolicyDigest, issued.Format = digest, target.Format
	issued.Issuance = credential.IssuanceSnapshot{CredentialIssuer: target.Issuer, ConfigurationID: target.Configuration}
	return targetScript{
		ref: admission.Ref, plan: []repository.Target{target, second}, c1: c1, c2: begin("child-2"),
		grant: storage.GrantWrite{ID: admission.GrantID, KeyID: "dpop", Value: []byte("token")}, issued: issued,
	}
}

func (sc targetScript) end() storage.IssuanceEndRequest {
	record := sc.c1
	record.Issued = []issuance.IssuedCredential{{ID: repository.ID(sc.issued.Raw), PolicyDigest: sc.issued.PolicyDigest}}
	record.CredentialIdentifier = sc.plan[0].Selector
	return storage.IssuanceEndRequest{Record: record, Mode: issuance.EndModeReconcile}
}

// endDecision writes an End through the admission Update, as the existing
// End path decides it; the schema-6 method refuses a successor image.
func endDecision(request storage.IssuanceEndRequest) func(repository.AdmissionState, repository.State, repository.Txn) (repository.AdmittedChange, error) {
	return func(_ repository.AdmissionState, s repository.State, _ repository.Txn) (repository.AdmittedChange, error) {
		change, _, err := repository.PutIssuanceEnd(s, request)
		return repository.AdmittedChange{Store: &change}, err
	}
}

// Each target route commits the pure decision's change, and the image read
// back after a close and reopen holds exactly that state: the reserved
// children, their progress, the Add receipt and the End. An ordinary Open
// still refuses the image unchanged.
func TestSuccessorTargetsSurviveReopen(t *testing.T) {
	r, path := createImage(t)
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
	sc := newTargetScript(t, admission)
	one := repository.TargetAt{Child: "child-1"}
	received := sc.received()
	type step struct {
		name   string
		now    time.Time
		route  func(*Repository) (any, error)
		decide func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error)
	}
	resolveStep := func(name string, now time.Time, query repository.TargetRequest) step {
		return step{name, now, func(r *Repository) (any, error) {
			return r.reserveTarget(ctx, at(now), 0, query)
		}, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error) {
			resolution, change, err := repository.ReserveTarget(a, s, query, txn)
			return resolution, repository.AdmittedChange{Admission: change}, err
		}}
	}
	advanceStep := func(name string, now time.Time) step {
		return step{name, now, func(r *Repository) (any, error) {
			return r.advanceTarget(ctx, at(now), 0, sc.ref, one, &sc.c2)
		}, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error) {
			resolution, change, err := repository.AdvanceTarget(a, s, sc.ref, one, &sc.c2, txn)
			return resolution, repository.AdmittedChange{Admission: change}, err
		}}
	}
	steps := []step{
		resolveStep("resolve", epoch, repository.TargetRequest{Ref: sc.ref, FlowID: "flow", Entry: repository.EntryRequest, Plan: sc.plan, Candidate: &sc.c1}),
		{"claim", epoch.Add(time.Second), func(r *Repository) (any, error) {
			outcome, slot, err := r.claimTargetDispatch(ctx, at(epoch.Add(time.Second)), 0, sc.ref, one, 0, repository.OperationRequest, "send-1")
			return [2]any{outcome, slot}, err
		}, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error) {
			outcome, slot, change, err := repository.ClaimTargetDispatch(a, s, sc.ref, one, 0, repository.OperationRequest, "send-1", txn)
			return [2]any{outcome, slot}, repository.AdmittedChange{Admission: change}, err
		}},
		resolveStep("hold on the open dispatch", epoch.Add(time.Second), repository.TargetRequest{Ref: sc.ref, FlowID: "flow", Entry: repository.EntryRequest}),
		{"record", time.Time{}, func(r *Repository) (any, error) {
			return r.recordTargetOutcome(ctx, 0, sc.ref, one, 1, "send-1", received)
		}, func(a repository.AdmissionState, s repository.State, _ repository.Txn) (any, repository.AdmittedChange, error) {
			slot, change, err := repository.RecordTargetOutcome(a, s, sc.ref, one, 1, "send-1", received, 0)
			return slot, repository.AdmittedChange{Admission: change}, err
		}},
		{"add", epoch.Add(2 * time.Second), func(r *Repository) (any, error) {
			return r.addAdmitted(ctx, at(epoch.Add(2*time.Second)), 0, sc.ref, []credential.Record{sc.issued}, sc.grant, "child-1")
		}, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error) {
			result, change, err := repository.AddAdmitted(a, s, sc.ref, []credential.Record{sc.issued}, sc.grant, "child-1", txn)
			return result, change, err
		}},
		advanceStep("advance without End", epoch.Add(3*time.Second)),
		{"end", epoch.Add(4 * time.Second), func(r *Repository) (any, error) {
			return nil, r.transactAdmission(ctx, at(epoch.Add(4*time.Second)), 0, endDecision(sc.end()))
		}, func(a repository.AdmissionState, s repository.State, txn repository.Txn) (any, repository.AdmittedChange, error) {
			change, err := endDecision(sc.end())(a, s, txn)
			return nil, change, err
		}},
		advanceStep("advance", epoch.Add(5*time.Second)),
		resolveStep("stale deferred call", epoch.Add(6*time.Second), repository.TargetRequest{Ref: sc.ref, FlowID: "flow", Entry: repository.EntryDeferred, Observed: one}),
	}
	for _, step := range steps {
		s, a := snapshot(t, r)
		want, change, err := step.decide(a, s, repository.Txn{Sample: step.now})
		if err != nil {
			t.Fatalf("%s: decision: %v", step.name, err)
		}
		wantRow := a.Admissions[sc.ref.ID]
		if row := change.Admission.Admissions[sc.ref.ID]; row != nil {
			wantRow = *row
		}
		got, err := step.route(r)
		if err != nil || got != nil && !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: route = %+v, %v; decision %+v", step.name, got, err, want)
		}
		r = reopen(t, r, path)
		after, afterAdmission := snapshot(t, r)
		if !reflect.DeepEqual(afterAdmission.Admissions[sc.ref.ID], wantRow) {
			t.Fatalf("%s: reopened row %+v\nwant %+v", step.name, afterAdmission.Admissions[sc.ref.ID], wantRow)
		}
		if step.name == "end" {
			if end := after.Ends["child-1"]; end.State != issuance.StateCompleted {
				t.Fatalf("End after reopen = %+v", end)
			}
		}
	}
	_, a := snapshot(t, r)
	progress := a.Admissions[sc.ref.ID].Targets
	if progress.Position() != 1 || progress.Slots[1].Child.ID != "child-2" || progress.Slots[0].Outcome != issuance.StateCompleted {
		t.Fatalf("final progress = %+v", progress)
	}
	resolution, err := r.reserveTarget(ctx, at(epoch.Add(7*time.Second)), 0, repository.TargetRequest{Ref: sc.ref, FlowID: "flow", Entry: repository.EntryRequest, Plan: sc.plan})
	if err != nil || resolution.Position != 1 || resolution.Slot.Child.ID != "child-2" || resolution.Join == nil || resolution.Join.Issuance != "child-1" {
		t.Fatalf("resolution after reopen = %+v, %v", resolution, err)
	}

	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	hash := fileHash(t, path)
	if _, err := Open(path); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("Open of a successor image with targets = %v", err)
	}
	if fileHash(t, path) != hash {
		t.Fatal("Open changed a successor image with targets")
	}
	r = reopen(t, mustOpenSuccessor(t, path), path)
	if _, err := (&Repository{db: r.db}).List(ctx); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("a schema-6 read of an image with targets = %v", err)
	}
}

func mustOpenSuccessor(t *testing.T, path string) *Repository {
	t.Helper()
	r, err := openSuccessor(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A row whose targets break the shared validator is refused on reopen, and
// a decision that would commit one is rolled back with the file unchanged.
func TestSuccessorRefusesInvalidTargetsUnchanged(t *testing.T) {
	r, path := createImage(t)
	ctx := t.Context()
	admission := allocate(t, r, initial(t, r, 1, epoch.Add(hour)), epoch).Result().Admission
	other := allocate(t, r, initial(t, r, 2, epoch.Add(hour)), epoch).Result().Admission
	sc := newTargetScript(t, admission)
	one := repository.TargetAt{Child: "child-1"}
	// Reach a received child with its valid receipt through the routes.
	if _, err := r.reserveTarget(ctx, at(epoch), 0, repository.TargetRequest{Ref: sc.ref, FlowID: "flow", Entry: repository.EntryRequest, Plan: sc.plan, Candidate: &sc.c1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.claimTargetDispatch(ctx, at(epoch), 0, sc.ref, one, 0, repository.OperationRequest, "send-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.recordTargetOutcome(ctx, 0, sc.ref, one, 1, "send-1", sc.received()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.addAdmitted(ctx, at(epoch), 0, sc.ref, []credential.Record{sc.issued}, sc.grant, "child-1"); err != nil {
		t.Fatal(err)
	}
	refuses := func(stage string, fixtures map[string]func(map[string]*repository.AdmissionRow)) {
		t.Helper()
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		r = mustOpenSuccessor(t, path)
		hash := fileHash(t, path)
		for name, breakRows := range fixtures {
			invalid := func(a repository.AdmissionState, _ repository.State, _ repository.Txn) (repository.AdmittedChange, error) {
				rows := map[string]*repository.AdmissionRow{}
				for id, row := range a.Admissions {
					clone := repository.CloneRow(row)
					rows[id] = &clone
				}
				breakRows(rows)
				return repository.AdmittedChange{Admission: repository.AdmissionChange{Admissions: rows}}, nil
			}
			if err := r.transactAdmission(ctx, at(epoch), 0, invalid); !errors.Is(err, credential.ErrSchema) {
				t.Fatalf("%s, %s: %v", stage, name, err)
			}
		}
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if fileHash(t, path) != hash {
			t.Fatalf("%s: a refused target write changed the file", stage)
		}
		r = mustOpenSuccessor(t, path)
	}
	// Each fixture keeps the valid receipt and changes one target invariant.
	refuses("received", map[string]func(map[string]*repository.AdmissionRow){
		"dispatched without its fields": func(rows map[string]*repository.AdmissionRow) {
			rows[sc.ref.ID].Targets.Slots[0].Phase = repository.TargetDispatched
		},
		"receipt before an answer": func(rows map[string]*repository.AdmissionRow) {
			rows[sc.ref.ID].Targets.Slots[0] = repository.TargetSlot{Child: sc.c1, Phase: repository.TargetReserved}
		},
		"receipt under another admission": func(rows map[string]*repository.AdmissionRow) {
			receipt := rows[sc.ref.ID].Adds["child-1"]
			receipt.GrantID, receipt.GrantVersion = "", 0
			rows[other.Ref.ID].Adds["child-1"] = receipt
		},
	})
	if err := r.transactAdmission(ctx, at(epoch), 0, endDecision(sc.end())); err != nil {
		t.Fatal(err)
	}
	if _, err := r.advanceTarget(ctx, at(epoch), 0, sc.ref, one, nil); err != nil {
		t.Fatal(err)
	}
	// The ended slot has its End and receipt; only its retained fields change.
	refuses("ended", map[string]func(map[string]*repository.AdmissionRow){
		"ended without its response": func(rows map[string]*repository.AdmissionRow) {
			rows[sc.ref.ID].Targets.Slots[0].Response = [32]byte{}
		},
		"ended without its dispatch": func(rows map[string]*repository.AdmissionRow) {
			slot := &rows[sc.ref.ID].Targets.Slots[0]
			slot.Attempt, slot.Dispatch, slot.Operation = 0, "", 0
		},
	})
	closeDB(t, r.db)
}
