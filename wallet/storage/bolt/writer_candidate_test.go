//go:build vcknots_admission_candidate && !wasip1

package bolt

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/testkit/keyjournal"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
	"go.etcd.io/bbolt"
)

type pausedWriter struct {
	context.Context
	arrived chan struct{}
	resume  chan struct{}
}

func (p *pausedWriter) Err() error {
	select {
	case <-p.arrived:
	default:
		close(p.arrived)
		<-p.resume
	}
	return p.Context.Err()
}

func TestProtectedIndexedWriterCutover(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	source, target := filepath.Join(dir, "source.db"), filepath.Join(dir, "target.db")
	original, err := CreateCandidate(ctx, source, at(epoch))
	if err != nil {
		t.Fatal(err)
	}
	request := initial(t, original.Repository, 1, epoch.Add(time.Hour))
	policy := storage.AdmissionPolicy{Lifetime: time.Hour}
	old, err := original.AllocateAdmission(ctx, request, policy)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "keys.json")
	keys := keyjournal.New(keyPath)
	allocation := storage.KeyAllocation{ID: "retain/keys", Owner: storage.IssuanceKeyOwner("retain"), Spec: key.Spec{Algorithm: key.AlgorithmES256, Use: key.UseCredentialBinding, Count: 1}}
	if _, err := original.BeginKeyAllocation(ctx, allocation); err != nil {
		t.Fatal(err)
	}
	refs, err := keys.Allocate(ctx, allocation.ID, allocation.Spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := original.RecordAllocatedKeys(ctx, allocation.ID, []string{refs[0].ID}); err != nil {
		t.Fatal(err)
	}
	bound := repotest.Record(t, "retained-key")
	bound.BoundKey, bound.HolderPublic = refs[0].ID, &refs[0].Public
	if _, err := original.Add(ctx, []credential.Record{bound}, storage.GrantWrite{}, "retain"); err != nil {
		t.Fatal(err)
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	hash := fileHash(t, source)
	if err := SealIndexed(source, target); err != nil || fileHash(t, source) != hash {
		t.Fatalf("seal: %v", err)
	}
	if err := ActivateIndexed(ctx, target, "wrong", 1); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("wrong identity: %v", err)
	}
	if _, err := OpenProtectedIndexed(ctx, target, request.Namespace, 1, at(epoch)); !errors.Is(err, storage.ErrStaleWriter) {
		t.Fatalf("open sealed: %v", err)
	}
	if err := ActivateIndexed(ctx, target, request.Namespace, 1); err != nil {
		t.Fatal(err)
	}
	writer, err := OpenProtectedIndexed(ctx, target, request.Namespace, 1, at(epoch))
	if err != nil {
		t.Fatal(err)
	}
	backup := copyFile(t, target)
	newRequest := initial(t, writer.Repository, 2, epoch.Add(time.Hour))
	record := rec("new", "plain", "")
	mutations := []func(context.Context, Candidate) error{
		func(ctx context.Context, writer Candidate) error {
			_, err := writer.AllocateAdmission(ctx, newRequest, policy)
			return err
		},
		func(ctx context.Context, writer Candidate) error {
			_, err := writer.Add(ctx, []credential.Record{record}, storage.GrantWrite{}, "")
			return err
		},
	}
	pending := make([]*pausedWriter, len(mutations))
	results := make([]chan error, len(mutations))
	for i, mutate := range mutations {
		pending[i] = &pausedWriter{ctx, make(chan struct{}), make(chan struct{})}
		results[i] = make(chan error, 1)
		go func() { results[i] <- mutate(pending[i], writer) }()
		select {
		case <-pending[i].arrived:
		case err := <-results[i]:
			t.Fatalf("request returned before it paused: %v", err)
		}
	}
	if err := writer.SealNextWriter(ctx); err != nil {
		t.Fatal(err)
	}
	if err := writer.activateIndexed(ctx, writerIdentity{request.Namespace, 2}); err != nil {
		t.Fatal(err)
	}
	s, a := snapshot(t, writer.Repository)
	for i, p := range pending {
		close(p.resume)
		if err := <-results[i]; !errors.Is(err, storage.ErrStaleWriter) {
			t.Errorf("delayed mutation %d: %v", i, err)
		}
	}
	s2, a2 := snapshot(t, writer.Repository)
	if !reflect.DeepEqual(s, s2) || !reflect.DeepEqual(a, a2) {
		t.Fatal("a refused mutation changed the active image")
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	backupHash := fileHash(t, backup)
	if _, err := OpenProtectedIndexed(ctx, backup, request.Namespace, 2, at(epoch)); !errors.Is(err, storage.ErrStaleWriter) || fileHash(t, backup) != backupHash {
		t.Fatalf("old image under the new deployment epoch: %v", err)
	}
	if err := ActivateIndexed(ctx, target, request.Namespace, 2); err != nil {
		t.Fatal(err)
	}
	writer, err = OpenProtectedIndexed(ctx, target, request.Namespace, 2, at(epoch))
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB(t, writer.db)
	stored, ok, err := writer.LookupKeyAllocation(ctx, allocation.ID)
	if err != nil || !ok || stored.State != storage.KeyAllocationAdopted || !reflect.DeepEqual(stored.Keys, []string{refs[0].ID}) {
		t.Fatalf("retained Repository allocation: %+v, %t, %v", stored, ok, err)
	}
	reopenedKeys := keyjournal.New(keyPath)
	replayedKeys, err := reopenedKeys.Allocate(ctx, allocation.ID, allocation.Spec)
	if err != nil || !reflect.DeepEqual(refs, replayedKeys) {
		t.Fatalf("Key Store replay: %v", err)
	}
	message := []byte("protected writer restart")
	signature, err := reopenedKeys.Sign(ctx, refs[0].ID, refs[0].Algorithm, message)
	if err != nil || refs[0].VerifySignature(message, signature) != nil {
		t.Fatalf("retained key signing: %v", err)
	}
	for _, mutate := range mutations {
		if err := mutate(ctx, writer); err != nil {
			t.Fatal(err)
		}
	}
	replay, identical, err := writer.AllocateAdmissionOutcome(ctx, request, policy)
	if err != nil || !identical || !reflect.DeepEqual(replay, old) {
		t.Fatalf("historical replay: %+v %t %v", replay, identical, err)
	}
	issued := rec("issued across cutover", "issued", "")
	grant := storage.GrantWrite{ID: old.Admission.GrantID, Value: []byte("retained grant")}
	version, err := writer.AddAdmitted(ctx, old.Admission.Ref, []credential.Record{issued}, grant, "child-1")
	if err != nil || version == 0 {
		t.Fatalf("continue the prior admission: %d, %v", version, err)
	}
	receipt, found, err := writer.LookupAddReceipt(ctx, old.Admission.Ref, "child-1")
	if err != nil || !found || receipt.GrantVersion != version {
		t.Fatalf("receipt after continuation: %+v, %t, %v", receipt, found, err)
	}
	observation, err := writer.GetAdmission(ctx, old.Admission.Ref)
	if err != nil || observation.Admission.Generation != old.Admission.Generation {
		t.Fatalf("continuation changed the creation generation: %+v, %v", observation, err)
	}
}

func TestProtectedWriterGenerationExhaustion(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	source, target := filepath.Join(dir, "source.db"), filepath.Join(dir, "target.db")
	original, err := CreateCandidate(ctx, source, at(epoch))
	if err != nil {
		t.Fatal(err)
	}
	ns, err := original.AdmissionNamespace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	if err := SealIndexed(source, target); err != nil {
		t.Fatal(err)
	}
	rawUpdate(t, target, func(tx *bbolt.Tx) error {
		return sealNext(tx, writerIdentity{ns, math.MaxUint64 - 1})
	})
	if err := ActivateIndexed(ctx, target, ns, math.MaxUint64); err != nil {
		t.Fatal(err)
	}
	writer, err := OpenProtectedIndexed(ctx, target, ns, math.MaxUint64, at(epoch))
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB(t, writer.db)
	before := fileHash(t, target)
	if err := writer.SealNextWriter(ctx); !errors.Is(err, storage.ErrStaleWriter) || fileHash(t, target) != before {
		t.Fatalf("exhausted rotation changed the image: %v", err)
	}
}

func TestProtectedReferenceReadsOnlySelectedRows(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	source, target := filepath.Join(dir, "source.db"), filepath.Join(dir, "target.db")
	original, err := CreateCandidate(ctx, source, at(epoch))
	if err != nil {
		t.Fatal(err)
	}
	selectedRecord := repotest.Record(t, "selected")
	selectedRecord.Dataset = "target"
	if _, err := original.Add(ctx, []credential.Record{selectedRecord}, storage.GrantWrite{ID: "grant", Value: []byte("fixture")}, ""); err != nil {
		t.Fatal(err)
	}
	unrelatedRecord := repotest.Record(t, "unrelated")
	unrelatedRecord.Dataset = "other"
	if _, err := original.Add(ctx, []credential.Record{unrelatedRecord}, storage.GrantWrite{ID: "other-grant", Value: []byte("other")}, ""); err != nil {
		t.Fatal(err)
	}
	ns, err := original.AdmissionNamespace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	if err := SealIndexed(source, target); err != nil {
		t.Fatal(err)
	}
	if err := ActivateIndexed(ctx, target, ns, 1); err != nil {
		t.Fatal(err)
	}
	r, err := OpenProtectedIndexed(ctx, target, ns, 1, at(epoch))
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB(t, r.db)
	host, err := abi.ReferenceHost(r, abi.CandidateRevision)
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := abi.NewCandidateRepository(host)
	if err != nil {
		t.Fatal(err)
	}
	reader, ok := proxy.(interface {
		LookupGrantMembers(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)
	})
	if !ok {
		t.Fatalf("candidate repository %T does not support indexed grant member lookup", proxy)
	}
	inventory, err := proxy.List(ctx)
	if err != nil || len(inventory) != 2 {
		t.Fatalf("inventory: %v, %v", inventory, err)
	}
	grant, selected, ok, err := reader.LookupGrantMembers(ctx, "target")
	if err != nil || !ok || len(selected) != 1 {
		t.Fatalf("initial indexed read: %v, %t, %v", selected, ok, err)
	}

	var unrelated credential.ID
	for _, row := range inventory {
		if row.Dataset != "target" {
			unrelated = credential.IDFromRaw(row.Raw)
		}
	}
	// Damage unrelated rows after open. A whole-state read fails even
	// though the indexed ABI can still reach the selected rows.
	if err := r.db.Update(func(tx *bbolt.Tx) error {
		if err := tx.Bucket([]byte(boltimage.GrantsBucket)).Put([]byte("other-grant"), []byte("invalid")); err != nil {
			return err
		}
		return tx.Bucket([]byte(boltimage.RecordsBucket)).Put([]byte(unrelated), []byte("invalid"))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := proxy.List(ctx); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("inventory did not traverse the damaged record: %v", err)
	}
	gotGrant, gotRows, ok, err := reader.LookupGrantMembers(ctx, "target")
	if err != nil || !ok || !reflect.DeepEqual(grant, gotGrant) || !reflect.DeepEqual(selected, gotRows) {
		t.Fatalf("indexed read visited unrelated rows: %v, %t, %v", gotRows, ok, err)
	}
	_, _, _, visits, err := r.indexedGrantMembers(ctx, "target")
	if err != nil || visits.Grants != 1 || visits.GrantScan != 0 || !reflect.DeepEqual(visits.Records, []credential.ID{credential.IDFromRaw(selectedRecord.Raw)}) {
		t.Fatalf("indexed read visits: %+v, %v", visits, err)
	}
}
