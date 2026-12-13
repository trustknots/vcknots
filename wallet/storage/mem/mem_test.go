package mem

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/testkit/didpresentation"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
	"github.com/trustknots/vcknots/wallet/trust"
	"github.com/trustknots/vcknots/wallet/trust/resolve/did"
	"pgregory.net/rapid"
)

func TestRepository(t *testing.T) { repotest.TestRepository(t, New()) }

func TestRepositoryAllocationProperty(t *testing.T) {
	rapid.Check(t, repotest.AllocationOracle(func(*rapid.T) wallet.Repository { return New() }))
}

func TestRepositoryUnallocatedKeyRetirementProperty(t *testing.T) {
	rapid.Check(t, repotest.UnallocatedKeyRetirementOracle(func(*rapid.T) storage.Repository { return New() }, storage.Repository.RetireUnallocatedKey))
}

// The mem Repository lives as long as its process, so reopening keeps the same one.
func TestRepositoryAllocationMembersProperty(t *testing.T) {
	rapid.Check(t, repotest.AllocationMembersOracle(func(*rapid.T) (wallet.Repository, func() wallet.Repository) {
		repo := New()
		return repo, func() wallet.Repository { return repo }
	}))
}

func memFixture(t *testing.T) (*Repository, credential.Record, credential.Record) {
	t.Helper()
	r := New()
	a := credential.Record{Schema: credential.RecordSchema, Raw: []byte("a"), Dataset: "dataset", BoundKey: "holder", Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
	b := a
	b.Raw = []byte("b")
	b.BoundKey = "other"
	if _, err := r.Add(t.Context(), []credential.Record{a, b}, wallet.GrantWrite{ID: "grant", KeyID: "grant-key", Value: []byte("token")}, ""); err != nil {
		t.Fatal(err)
	}
	a, err := r.Get(t.Context(), repository.ID(a.Raw))
	if err != nil {
		t.Fatal(err)
	}
	b, err = r.Get(t.Context(), repository.ID(b.Raw))
	if err != nil {
		t.Fatal(err)
	}
	return r, a, b
}

func memInventory(t *testing.T, r *Repository) []byte {
	t.Helper()
	raw, err := json.Marshal([]any{r.records, r.payloadA, r.payloadB, r.grants, r.grantKeys, r.ends, r.version})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCopiesAndAtomicEncoding(t *testing.T) {
	r, a, _ := memFixture(t)
	id := repository.ID(a.Raw)
	old, err := recordcodec.DecodeEnvelope(id, r.records[id])
	if err != nil {
		t.Fatal(err)
	}
	next, err := r.Put(t.Context(), a, a.Version)
	if err != nil {
		t.Fatal(err)
	}
	e, err := recordcodec.DecodeEnvelope(id, r.records[id])
	if err != nil {
		t.Fatal(err)
	}
	if next <= a.Version || e.AddedVersion != a.AddedVersion || e.PayloadSHA256 != old.PayloadSHA256 || !bytes.Equal(r.payloadA[e.PayloadSHA256], r.payloadB[e.PayloadSHA256]) {
		t.Fatal("equal-payload Put lost identity or copy")
	}
	a.Version = next
	a.PolicyDigest = "changed"
	if _, err := r.Put(t.Context(), a, next); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.payloadA[old.PayloadSHA256]; ok {
		t.Fatal("old A digest retained")
	}
	if _, ok := r.payloadB[old.PayloadSHA256]; ok {
		t.Fatal("old B digest retained")
	}
	before := memInventory(t, r)
	bad := a
	bad.LastPresentationPreparedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := r.write(t.Context(), func(s repository.State) (repository.Change, error) {
		return repository.Change{Records: map[credential.ID]*credential.Record{id: &bad}, Ends: map[issuance.ID]wallet.IssuanceEnd{"invalid": {}}, GrantKeys: map[string]bool{"pending": true}, Version: s.Version + 1}, nil
	}); err == nil {
		t.Fatal("encoding failure accepted")
	}
	if !bytes.Equal(before, memInventory(t, r)) {
		t.Fatal("pre-encode failure changed maps")
	}
	if err := r.Delete(t.Context(), id, a.AddedVersion); err != nil {
		t.Fatal(err)
	}
	if len(r.payloadA) != 1 || len(r.payloadB) != 1 {
		t.Fatal("Delete lost sibling copies or kept removed copies")
	}
}

func TestReadSnapshotRetainsGrantAndQueueAcrossWrites(t *testing.T) {
	r, record, _ := memFixture(t)
	r.grantKeys = map[string]bool{"retired": true}
	snapshot, err := r.read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	old := snapshot.Grants["grant"]
	if _, err := r.PutGrant(t.Context(), wallet.GrantUpdate{
		ID: old.ID, Expect: old.Version, ExpectDatasets: []credential.DatasetID{record.Dataset}, Value: []byte("rotated"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := r.AcknowledgeKeyDeletion(t.Context(), "retired"); err != nil {
		t.Fatal(err)
	}
	if current := snapshot.Grants[old.ID]; current.Version != old.Version || !bytes.Equal(current.Value, []byte("token")) || !snapshot.GrantKeys["retired"] {
		t.Fatalf("captured snapshot changed: grant version=%d want=%d, queued=%t", current.Version, old.Version, snapshot.GrantKeys["retired"])
	}
}

func TestCorruptCopiesRefuseCompleteState(t *testing.T) {
	for _, fault := range []string{"envelope", "A", "B", "missing A", "missing B", "orphan", "highwater", "duplicate key", "grant identity", "grant version", "grant dataset", "pending live key", "duplicate owner", "retired value", "invalid pending key"} {
		t.Run(fault, func(t *testing.T) {
			r, a, b := memFixture(t)
			id := repository.ID(a.Raw)
			e, err := recordcodec.DecodeEnvelope(id, r.records[id])
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "envelope":
				r.records[id] = []byte("{")
			case "A":
				r.payloadA[e.PayloadSHA256] = []byte("{")
			case "B":
				r.payloadB[e.PayloadSHA256] = []byte("{")
			case "missing A":
				delete(r.payloadA, e.PayloadSHA256)
			case "missing B":
				delete(r.payloadB, e.PayloadSHA256)
			case "orphan":
				r.payloadA["orphan"] = []byte("{}")
			case "highwater":
				r.version = 1
			case "duplicate key":
				b.BoundKey = a.BoundKey
				encoded, err := recordcodec.EncodeRecord(repository.ID(b.Raw), b)
				if err != nil {
					t.Fatal(err)
				}
				old, err := recordcodec.DecodeEnvelope(repository.ID(b.Raw), r.records[repository.ID(b.Raw)])
				if err != nil {
					t.Fatal(err)
				}
				delete(r.payloadA, old.PayloadSHA256)
				delete(r.payloadB, old.PayloadSHA256)
				r.records[repository.ID(b.Raw)] = encoded.Envelope
				r.payloadA[encoded.Digest] = encoded.Payload
				r.payloadB[encoded.Digest] = encoded.Payload
			case "grant identity":
				g := r.grants["grant"]
				g.ID = "different"
				r.grants["grant"] = g
			case "grant version":
				g := r.grants["grant"]
				g.Version = 999
				r.grants["grant"] = g
			case "grant dataset":
				g := r.grants["grant"]
				g.Datasets = []credential.DatasetID{"absent"}
				r.grants["grant"] = g
			case "pending live key":
				r.grantKeys["grant-key"] = true
			case "duplicate owner":
				g := r.grants["grant"]
				g.ID = "duplicate"
				r.grants[g.ID] = g
			case "retired value":
				r.grants["retired"] = wallet.Grant{ID: "retired", Version: 1, Value: []byte("forbidden")}
			case "invalid pending key":
				r.grantKeys[""] = true
			}
			if list, err := r.List(t.Context()); list != nil || !errors.Is(err, credential.ErrSchema) {
				t.Fatal("partial List", list, err)
			}
			if fault == "envelope" || fault == "A" || fault == "B" || fault == "missing A" || fault == "missing B" {
				if _, err := r.Get(t.Context(), repository.ID(b.Raw)); err != nil {
					t.Fatal("unrelated Get refused", err)
				}
			}
			before := memInventory(t, r)
			for _, call := range []func() error{
				func() error { _, err := r.Add(t.Context(), nil, wallet.GrantWrite{}, "unfinished"); return err },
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
				func() error { return r.DeleteGrant(t.Context(), "dataset", 3) },
				func() error {
					return r.AcknowledgeIssuanceKeyDeletions(t.Context(), wallet.IssuanceKeyDeletions{ID: "unfinished"})
				},
			} {
				if err := call(); !errors.Is(err, credential.ErrSchema) {
					t.Fatal("corrupt state write admitted", err)
				}
			}
			if _, err := r.Add(t.Context(), nil, wallet.GrantWrite{}, ""); err != nil {
				t.Fatal("empty import changed", err)
			}
			if !bytes.Equal(before, memInventory(t, r)) {
				t.Fatal("refusal changed facts")
			}
		})
	}
}

func TestTerminalRequiredReferences(t *testing.T) {
	r, a, _ := memFixture(t)
	end := wallet.IssuanceEnd{ID: "ended", Mode: issuance.EndModeFail, State: issuance.StateFailed, Dataset: "historical", Failure: issuance.EndFailureObservedFailure, GrantKeys: []string{"retired"}}
	raw, err := repository.MarshalEnd(end)
	if err != nil {
		t.Fatal(err)
	}
	r.ends = map[issuance.ID][]byte{end.ID: raw}
	r.grantKeys = map[string]bool{"retired": true}
	highwater := r.version
	if err := r.AcknowledgeIssuanceKeyDeletions(t.Context(), wallet.IssuanceKeyDeletions{ID: end.ID, GrantKeys: end.GrantKeys}); err != nil {
		t.Fatal(err)
	}
	s, err := r.state()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s.Ends[end.ID].GrantKeys, end.GrantKeys) || r.version != highwater {
		t.Fatal("ack lost authority or high-water")
	}
	visible, ok, err := r.LookupIssuanceEnd(t.Context(), end.ID)
	if err != nil || !ok || len(visible.GrantKeys) != 0 {
		t.Fatal("pending projection", err)
	}
	for _, batch := range [][]credential.Record{nil, {a}} {
		if _, err := r.Add(t.Context(), batch, wallet.GrantWrite{}, end.ID); !errors.Is(err, issuance.ErrTransition) {
			t.Fatal("lost late Add fence", err)
		}
	}
	// Copy maps independently so a later mutation cannot make the snapshot compare with itself.
	copied := maps.Clone(r.ends)
	copied[end.ID] = bytes.Clone(copied[end.ID])
	if err := r.AcknowledgeIssuanceKeyDeletions(t.Context(), wallet.IssuanceKeyDeletions{ID: end.ID, GrantKeys: []string{"outside"}}); !errors.Is(err, wallet.ErrConflict) || !reflect.DeepEqual(copied, r.ends) {
		t.Fatal("mismatched ack changed authority", err)
	}
}

func TestTerminalRemovesOnlyCurrentCopies(t *testing.T) {
	r, _, b := memFixture(t)
	is, err := issuance.Begin("new-issuance", "https://issuer.example", nil, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := is.Policy().Digest()
	if err != nil {
		t.Fatal(err)
	}
	own := b
	own.Raw = []byte("issued")
	own.BoundKey = ""
	own.Dataset = is.Dataset("")
	own.PolicyDigest = policy
	if _, err := r.Add(t.Context(), []credential.Record{own}, wallet.GrantWrite{}, is.ID()); err != nil {
		t.Fatal(err)
	}
	rec := is.Record()
	rec.Issued = []issuance.IssuedCredential{{ID: repository.ID(own.Raw), PolicyDigest: policy}}
	highwater := r.version
	if _, err := r.PutIssuanceEnd(t.Context(), wallet.IssuanceEndRequest{Record: rec, Mode: issuance.EndModeFail, HasCause: true}); err != nil {
		t.Fatal(err)
	}
	if len(r.records) != 2 || len(r.payloadA) != 2 || len(r.payloadB) != 2 || r.version != highwater {
		t.Fatal("terminal removal damaged sibling copies/high-water")
	}
	if _, err := r.Get(t.Context(), repository.ID(b.Raw)); err != nil {
		t.Fatal(err)
	}
}

func TestDIDPresentation(t *testing.T) {
	format := ldpvc.Format{}
	didpresentation.Test(t, func(t *testing.T) wallet.Repository { return New() }, didpresentation.Adapters{
		JWTVC: jwtvc.Format{}, LDPVC: format, Keys: func() key.AllocatingStore { return &soft.Store{} },
		DID: func(method string, client *http.Client) (trust.KeyResolver, error) {
			return did.New(did.Options{Methods: []string{method}, Client: client})
		},
	})
}

func TestAdmission(t *testing.T) {
	repotest.TestAdmission(t, func(_ *testing.T, clock func() time.Time) storage.AdmissionRepository {
		return New(WithClock(clock))
	})
}

// Each repository, its zero value included, fixes its own valid namespace on
// first use, and keeps it.
func TestAdmissionNamespaceIsPerInstance(t *testing.T) {
	var zero Repository
	first, err := zero.AdmissionNamespace(t.Context())
	if err != nil || issuance.ValidateNamespace(first) != nil {
		t.Fatalf("zero value namespace = %q, %v", first, err)
	}
	if again, err := zero.AdmissionNamespace(t.Context()); err != nil || again != first {
		t.Fatalf("namespace changed: %q then %q, %v", first, again, err)
	}
	other, err := New().AdmissionNamespace(t.Context())
	if err != nil || other == first {
		t.Fatalf("another repository's namespace = %q, %v; want one distinct from %q", other, err, first)
	}
}
