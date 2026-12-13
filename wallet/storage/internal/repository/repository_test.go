package repository

import (
	"encoding/json"
	"errors"
	"maps"
	"math"
	"reflect"
	"strconv"
	"testing"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
	"github.com/trustknots/vcknots/wallet/storage/repotest"
)

func TestGrantKeyRetirementProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		state := State{Grants: make(map[string]wallet.Grant), Records: make(map[credential.ID]credential.Record)}
		change := Change{Grants: make(map[string]*wallet.Grant)}
		removed, retained := make(map[string]bool), make(map[string]bool)
		keys := rapid.SampledFrom([]string{"", "a", "b", "c"})
		for i := range rapid.IntRange(1, 8).Draw(t, "grant count") {
			id := strconv.Itoa(i)
			value := wallet.Grant{KeyID: keys.Draw(t, "proof key"), ClientInstanceKeyID: keys.Draw(t, "client key")}
			state.Grants[id] = value
			target := retained
			if rapid.Bool().Draw(t, "detach grant") {
				change.Grants[id] = &wallet.Grant{ID: id}
				target = removed
			}
			target[value.KeyID] = true
			target[value.ClientInstanceKeyID] = true
		}
		holder := keys.Draw(t, "retained holder key")
		state.Records["credential"] = credential.Record{BoundKey: holder}
		retained[holder] = true
		delete(removed, "")
		maps.DeleteFunc(removed, func(id string, _ bool) bool { return retained[id] })
		retireKeys(state, &change)
		if !maps.Equal(change.GrantKeys, removed) {
			t.Fatalf("queued keys = %v, want %v", change.GrantKeys, removed)
		}
	})
}

func snapshot() State {
	a := credential.Record{Schema: credential.RecordSchema, Raw: []byte("a"), Dataset: "d", BoundKey: "a", Version: 1, AddedVersion: 1, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
	b := credential.Record{Schema: credential.RecordSchema, Raw: []byte("b"), Dataset: "d", BoundKey: "b", Version: 2, AddedVersion: 2, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
	return State{Records: map[credential.ID]credential.Record{ID(a.Raw): a, ID(b.Raw): b}, Grants: map[string]wallet.Grant{"d": {ID: "d", Datasets: []credential.DatasetID{"d"}, Value: []byte("grant"), Version: 5}}, Version: 6}
}

func add(s State, records []credential.Record, grant wallet.GrantWrite) (Change, error) {
	if grant.Value != nil || grant.ReferenceOnly {
		grant.ID = "d"
	}
	batch, err := AcceptAdd(records, grant, "")
	if err != nil {
		return Change{}, err
	}
	if batch == nil {
		return Change{Version: s.Version}, nil
	}
	return Add(s, *batch)
}

func TestAcceptAdd(t *testing.T) {
	a := snapshot().Records[ID([]byte("a"))]
	emptyDataset, otherDataset, developmentSchema, unreadable := a, a, a, a
	unreadable.Verification.ClaimDisplay = []credential.ClaimDisplay{{Path: credential.ClaimPath{json.Number("1e1000")}}}
	emptyDataset.Dataset = ""
	otherDataset.Dataset = "other"
	developmentSchema.Schema = "3.0.0"
	for _, row := range []struct {
		name     string
		records  []credential.Record
		grant    wallet.GrantWrite
		empty    bool
		argument bool
	}{
		{name: "empty batch", empty: true},
		{name: "empty batch ignores grant", grant: wallet.GrantWrite{ID: t.Name(), Value: []byte("ignored")}, empty: true},
		{name: "valid batch", records: []credential.Record{a}},
		{name: "empty Dataset before ID conflict", records: []credential.Record{emptyDataset}, argument: true},
		{name: "mixed Dataset", records: []credential.Record{a, otherDataset}, argument: true},
		{name: "development schema", records: []credential.Record{developmentSchema}, argument: true},
		{name: "unreadable claim path", records: []credential.Record{unreadable}, argument: true},
		{name: "version without value before stored state", records: []credential.Record{a}, grant: wallet.GrantWrite{Expect: 5}, argument: true},
		{name: "empty batch with version without value", grant: wallet.GrantWrite{Expect: 5}, argument: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			batch, err := AcceptAdd(row.records, row.grant, "")
			if row.argument {
				repotest.TestArgument(t, err)
			} else if err != nil || (batch == nil) != row.empty {
				t.Fatalf("AcceptAdd = %+v, %v; want empty=%t, nil", batch, err, row.empty)
			}
		})
	}
}

func TestDecisions(t *testing.T) {
	fresh := credential.Record{Schema: credential.RecordSchema, Raw: []byte("fresh"), Dataset: "d", BoundKey: "fresh", Version: 999, AddedVersion: 999, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
	for _, row := range []struct {
		name     string
		state    func() State
		decide   func(State) (Change, error)
		want     error
		argument bool
		version  uint64
		records  int
		grants   int
	}{
		{name: "no-grant expectation conflicts with existing grant", decide: func(s State) (Change, error) {
			return add(s, []credential.Record{fresh}, wallet.GrantWrite{ID: t.Name(), Value: []byte("new")})
		}, want: wallet.ErrConflict},
		{name: "stale grant", decide: func(s State) (Change, error) {
			return add(s, []credential.Record{fresh}, wallet.GrantWrite{ID: t.Name(), Expect: 4, Value: []byte("new")})
		}, want: wallet.ErrConflict},
		{name: "stored ID before BoundKey", decide: func(s State) (Change, error) {
			return add(s, []credential.Record{s.Records[ID([]byte("a"))]}, wallet.GrantWrite{})
		}, want: wallet.ErrConflict},
		{name: "repeated ID", decide: func(s State) (Change, error) { return add(s, []credential.Record{fresh, fresh}, wallet.GrantWrite{}) }, want: wallet.ErrConflict},
		{name: "taken BoundKey", decide: func(s State) (Change, error) {
			a := fresh
			a.BoundKey = "a"
			return add(s, []credential.Record{a}, wallet.GrantWrite{})
		}, want: issuance.ErrBoundKey},
		{name: "repeated BoundKey", decide: func(s State) (Change, error) {
			a := fresh
			b := fresh
			b.Raw = []byte("second")
			return add(s, []credential.Record{a, b}, wallet.GrantWrite{})
		}, want: issuance.ErrBoundKey},
		{name: "unbound keys", decide: func(s State) (Change, error) {
			a := fresh
			b := fresh
			a.BoundKey = ""
			b.BoundKey = ""
			b.Raw = []byte("second")
			return add(s, []credential.Record{a, b}, wallet.GrantWrite{})
		}, version: 8, records: 2},
		{name: "record only leaves grant alone", decide: func(s State) (Change, error) { return add(s, []credential.Record{fresh}, wallet.GrantWrite{}) }, version: 7, records: 1},
		{name: "reference grant with batch", decide: func(s State) (Change, error) {
			return add(s, []credential.Record{fresh}, wallet.GrantWrite{ID: t.Name(), Expect: 5, ReferenceOnly: true})
		}, version: 7, records: 1, grants: 0},
		{name: "first grant with batch", state: func() State { s := snapshot(); delete(s.Grants, "d"); return s }, decide: func(s State) (Change, error) {
			return add(s, []credential.Record{fresh}, wallet.GrantWrite{ID: t.Name(), Value: []byte("new")})
		}, version: 8, records: 1, grants: 1},
		{name: "removed grant refuses stale refresh", state: func() State { s := snapshot(); delete(s.Grants, "d"); return s }, decide: func(s State) (Change, error) {
			return add(s, []credential.Record{fresh}, wallet.GrantWrite{ID: t.Name(), Expect: 5, Value: []byte("new")})
		}, want: wallet.ErrConflict},
		{name: "exhausted batch", state: func() State { s := snapshot(); s.Version = math.MaxUint64; return s }, decide: func(s State) (Change, error) { return add(s, []credential.Record{fresh}, wallet.GrantWrite{}) }, argument: true},
		{name: "Put unreadable before absent or stale", decide: func(s State) (Change, error) {
			a := fresh
			a.Verification.ClaimDisplay = []credential.ClaimDisplay{{Path: credential.ClaimPath{json.Number("1e1000")}}}
			return Put(s, a, 0)
		}, argument: true},
		{name: "Put absent", decide: func(s State) (Change, error) { return Put(s, fresh, 0) }, want: wallet.ErrNotFound},
		{name: "Put stale before changed Dataset", decide: func(s State) (Change, error) {
			a := s.Records[ID([]byte("a"))]
			a.Dataset = "other"
			return Put(s, a, 0)
		}, want: wallet.ErrConflict},
		{name: "Put Dataset immutable", decide: func(s State) (Change, error) {
			a := s.Records[ID([]byte("a"))]
			a.Dataset = "other"
			return Put(s, a, 1)
		}, argument: true},
		{name: "Put BoundKey immutable", decide: func(s State) (Change, error) {
			a := s.Records[ID([]byte("a"))]
			a.BoundKey = "other"
			return Put(s, a, 1)
		}, argument: true},
		{name: "Put keeps instance", decide: func(s State) (Change, error) {
			a := s.Records[ID([]byte("a"))]
			a.AddedVersion = 999
			return Put(s, a, 1)
		}, version: 7, records: 1},
		{name: "Delete absent", decide: func(s State) (Change, error) { return Delete(s, "absent", 1) }, want: wallet.ErrNotFound},
		{name: "Delete stale instance", decide: func(s State) (Change, error) { return Delete(s, ID([]byte("a")), 9) }, want: wallet.ErrConflict},
		{name: "Delete leaves sibling grant", decide: func(s State) (Change, error) { return Delete(s, ID([]byte("a")), 1) }, version: 6, records: 1},
		{name: "Delete last cascades grant", state: func() State { s := snapshot(); delete(s.Records, ID([]byte("b"))); return s }, decide: func(s State) (Change, error) { return Delete(s, ID([]byte("a")), 1) }, version: 6, records: 1, grants: 1},
		{name: "grant has no Dataset", decide: func(s State) (Change, error) {
			return PutGrant(s, wallet.GrantUpdate{ID: "absent", Expect: 1, ExpectDatasets: []credential.DatasetID{"absent"}, Value: []byte{}})
		}, want: wallet.ErrNotFound},
		{name: "grant cannot be created alone", decide: func(s State) (Change, error) {
			return PutGrant(s, wallet.GrantUpdate{ID: "d", ExpectDatasets: []credential.DatasetID{"d"}, Value: []byte{}})
		}, argument: true},
		{name: "grant CAS", decide: func(s State) (Change, error) {
			return PutGrant(s, wallet.GrantUpdate{ID: "d", Expect: 4, ExpectDatasets: []credential.DatasetID{"d"}, Value: []byte{}})
		}, want: wallet.ErrConflict},
		{name: "grant rotates", decide: func(s State) (Change, error) {
			return PutGrant(s, wallet.GrantUpdate{ID: "d", Expect: 5, ExpectDatasets: []credential.DatasetID{"d"}, Value: []byte("new")})
		}, version: 7, grants: 1},
		{name: "grant delete CAS", decide: func(s State) (Change, error) { return DeleteGrant(s, "d", 4) }, want: wallet.ErrConflict},
		{name: "grant deletes", decide: func(s State) (Change, error) { return DeleteGrant(s, "d", 5) }, version: 6, grants: 1},
		{name: "grant absent deletion", decide: func(s State) (Change, error) { return DeleteGrant(s, "absent", 5) }, version: 6},
	} {
		t.Run(row.name, func(t *testing.T) {
			seed := snapshot
			if row.state != nil {
				seed = row.state
			}
			state, before := seed(), seed()
			change, err := row.decide(state)
			if !reflect.DeepEqual(state, before) {
				t.Fatal("decision changed input state")
			}
			if row.argument {
				repotest.TestArgument(t, err)
				if !reflect.DeepEqual(change, Change{}) {
					t.Fatal("refusal contains writes")
				}
				return
			}
			if row.want != nil {
				if !errors.Is(err, row.want) {
					t.Fatalf("error=%v; want %v", err, row.want)
				}
				if !reflect.DeepEqual(change, Change{}) {
					t.Fatal("refusal contains writes")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if change.Version != row.version || len(change.Records) != row.records || len(change.Grants) != row.grants {
				t.Fatalf("change=%+v", change)
			}
			for id, record := range change.Records {
				if record == nil {
					continue
				}
				if record.Version == 0 || record.Version == 999 {
					t.Fatal("input version was kept")
				}
				if old, ok := state.Records[id]; ok {
					if record.AddedVersion != old.AddedVersion {
						t.Fatal("Put changed AddedVersion")
					}
				} else if record.AddedVersion != record.Version {
					t.Fatal("Add did not assign AddedVersion")
				}
			}
		})
	}
}

func TestStoredVersionsAndSchema(t *testing.T) {
	valid := snapshot().Records[ID([]byte("a"))]
	if err := recordcodec.ValidateMetadata(valid); err != nil {
		t.Fatal(err)
	}
	for _, alter := range []func(*credential.Record){func(r *credential.Record) { r.Schema = "3.0.0" }, func(r *credential.Record) { r.Version = 0 }, func(r *credential.Record) { r.AddedVersion = 0 }} {
		record := valid
		alter(&record)
		if err := recordcodec.ValidateMetadata(record); !errors.Is(err, credential.ErrSchema) {
			t.Fatalf("stored record error=%v", err)
		}
	}
	if err := ValidateGrant(wallet.Grant{}); !errors.Is(err, credential.ErrSchema) {
		t.Fatalf("stored grant error=%v", err)
	}
}
