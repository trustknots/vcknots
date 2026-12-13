package repository

import (
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"pgregory.net/rapid"
)

func failedEnd(id issuance.ID, holders, grants []string) storage.IssuanceEnd {
	return storage.IssuanceEnd{ID: id, Mode: issuance.EndModeFail, State: issuance.StateFailed, Dataset: "dataset", Failure: issuance.EndFailureObservedFailure, HolderKeys: holders, GrantKeys: grants}
}

func TestListPendingIssuanceEnds(t *testing.T) {
	for _, row := range []struct {
		name string
		s    State
		want []issuance.ID
	}{
		{name: "no ends", s: State{}},
		{
			name: "end-only holder outside the shared queue",
			s:    State{Ends: map[issuance.ID]storage.IssuanceEnd{"end": failedEnd("end", []string{"holder"}, nil)}},
			want: []issuance.ID{"end"},
		},
		{
			name: "grant-only work is listed while queued",
			s: State{
				Ends:      map[issuance.ID]storage.IssuanceEnd{"end": failedEnd("end", nil, []string{"grant"})},
				GrantKeys: map[string]bool{"grant": true},
			},
			want: []issuance.ID{"end"},
		},
		{
			name: "historical grant ID after acknowledgment is not work",
			s:    State{Ends: map[issuance.ID]storage.IssuanceEnd{"end": failedEnd("end", nil, []string{"grant"})}},
		},
		{
			name: "one key in both roles lists the end once",
			s: State{
				Ends:      map[issuance.ID]storage.IssuanceEnd{"end": failedEnd("end", []string{"both"}, []string{"both"})},
				GrantKeys: map[string]bool{"both": true},
			},
			want: []issuance.ID{"end"},
		},
		{
			name: "one key in two ends lists both",
			s: State{Ends: map[issuance.ID]storage.IssuanceEnd{
				"b": failedEnd("b", []string{"shared"}, nil),
				"a": failedEnd("a", []string{"shared"}, nil),
			}},
			want: []issuance.ID{"a", "b"},
		},
		{
			name: "keys a record or grant references are not work",
			s: State{
				Ends: map[issuance.ID]storage.IssuanceEnd{
					"record": failedEnd("record", []string{"bound"}, nil),
					"dpop":   failedEnd("dpop", nil, []string{"dpop"}),
					"client": failedEnd("client", []string{"client"}, nil),
				},
				Records:   map[credential.ID]credential.Record{"r": {BoundKey: "bound"}},
				Grants:    map[string]storage.Grant{"g": {ID: "g", KeyID: "dpop", ClientInstanceKeyID: "client"}},
				GrantKeys: map[string]bool{"dpop": true},
			},
		},
		{
			name: "a clean end beside a pending one",
			s: State{Ends: map[issuance.ID]storage.IssuanceEnd{
				"clean":   failedEnd("clean", nil, nil),
				"pending": failedEnd("pending", []string{"holder"}, nil),
			}},
			want: []issuance.ID{"pending"},
		},
		{
			// UTF-16 code unit order puts U+1F600 (a surrogate pair) before U+FF61.
			name: "UTF-8 byte order",
			s: State{Ends: map[issuance.ID]storage.IssuanceEnd{
				"｡":          failedEnd("｡", []string{"k1"}, nil),
				"\U0001f600": failedEnd("\U0001f600", []string{"k2"}, nil),
				"z":          failedEnd("z", []string{"k3"}, nil),
			}},
			want: []issuance.ID{"z", "｡", "\U0001f600"},
		},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := ListPendingIssuanceEnds(row.s); !slices.Equal(got, row.want) {
				t.Fatalf("ListPendingIssuanceEnds = %q; want %q", got, row.want)
			}
		})
	}
}

// TestListPendingIssuanceEndsProperty checks that the listing names exactly
// the ends whose lookup has work, sorted and once each, and changes nothing.
func TestListPendingIssuanceEndsProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		keys := []string{"k0", "k1", "k2", "k3", "｡", "\U0001f600"}
		keyGen := rapid.SampledFrom(keys)
		subset := func(label string) []string {
			picked := rapid.SliceOfDistinct(keyGen, rapid.ID[string]).Draw(rt, label)
			slices.Sort(picked)
			return picked
		}
		s := State{Ends: map[issuance.ID]storage.IssuanceEnd{}, GrantKeys: map[string]bool{}, Records: map[credential.ID]credential.Record{}, Grants: map[string]storage.Grant{}}
		for _, id := range rapid.SliceOfDistinct(rapid.SampledFrom([]issuance.ID{"a", "b", "｡", "\U0001f600", "z"}), rapid.ID[issuance.ID]).Draw(rt, "ends") {
			s.Ends[id] = failedEnd(id, subset("holders"+string(id)), subset("grants"+string(id)))
		}
		for _, k := range subset("queued") {
			s.GrantKeys[k] = true
		}
		for _, k := range subset("bound") {
			s.Records[credential.ID("r"+k)] = credential.Record{BoundKey: k}
		}
		for _, k := range subset("dpop") {
			s.Grants["g"+k] = storage.Grant{ID: "g" + k, KeyID: k}
		}
		before := cloneState(s)
		got := ListPendingIssuanceEnds(s)
		if !reflect.DeepEqual(before, s) {
			rt.Fatal("listing changed the snapshot")
		}
		if err := storage.ValidatePendingIssuanceEnds(got); err != nil {
			rt.Fatalf("listing %q breaks the listing contract: %v", got, err)
		}
		for id := range s.Ends {
			end, _ := LookupIssuanceEnd(s, id)
			if pending := len(end.HolderKeys)+len(end.GrantKeys) > 0; pending != slices.Contains(got, id) {
				rt.Fatalf("end %q pending=%t but listed=%t", id, pending, !pending)
			}
		}
		for _, id := range got {
			if _, ok := s.Ends[id]; !ok {
				rt.Fatalf("listed %q is not a stored end", id)
			}
		}
	})
}

func cloneState(s State) State {
	c := s
	c.Ends = maps.Clone(s.Ends)
	for id, end := range c.Ends {
		end.HolderKeys, end.GrantKeys = slices.Clone(end.HolderKeys), slices.Clone(end.GrantKeys)
		c.Ends[id] = end
	}
	c.GrantKeys, c.Records, c.Grants = maps.Clone(s.GrantKeys), maps.Clone(s.Records), maps.Clone(s.Grants)
	return c
}
