package repotest

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
)

func TestCommittedInOrder(t *testing.T) {
	before := grantMembers{storage.Grant{ID: "g", Version: 1}, []credential.Record{{Version: 1}}, true}
	after := grantMembers{storage.Grant{ID: "g", Version: 2}, []credential.Record{{Version: 2}}, true}
	mixed := grantMembers{before.Grant, after.Records, true}
	for _, tc := range []struct {
		name     string
		states   []grantMembers
		seen     []grantMembersObservation
		rejectAt int
	}{
		{"stale", []grantMembers{before, after}, []grantMembersObservation{{before, 1, 1}}, 0},
		{"future", []grantMembers{before, after}, []grantMembersObservation{{after, 0, 0}}, 0},
		{"mixed", []grantMembers{before, after}, []grantMembersObservation{{mixed, 0, 1}}, 0},
		{"backward", []grantMembers{before, after}, []grantMembersObservation{{after, 0, 1}, {before, 0, 1}}, 1},
		{"bracketed change", []grantMembers{before, after}, []grantMembersObservation{{before, 0, 0}, {before, 0, 1}, {after, 0, 1}, {after, 1, 1}}, -1},
		{"repeated projection", []grantMembers{before, before, after}, []grantMembersObservation{{before, 0, 0}, {before, 1, 1}, {before, 1, 1}, {after, 2, 2}}, -1},
		{"earliest duplicate", []grantMembers{before, after, before}, []grantMembersObservation{{before, 0, 2}, {after, 0, 2}}, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at, ok := committedInOrder(tc.seen, tc.states)
			if ok != (tc.rejectAt < 0) || !ok && at != tc.rejectAt {
				t.Fatalf("committedInOrder = (%d, %t), want rejection index %d (-1 means accepted)", at, ok, tc.rejectAt)
			}
		})
	}
}
