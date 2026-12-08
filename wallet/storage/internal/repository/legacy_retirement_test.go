package repository_test

import (
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/repository"
)

func TestRetireUnallocatedKeyLeavesTerminalWork(t *testing.T) {
	s := repository.State{
		GrantKeys: map[string]bool{"candidate": true, "queued": true},
		Ends: map[issuance.ID]storage.IssuanceEnd{
			"i": {ID: "i", HolderKeys: []string{"holder"}, GrantKeys: []string{"acknowledged", "candidate"}},
		},
	}
	// A terminal decision keeps an acknowledged grant key as history.
	for _, k := range []string{"holder", "candidate", "acknowledged"} {
		if _, err := repository.RetireUnallocatedKey(s, k); !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("RetireUnallocatedKey(%s) = %v; want ErrConflict", k, err)
		}
	}
	if change, err := repository.RetireUnallocatedKey(s, "queued"); err != nil || change.GrantKeys != nil {
		t.Fatalf("RetireUnallocatedKey of a queued key = %+v, %v; want no change", change, err)
	}
	if change, err := repository.RetireUnallocatedKey(s, "unlisted"); err != nil || !change.GrantKeys["unlisted"] {
		t.Fatalf("RetireUnallocatedKey of an unlisted key = %+v, %v; want it queued", change, err)
	}
}
