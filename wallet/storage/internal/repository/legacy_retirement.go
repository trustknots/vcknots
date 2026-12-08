package repository

import (
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet/storage"
)

// RetireUnallocatedKey queues keyID for deletion when no allocation records
// it, no record or grant references it, and no terminal decision lists it. A
// key already queued, which no terminal decision lists, succeeds unchanged.
// A terminal decision keeps the grant keys it queued as history after their
// deletion is acknowledged, and reads its pending work through the queue, so
// a key it lists is refused even when it is no longer queued.
func RetireUnallocatedKey(s State, keyID string) (Change, error) {
	if err := storage.ValidateID(keyID); err != nil {
		return Change{}, err
	}
	if a, ok := allocationOf(s, keyID); ok {
		return Change{}, fmt.Errorf("%w: key %q belongs to allocation %q", storage.ErrConflict, keyID, a.ID)
	}
	if hasKeyReference(s, Change{}, keyID) {
		return Change{}, fmt.Errorf("%w: key %q is referenced", storage.ErrConflict, keyID)
	}
	if terminalKeyListed(s, keyID) {
		return Change{}, fmt.Errorf("%w: key %q belongs to a terminal decision", storage.ErrConflict, keyID)
	}
	change := Change{Version: s.Version}
	if !s.GrantKeys[keyID] {
		change.GrantKeys = map[string]bool{keyID: true}
	}
	return change, nil
}

// terminalKeyListed reports whether a terminal decision lists keyID among
// its holder or grant keys.
func terminalKeyListed(s State, keyID string) bool {
	for _, end := range s.Ends {
		if slices.Contains(end.HolderKeys, keyID) || slices.Contains(end.GrantKeys, keyID) {
			return true
		}
	}
	return false
}
