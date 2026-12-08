package repository

import (
	"slices"

	"github.com/trustknots/vcknots/wallet/issuance"
)

// ListPendingIssuanceEnds returns, once each in byte order, the issuances
// whose LookupIssuanceEnd in s still has holder or grant key work. It reads
// only s, so a stored grant ID that an acknowledgment cleared, or a key a
// record or grant still references, names no issuance.
func ListPendingIssuanceEnds(s State) []issuance.ID {
	// Work is usually empty after recovery. Keep only keys the terminal
	// rows can still owe, then exclude live references in one traversal.
	pending := make(map[string]bool)
	for _, end := range s.Ends {
		for _, keyID := range end.HolderKeys {
			pending[keyID] = true
		}
		for _, keyID := range end.GrantKeys {
			if s.GrantKeys[keyID] {
				pending[keyID] = true
			}
		}
	}
	if len(pending) == 0 {
		return nil
	}
	for keyID := range referencedKeys(s, Change{}) {
		delete(pending, keyID)
		if len(pending) == 0 {
			return nil
		}
	}

	work := endKeyWork{s.GrantKeys, func(keyID string) bool { return pending[keyID] }}
	var ids []issuance.ID
	for id, end := range s.Ends {
		if slices.ContainsFunc(end.HolderKeys, work.unreferenced) || slices.ContainsFunc(end.GrantKeys, work.grant) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}
