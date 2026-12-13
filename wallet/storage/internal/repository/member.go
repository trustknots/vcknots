package repository

import (
	"bytes"
	"fmt"
	"slices"

	json "encoding/json/v2"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// MemberPhase is how far the Repository's retirement of an Adopted member has
// gone. It never goes back.
type MemberPhase uint8

const (
	// MemberPending means the decision is recorded and its work is queued.
	MemberPending MemberPhase = iota + 1
	// MemberAcknowledged means an acknowledgment removed some of that work.
	MemberAcknowledged
)

// MemberRetirement records that the Repository retired one member of an
// Adopted allocation. It is never deleted while the allocation row exists.
type MemberRetirement struct {
	Allocation key.AllocationID
	Phase      MemberPhase
}

// Members holds the Repository's facts about allocation members, apart from
// the allocation rows, so that every allocation answer stays as it was.
type Members struct {
	// Retirements is keyed by member key ID.
	Retirements map[string]MemberRetirement
	// Histories names each allocation prepared with complete member history.
	// Only a new Prepare writes it; a replay or a migration never does.
	Histories map[key.AllocationID]bool
}

// adoptedMemberEligible decides whether keyID, a member of the Adopted
// allocation a, may take a new reference of use. Every answer comes from the
// state the write started from and from positive Repository facts: a member
// with a retirement fact or pending work is refused, and otherwise it needs a
// live reference or its allocation's complete history. The Key Store is never
// asked.
func adoptedMemberEligible(s State, a storage.KeyAllocation, keyID string, use key.Use) error {
	if a.Spec.Use != use {
		return fmt.Errorf("%w: key %q of allocation %q has another use", storage.ErrConflict, keyID, a.ID)
	}
	if _, retired := s.Members.Retirements[keyID]; retired {
		return fmt.Errorf("%w: key %q of allocation %q is retired", storage.ErrConflict, keyID, a.ID)
	}
	if s.GrantKeys[keyID] || terminalHolderKeyPending(s, keyID) {
		return fmt.Errorf("%w: key %q of allocation %q awaits retirement", storage.ErrConflict, keyID, a.ID)
	}
	if hasKeyReference(s, Change{}, keyID) || s.Members.Histories[a.ID] {
		return nil
	}
	return fmt.Errorf("%w: key %q of allocation %q has unproven history", storage.ErrConflict, keyID, a.ID)
}

// acknowledgedMembers returns the retirement facts an acknowledgment change
// moves to acknowledged: those of each unreferenced Adopted member whose
// effective work, as s held it, the change removes at least partly. A member
// with no fact gets one; work queued before member facts existed has none.
func acknowledgedMembers(s State, change Change) map[string]MemberRetirement {
	if len(s.Allocations) == 0 {
		return nil
	}
	removed := make(map[string]struct{})
	for keyID, pending := range change.GrantKeys {
		if !pending && s.GrantKeys[keyID] {
			removed[keyID] = struct{}{}
		}
	}
	for id, updated := range change.Ends {
		// Both holder lists are sorted, so each comparison advances one list.
		remaining := updated.HolderKeys
		for _, keyID := range s.Ends[id].HolderKeys {
			for len(remaining) > 0 && remaining[0] < keyID {
				remaining = remaining[1:]
			}
			if len(remaining) == 0 || remaining[0] != keyID {
				removed[keyID] = struct{}{}
			}
		}
	}
	var facts map[string]MemberRetirement
	for keyID := range removed {
		a, ok := allocationOf(s, keyID)
		if !ok || a.State != storage.KeyAllocationAdopted || hasKeyReference(s, Change{}, keyID) || s.Members.Retirements[keyID].Phase == MemberAcknowledged {
			continue
		}
		if facts == nil {
			facts = make(map[string]MemberRetirement)
		}
		facts[keyID] = MemberRetirement{Allocation: a.ID, Phase: MemberAcknowledged}
	}
	return facts
}

// recordAcknowledged adds to an acknowledgment change the member facts it
// moves to acknowledged.
func recordAcknowledged(s State, change *Change) {
	for keyID, fact := range acknowledgedMembers(s, *change) {
		change.Members.setRetirement(keyID, fact)
	}
}

// retireMember is the one gate for every decision that gives a member of an
// Adopted allocation pending work. It records the member's pending fact in
// change and reports whether the work may be queued: never again for a member
// that already has a fact. A key no Adopted allocation records passes.
func retireMember(s State, change *Change, keyID string) bool {
	if _, retired := s.Members.Retirements[keyID]; retired {
		return false
	}
	if _, retired := change.Members.Retirements[keyID]; retired {
		return true
	}
	if a, ok := allocationOf(s, keyID); ok && a.State == storage.KeyAllocationAdopted {
		change.Members.setRetirement(keyID, MemberRetirement{Allocation: a.ID, Phase: MemberPending})
	}
	return true
}

func (m *Members) setRetirement(keyID string, fact MemberRetirement) {
	if m.Retirements == nil {
		m.Retirements = make(map[string]MemberRetirement)
	}
	m.Retirements[keyID] = fact
}

// validateMembers checks member facts against a complete snapshot. It refuses
// a path around the retirement gate in an allocation with complete history,
// and accepts every legacy state: an untracked allocation's pending work
// without facts, and a live reference to a member of unknown history.
func validateMembers(s State) error {
	m := s.Members
	if len(m.Retirements) == 0 && len(m.Histories) == 0 {
		return nil
	}
	if len(m.Retirements) > 0 {
		for keyID := range referencedKeys(s, Change{}) {
			if _, retired := m.Retirements[keyID]; retired {
				return fmt.Errorf("%w: retired member is referenced", credential.ErrSchema)
			}
		}
	}
	holderKeys := make(map[string]bool)
	for _, end := range s.Ends {
		for _, keyID := range end.HolderKeys {
			holderKeys[keyID] = true
		}
	}
	pending := func(keyID string) bool {
		return s.GrantKeys[keyID] || holderKeys[keyID]
	}
	for keyID, fact := range m.Retirements {
		if fact.Phase != MemberPending && fact.Phase != MemberAcknowledged {
			return fmt.Errorf("%w: member retirement phase", credential.ErrSchema)
		}
		a, ok := s.Allocations[fact.Allocation]
		if !ok || a.State != storage.KeyAllocationAdopted || !slices.Contains(a.Keys, keyID) {
			return fmt.Errorf("%w: member retirement names no Adopted member", credential.ErrSchema)
		}
		if fact.Phase == MemberPending && !pending(keyID) {
			return fmt.Errorf("%w: pending member retirement has no work", credential.ErrSchema)
		}
	}
	for id, complete := range m.Histories {
		if _, ok := s.Allocations[id]; !ok || !complete {
			return fmt.Errorf("%w: member history names no allocation", credential.ErrSchema)
		}
	}
	for id, a := range s.Allocations {
		if a.State != storage.KeyAllocationAdopted || !m.Histories[id] {
			continue
		}
		for _, keyID := range a.Keys {
			if _, retired := m.Retirements[keyID]; !retired && pending(keyID) {
				return fmt.Errorf("%w: pending work of a tracked member has no retirement", credential.ErrSchema)
			}
		}
	}
	return nil
}

var memberPhases = map[MemberPhase]string{MemberPending: "pending", MemberAcknowledged: "acknowledged"}

type memberRetirementRecord struct {
	Allocation key.AllocationID `json:"allocation"`
	Phase      string           `json:"phase"`
}

// MarshalMemberRetirement encodes the stored form of a member's fact.
func MarshalMemberRetirement(keyID string, fact MemberRetirement) ([]byte, error) {
	if err := validateMemberRetirement(keyID, fact); err != nil {
		return nil, err
	}
	return json.Marshal(memberRetirementRecord{fact.Allocation, memberPhases[fact.Phase]})
}

// UnmarshalMemberRetirement decodes every required member of a stored fact
// and checks its storage key.
func UnmarshalMemberRetirement(keyID string, raw []byte) (MemberRetirement, error) {
	var row memberRetirementRecord
	if err := unmarshalStrict(raw, &row, "allocation", "phase"); err != nil {
		return MemberRetirement{}, fmt.Errorf("%w: member retirement row: %w", credential.ErrSchema, err)
	}
	fact := MemberRetirement{Allocation: row.Allocation}
	for phase, name := range memberPhases {
		if name == row.Phase {
			fact.Phase = phase
		}
	}
	if err := validateMemberRetirement(keyID, fact); err != nil {
		return MemberRetirement{}, fmt.Errorf("%w: %w", credential.ErrSchema, err)
	}
	return fact, nil
}

func validateMemberRetirement(keyID string, fact MemberRetirement) error {
	if err := storage.ValidateID(keyID); err != nil {
		return fmt.Errorf("member key: %w", err)
	}
	if err := storage.ValidateID(string(fact.Allocation)); err != nil {
		return fmt.Errorf("member allocation: %w", err)
	}
	if _, ok := memberPhases[fact.Phase]; !ok {
		return fmt.Errorf("%w: member retirement phase %d", credential.ErrMalformed, fact.Phase)
	}
	return nil
}

// MemberHistoryValue is the one stored byte of a complete member history.
// Each store builds its own slice from it, so no stored entry shares memory.
const MemberHistoryValue byte = 1

// ValidateMemberHistory checks a stored complete-history entry.
func ValidateMemberHistory(id key.AllocationID, raw []byte) error {
	if err := storage.ValidateID(string(id)); err != nil || !bytes.Equal(raw, []byte{MemberHistoryValue}) {
		return fmt.Errorf("%w: member history entry", credential.ErrSchema)
	}
	return nil
}
