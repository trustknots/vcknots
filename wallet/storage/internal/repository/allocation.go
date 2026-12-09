package repository

import (
	"encoding/json/jsontext"
	"fmt"
	"slices"
	"strings"

	json "encoding/json/v2"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// BeginKeyAllocation records a Pending intent, or returns the stored one for an equal Owner and Spec.
func BeginKeyAllocation(s State, a storage.KeyAllocation) (Change, storage.KeyAllocation, error) {
	a.State, a.Keys = storage.KeyAllocationPending, nil
	if err := storage.ValidateKeyAllocation(a); err != nil {
		return Change{}, storage.KeyAllocation{}, err
	}
	if stored, ok := s.Allocations[a.ID]; ok {
		if stored.Owner != a.Owner || !stored.Spec.Equal(a.Spec) {
			return Change{}, storage.KeyAllocation{}, fmt.Errorf("%w: allocation %q has another owner or Spec", storage.ErrConflict, a.ID)
		}
		return Change{Version: s.Version}, cloneAllocation(stored), nil
	}
	a.Spec = cloneSpec(a.Spec)
	// Only a new row has a complete member history; a replay never adds one.
	members := Members{Histories: map[key.AllocationID]bool{a.ID: true}}
	return Change{Version: s.Version, Allocations: map[key.AllocationID]storage.KeyAllocation{a.ID: a}, Members: members}, cloneAllocation(a), nil
}

// RecordAllocatedKeys records the batch of a Pending allocation once.
func RecordAllocatedKeys(s State, id key.AllocationID, keys []string) (Change, storage.KeyAllocation, error) {
	if err := storage.ValidateID(string(id)); err != nil {
		return Change{}, storage.KeyAllocation{}, err
	}
	a, ok := s.Allocations[id]
	if !ok {
		return Change{}, storage.KeyAllocation{}, storage.ErrNotFound
	}
	if err := storage.ValidateAllocatedKeys(a.Spec, keys); err != nil {
		return Change{}, storage.KeyAllocation{}, err
	}
	if a.Keys != nil {
		if !slices.Equal(a.Keys, keys) {
			return Change{}, storage.KeyAllocation{}, fmt.Errorf("%w: allocation %q recorded another batch", storage.ErrConflict, id)
		}
		if a.State != storage.KeyAllocationPending {
			return Change{}, cloneAllocation(a), issuance.ErrTransition
		}
		return Change{Version: s.Version}, cloneAllocation(a), nil
	}
	if a.State != storage.KeyAllocationPending {
		return Change{}, cloneAllocation(a), issuance.ErrTransition
	}
	for _, k := range keys {
		if owner, held := allocationOf(s, k); held || hasKeyReference(s, Change{}, k) || s.GrantKeys[k] || terminalHolderKeyPending(s, k) {
			return Change{}, storage.KeyAllocation{}, fmt.Errorf("%w: key %q of allocation %q is already held by %q", storage.ErrConflict, k, id, owner.ID)
		}
	}
	a.Keys = slices.Clone(keys)
	return Change{Version: s.Version, Allocations: map[key.AllocationID]storage.KeyAllocation{id: a}}, cloneAllocation(a), nil
}

// AbortKeyAllocation records the owner's abort of a Pending allocation.
func AbortKeyAllocation(s State, id key.AllocationID, owner string) (Change, storage.KeyAllocation, error) {
	if err := storage.ValidateID(string(id)); err != nil {
		return Change{}, storage.KeyAllocation{}, err
	}
	a, ok := s.Allocations[id]
	if !ok {
		return Change{}, storage.KeyAllocation{}, storage.ErrNotFound
	}
	if a.Owner != owner {
		return Change{}, storage.KeyAllocation{}, fmt.Errorf("%w: allocation %q has another owner", storage.ErrConflict, id)
	}
	switch a.State {
	case storage.KeyAllocationAborted, storage.KeyAllocationReleased:
		return Change{Version: s.Version}, cloneAllocation(a), nil
	case storage.KeyAllocationAdopted:
		return Change{}, cloneAllocation(a), issuance.ErrTransition
	}
	a.State = storage.KeyAllocationAborted
	return Change{Version: s.Version, Allocations: map[key.AllocationID]storage.KeyAllocation{id: a}}, cloneAllocation(a), nil
}

// LookupKeyAllocation returns a copy of the named allocation.
func LookupKeyAllocation(s State, id key.AllocationID) (storage.KeyAllocation, bool) {
	a, ok := s.Allocations[id]
	return cloneAllocation(a), ok
}

// KeyAllocationOf returns the allocation whose recorded batch holds keyID.
func KeyAllocationOf(s State, keyID string) (storage.KeyAllocation, bool) {
	a, ok := allocationOf(s, keyID)
	return cloneAllocation(a), ok
}

func allocationOf(s State, keyID string) (storage.KeyAllocation, bool) {
	for _, a := range s.Allocations {
		if slices.Contains(a.Keys, keyID) {
			return a, true
		}
	}
	return storage.KeyAllocation{}, false
}

// ListKeyReleases returns, sorted, the aborted allocations awaiting an acknowledged Release.
func ListKeyReleases(s State) []key.AllocationID {
	var ids []key.AllocationID
	for id, a := range s.Allocations {
		if a.State == storage.KeyAllocationAborted {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// AcknowledgeKeyRelease moves an aborted allocation to Released.
func AcknowledgeKeyRelease(s State, id key.AllocationID) (Change, storage.KeyAllocation, error) {
	if err := storage.ValidateID(string(id)); err != nil {
		return Change{}, storage.KeyAllocation{}, err
	}
	a, ok := s.Allocations[id]
	if !ok {
		return Change{}, storage.KeyAllocation{}, storage.ErrNotFound
	}
	switch a.State {
	case storage.KeyAllocationReleased:
		return Change{Version: s.Version}, cloneAllocation(a), nil
	case storage.KeyAllocationPending, storage.KeyAllocationAdopted:
		return Change{}, cloneAllocation(a), issuance.ErrTransition
	}
	a.State = storage.KeyAllocationReleased
	return Change{Version: s.Version, Allocations: map[key.AllocationID]storage.KeyAllocation{id: a}}, cloneAllocation(a), nil
}

// KeyReferenced reports whether a record or grant references keyID or its deletion is pending.
func KeyReferenced(s State, keyID string) bool {
	return hasKeyReference(s, Change{}, keyID) || s.GrantKeys[keyID] || terminalHolderKeyPending(s, keyID)
}

// attachment is one key reference a write adds, with the owner and use an
// allocation must have for the write to adopt it.
type attachment struct {
	key   string
	owner string
	use   key.Use
}

// adoptAttached adopts, within change, each Pending allocation holding an
// attached key whose owner and use match the reference. An adopted allocation
// accepts a new reference only for a member adoptedMemberEligible allows. Any
// other Pending, adopted, aborted or released allocation of an attached key
// refuses the write.
// issuanceID is the Add's issuance, empty for an import; flow is the grant's
// KeyFlow; grant is the attached grant, or nil.
func adoptAttached(s State, change *Change, issuanceID issuance.ID, flow string, grant *storage.Grant) error {
	var attached []attachment
	holderOwner := ""
	if issuanceID != "" {
		holderOwner = storage.IssuanceKeyOwner(issuanceID)
	}
	for _, record := range change.Records {
		if record != nil && record.BoundKey != "" {
			attached = append(attached, attachment{record.BoundKey, holderOwner, key.UseCredentialBinding})
		}
	}
	if grant != nil {
		grantOwner := ""
		if flow != "" {
			grantOwner = storage.FlowKeyOwner(flow)
		}
		attached = append(attached, attachment{grant.KeyID, grantOwner, key.UseDPoP}, attachment{grant.ClientInstanceKeyID, grantOwner, key.UseClientInstance})
	}
	// Every reference is judged against the state the write started from, and
	// the write adopts only when all of them hold.
	adopted := map[key.AllocationID]storage.KeyAllocation{}
	for _, at := range attached {
		a, ok := allocationOf(s, at.key)
		if at.key == "" || !ok {
			continue
		}
		switch a.State {
		case storage.KeyAllocationAborted, storage.KeyAllocationReleased:
			return fmt.Errorf("%w: key %q belongs to abandoned allocation %q", storage.ErrConflict, at.key, a.ID)
		case storage.KeyAllocationAdopted:
			// A shared grant or a re-registered holder key keeps its use, not its first owner.
			if err := adoptedMemberEligible(s, a, at.key, at.use); err != nil {
				return err
			}
		case storage.KeyAllocationPending:
			if at.owner == "" || a.Owner != at.owner || a.Spec.Use != at.use {
				return fmt.Errorf("%w: key %q belongs to allocation %q of another owner or use", storage.ErrConflict, at.key, a.ID)
			}
			a.State = storage.KeyAllocationAdopted
			adopted[a.ID] = a
		}
	}
	for id, a := range adopted {
		if change.Allocations == nil {
			change.Allocations = make(map[key.AllocationID]storage.KeyAllocation)
		}
		change.Allocations[id] = a
	}
	return nil
}

// keyAuthorized reports whether a terminal decision may queue keyID for
// removal: no allocation records the key, which is the earlier ID-based path,
// or the allocation recording it belongs to owner with one of uses. An empty
// owner authorizes no allocation, and another owner's allocation stays as it is.
func keyAuthorized(s State, keyID, owner string, uses ...key.Use) bool {
	a, ok := allocationOf(s, keyID)
	return !ok || owner != "" && a.Owner == owner && slices.Contains(uses, a.Spec.Use)
}

// abortOwned aborts, within change, the Pending allocations owner holds and
// those holding keys, which the caller authorized with keyAuthorized.
func abortOwned(s State, change *Change, owner string, keys []string) {
	for id, a := range s.Allocations {
		if a.State != storage.KeyAllocationPending {
			continue
		}
		if a.Owner != owner && !slices.ContainsFunc(keys, func(k string) bool { return slices.Contains(a.Keys, k) }) {
			continue
		}
		a.State = storage.KeyAllocationAborted
		if change.Allocations == nil {
			change.Allocations = make(map[key.AllocationID]storage.KeyAllocation)
		}
		change.Allocations[id] = a
	}
}

// validateAllocations refuses a stored allocation that is invalid, shares a key, or whose aborted key is referenced.
func validateAllocations(s State) error {
	holders := map[string]key.AllocationID{}
	for id, a := range s.Allocations {
		if a.ID != id {
			return fmt.Errorf("%w: allocation identity", credential.ErrSchema)
		}
		if err := storage.ValidateKeyAllocation(a); err != nil {
			return fmt.Errorf("%w: %w", credential.ErrSchema, err)
		}
		for _, k := range a.Keys {
			if _, shared := holders[k]; shared {
				return fmt.Errorf("%w: allocations share a key", credential.ErrSchema)
			}
			holders[k] = id
			if (a.State == storage.KeyAllocationAborted || a.State == storage.KeyAllocationReleased) && hasKeyReference(s, Change{}, k) {
				return fmt.Errorf("%w: aborted allocation key is referenced", credential.ErrSchema)
			}
		}
	}
	return nil
}

func cloneAllocation(a storage.KeyAllocation) storage.KeyAllocation {
	a.Spec = cloneSpec(a.Spec)
	a.Keys = slices.Clone(a.Keys)
	return a
}

func cloneSpec(spec key.Spec) key.Spec {
	spec.Storage, spec.UserAuthentication = slices.Clone(spec.Storage), slices.Clone(spec.UserAuthentication)
	return spec
}

type allocationSpec struct {
	Algorithm          key.Algorithm `json:"algorithm"`
	Count              int           `json:"count"`
	Use                key.Use       `json:"use"`
	Storage            []string      `json:"key_storage"`
	UserAuthentication []string      `json:"user_authentication"`
}

type allocationRecord struct {
	ID    key.AllocationID `json:"id"`
	Owner string           `json:"owner"`
	Spec  allocationSpec   `json:"spec"`
	State string           `json:"state"`
	Keys  []string         `json:"keys"`
}

var allocationStates = map[storage.KeyAllocationState]string{
	storage.KeyAllocationPending:  "pending",
	storage.KeyAllocationAdopted:  "adopted",
	storage.KeyAllocationAborted:  "aborted",
	storage.KeyAllocationReleased: "released",
}

// MarshalAllocation encodes the stored form of a valid allocation.
func MarshalAllocation(a storage.KeyAllocation) ([]byte, error) {
	if err := storage.ValidateKeyAllocation(a); err != nil {
		return nil, err
	}
	spec := allocationSpec{a.Spec.Algorithm, a.Spec.Count, a.Spec.Use, nonNil(a.Spec.Storage), nonNil(a.Spec.UserAuthentication)}
	return json.Marshal(allocationRecord{a.ID, a.Owner, spec, allocationStates[a.State], a.Keys})
}

// UnmarshalAllocation decodes every required member of a stored allocation and checks its storage key.
func UnmarshalAllocation(id key.AllocationID, raw []byte) (storage.KeyAllocation, error) {
	var row allocationRecord
	if err := unmarshalStrict(raw, &row, "id", "owner", "spec", "state"); err != nil {
		return storage.KeyAllocation{}, fmt.Errorf("%w: allocation row: %w", credential.ErrSchema, err)
	}
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(raw, &fields); err != nil {
		return storage.KeyAllocation{}, fmt.Errorf("%w: allocation row: %w", credential.ErrSchema, err)
	}
	if _, ok := fields["keys"]; !ok {
		return storage.KeyAllocation{}, fmt.Errorf("%w: allocation row requires keys", credential.ErrSchema)
	}
	var spec allocationSpec
	if err := unmarshalStrict(fields["spec"], &spec, "algorithm", "count", "use", "key_storage", "user_authentication"); err != nil {
		return storage.KeyAllocation{}, fmt.Errorf("%w: allocation row: %w", credential.ErrSchema, err)
	}
	a := storage.KeyAllocation{
		ID: row.ID, Owner: row.Owner, Keys: row.Keys,
		Spec: key.Spec{Algorithm: spec.Algorithm, Count: spec.Count, Use: spec.Use, Protection: key.Protection{Storage: spec.Storage, UserAuthentication: spec.UserAuthentication}},
	}
	for state, name := range allocationStates {
		if name == row.State {
			a.State = state
		}
	}
	if len(a.Keys) == 0 {
		a.Keys = nil
	}
	if len(a.Spec.Storage) == 0 {
		a.Spec.Storage = nil
	}
	if len(a.Spec.UserAuthentication) == 0 {
		a.Spec.UserAuthentication = nil
	}
	if a.ID != id {
		return storage.KeyAllocation{}, fmt.Errorf("%w: allocation row ID differs", credential.ErrSchema)
	}
	if err := storage.ValidateKeyAllocation(a); err != nil {
		return storage.KeyAllocation{}, fmt.Errorf("%w: %w", credential.ErrSchema, err)
	}
	return a, nil
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

// unmarshalStrict decodes an object that has every named member, none null, and no other member.
func unmarshalStrict(raw []byte, v any, names ...string) error {
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(raw, &fields, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	for _, name := range names {
		if value, ok := fields[name]; !ok || strings.TrimSpace(string(value)) == "null" {
			return fmt.Errorf("requires %s", name)
		}
	}
	return json.Unmarshal(raw, v, json.RejectUnknownMembers(true))
}
