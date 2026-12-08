// Package repository decides atomic changes to credential records and grants.
package repository

import (
	"bytes"
	"errors"
	"fmt"
	"iter"
	"math"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/internal/recordcodec"
)

// Snapshot is a store snapshot taken inside its write transaction.
type Snapshot[R any] struct {
	Records     map[credential.ID]R
	Grants      map[string]storage.Grant
	Version     uint64
	GrantKeys   map[string]bool
	Ends        map[issuance.ID]storage.IssuanceEnd
	Allocations map[key.AllocationID]storage.KeyAllocation
	Members     Members
}

type State = Snapshot[credential.Record]

// Change contains replacements, with nil values deleting an entry and absent keys leaving it untouched.
type Change struct {
	Records      map[credential.ID]*credential.Record
	Grants       map[string]*storage.Grant
	Version      uint64
	GrantKeys    map[string]bool
	GrantVersion uint64
	Ends         map[issuance.ID]storage.IssuanceEnd
	Allocations  map[key.AllocationID]storage.KeyAllocation
	// Members holds new or advanced member facts; none is ever deleted.
	Members Members
}

// ID returns the repository key for raw.
func ID(raw []byte) credential.ID {
	return credential.IDFromRaw(raw)
}

type acceptedBatch struct {
	records []credential.Record
	grant   storage.GrantWrite
	dataset credential.DatasetID
	id      issuance.ID
}

// AcceptAdd accepts a valid non-empty batch, returning nil for an empty batch before any stored-state read.
func AcceptAdd(records []credential.Record, grant storage.GrantWrite, id issuance.ID) (*acceptedBatch, error) {
	if id != "" {
		if err := storage.ValidateID(string(id)); err != nil {
			return nil, err
		}
	}
	if err := storage.ValidateGrantWrite(records, grant); err != nil {
		return nil, err
	}
	if len(records) == 0 {
		if id == "" {
			return nil, nil
		}
		return &acceptedBatch{id: id}, nil
	}
	dataset := records[0].Dataset
	for _, record := range records {
		if record.Dataset == "" || record.Dataset != dataset {
			return nil, fmt.Errorf("repository: Add requires one non-empty Dataset")
		}
		if err := record.Validate(); err != nil {
			return nil, err
		}
		if record.BoundKey != "" {
			if err := storage.ValidateID(record.BoundKey); err != nil {
				return nil, err
			}
		}
	}
	return &acceptedBatch{records: records, grant: grant, dataset: dataset, id: id}, nil
}

func version(s State, count uint64) (uint64, error) {
	if math.MaxUint64-s.Version < count {
		return 0, fmt.Errorf("repository: versions exhausted")
	}
	return s.Version + count, nil
}

// Add decides the accepted batch and its optional grant without changing s.
func Add(s State, batch acceptedBatch) (Change, error) {
	if _, ended := s.Ends[batch.id]; batch.id != "" && ended {
		return Change{}, issuance.ErrTransition
	}
	if len(batch.records) == 0 {
		return Change{Version: s.Version}, nil
	}
	records, grant, dataset := batch.records, batch.grant, batch.dataset
	change := Change{Version: s.Version}
	ids := make(map[credential.ID]bool, len(records))
	for _, record := range records {
		id := ID(record.Raw)
		if _, exists := s.Records[id]; exists || ids[id] {
			return Change{}, storage.ErrConflict
		}
		ids[id] = true
	}
	previous, previousExists := LookupGrant(s, dataset)
	shared, sharedExists := s.Grants[grant.ID]
	matches := grant.Expect == previous.Version
	if grant.ReferenceOnly && (!sharedExists || shared.Version != grant.Expect || !slices.Contains(shared.Datasets, dataset) ||
		grant.KeyID != "" && shared.KeyID != grant.KeyID || grant.ClientInstanceKeyID != "" && shared.ClientInstanceKeyID != grant.ClientInstanceKeyID) {
		return Change{}, storage.ErrConflict
	}
	attaches := grant.Value != nil && matches && (!sharedExists && grant.JoinVersion == 0 || sharedExists && len(shared.Datasets) > 0 && grant.JoinVersion == shared.Version)
	if grant.Value != nil && grant.JoinVersion == 0 && (sharedExists || !matches) {
		return Change{}, storage.ErrConflict
	}
	if attaches {
		if sharedExists && (shared.KeyID != grant.KeyID || shared.ClientInstanceKeyID != grant.ClientInstanceKeyID) {
			return Change{}, storage.ErrConflict
		}
		for _, id := range [2]string{grant.KeyID, grant.ClientInstanceKeyID} {
			if id != "" && (s.GrantKeys[id] || terminalHolderKeyPending(s, id)) {
				return Change{}, storage.ErrConflict
			}
		}
	}
	// TODO: index BoundKey and Dataset once a store holds thousands of records.
	keys := make(map[string]credential.Record)
	for _, record := range s.Records {
		if record.BoundKey != "" {
			keys[record.BoundKey] = record
		}
	}
	for _, record := range records {
		if record.BoundKey != "" {
			if s.GrantKeys[record.BoundKey] || terminalHolderKeyPending(s, record.BoundKey) {
				return Change{}, storage.ErrConflict
			}
			if previous, exists := keys[record.BoundKey]; exists &&
				(batch.id != "" || len(records) != 1 || !shareStandaloneHolderKey(previous, record)) {
				return Change{}, issuance.ErrBoundKey
			}
			keys[record.BoundKey] = record
		}
	}
	count := uint64(len(records))
	if attaches && !sharedExists {
		count++
	}
	last, err := version(s, count)
	if err != nil {
		return Change{}, err
	}
	change.Version = last
	change.Records = make(map[credential.ID]*credential.Record, len(records))
	next := s.Version
	for _, record := range records {
		next++
		record.Version, record.AddedVersion = next, next
		change.Records[ID(record.Raw)] = &record
	}
	if attaches {
		change.Grants = make(map[string]*storage.Grant)
		if previousExists && previous.ID != grant.ID {
			detach(&change, previous, dataset)
		}
		if !sharedExists {
			shared = storage.Grant{ID: grant.ID, KeyID: grant.KeyID, ClientInstanceKeyID: grant.ClientInstanceKeyID}
		}
		if !sharedExists {
			shared.Value, shared.Version = grant.Value, last
		}
		shared.Datasets = slices.Clone(shared.Datasets)
		if !slices.Contains(shared.Datasets, dataset) {
			shared.Datasets = append(shared.Datasets, dataset)
		}
		slices.Sort(shared.Datasets)
		change.Grants[grant.ID] = &shared
		change.GrantVersion = shared.Version
		retireKeys(s, &change)
	}
	if grant.ReferenceOnly {
		change.GrantVersion = shared.Version
	}
	var attached *storage.Grant
	if attaches {
		attached = change.Grants[grant.ID]
	}
	if err := adoptAttached(s, &change, batch.id, grant.KeyFlow, attached); err != nil {
		return Change{}, err
	}
	return change, nil
}

// Put replaces one record while keeping its Dataset, BoundKey and AddedVersion.
func Put(s State, record credential.Record, expect uint64) (Change, error) {
	if err := record.Validate(); err != nil {
		return Change{}, err
	}
	id := ID(record.Raw)
	current, ok := s.Records[id]
	if !ok {
		return Change{}, storage.ErrNotFound
	}
	if current.Version != expect {
		return Change{}, storage.ErrConflict
	}
	if current.Dataset != record.Dataset || current.BoundKey != record.BoundKey || !equalHolderPublic(current, record) {
		return Change{}, fmt.Errorf("repository: Put changed Dataset, BoundKey or HolderPublic")
	}
	next, err := version(s, 1)
	if err != nil {
		return Change{}, err
	}
	record.Version, record.AddedVersion = next, current.AddedVersion
	return Change{Records: map[credential.ID]*credential.Record{id: &record}, Version: next}, nil
}

// Delete removes one stored instance and its grant when no sibling remains.
func Delete(s State, id credential.ID, added uint64) (Change, error) {
	current, ok := s.Records[id]
	if !ok {
		return Change{}, storage.ErrNotFound
	}
	if current.AddedVersion != added {
		return Change{}, storage.ErrConflict
	}
	change := Change{Records: map[credential.ID]*credential.Record{id: nil}, Version: s.Version}
	for other, record := range s.Records {
		if other != id && record.Dataset == current.Dataset {
			return change, nil
		}
	}
	if grant, exists := LookupGrant(s, current.Dataset); exists {
		change.Grants = make(map[string]*storage.Grant)
		detach(&change, grant, current.Dataset)
		retireKeys(s, &change)
	}
	return change, nil
}

// RetireCredential removes an instance and records any pending holder-key work.
func RetireCredential(s State, id credential.ID, added uint64) (Change, error) {
	change, err := Delete(s, id, added)
	if err != nil {
		return Change{}, err
	}
	holder := s.Records[id].BoundKey
	retireUnreferencedKey(s, &change, holder)
	if change.GrantKeys[holder] {
		if err := storage.ValidateID(holder); err != nil {
			return Change{}, err
		}
	}
	return change, nil
}

func retireUnreferencedKey(s State, change *Change, id string) {
	if id == "" || hasKeyReference(s, *change, id) || !retireMember(s, change, id) {
		return
	}
	if change.GrantKeys == nil {
		change.GrantKeys = make(map[string]bool)
	}
	change.GrantKeys[id] = true
}

func hasKeyReference(s State, change Change, id string) bool {
	for referenced := range referencedKeys(s, change) {
		if referenced == id {
			return true
		}
	}
	return false
}

// referencedKeys reads the effective references without copying the tables.
func referencedKeys(s State, change Change) iter.Seq[string] {
	return func(yield func(string) bool) {
		for id, record := range s.Records {
			if _, replaced := change.Records[id]; !replaced && !yield(record.BoundKey) {
				return
			}
		}
		for _, record := range change.Records {
			if record != nil && !yield(record.BoundKey) {
				return
			}
		}
		for id, grant := range s.Grants {
			if _, replaced := change.Grants[id]; !replaced && (!yield(grant.KeyID) || !yield(grant.ClientInstanceKeyID)) {
				return
			}
		}
		for _, grant := range change.Grants {
			if grant != nil && (!yield(grant.KeyID) || !yield(grant.ClientInstanceKeyID)) {
				return
			}
		}
	}
}

// PutGrant replaces only bytes and version under the complete original expectation.
func PutGrant(s State, update storage.GrantUpdate) (Change, error) {
	if err := storage.ValidateGrantUpdate(update); err != nil {
		return Change{}, err
	}
	grant, exists := s.Grants[update.ID]
	if !exists || len(grant.Datasets) == 0 {
		return Change{}, storage.ErrNotFound
	}
	members := slices.Clone(grant.Datasets)
	slices.Sort(members)
	if grant.Version != update.Expect || !slices.Equal(members, update.ExpectDatasets) {
		return Change{}, storage.ErrConflict
	}
	for _, dataset := range members {
		live := false
		for _, record := range s.Records {
			if record.Dataset == dataset {
				live = true
				break
			}
		}
		if !live {
			return Change{}, storage.ErrNotFound
		}
	}
	next, err := version(s, 1)
	if err != nil {
		return Change{}, err
	}
	grant.Value, grant.Version = slices.Clone(update.Value), next
	return Change{Grants: map[string]*storage.Grant{grant.ID: &grant}, Version: next}, nil
}

// DeleteGrant removes the matching grant and succeeds when no grant exists.
func DeleteGrant(s State, dataset credential.DatasetID, expect uint64) (Change, error) {
	if err := storage.ValidateID(string(dataset)); err != nil {
		return Change{}, err
	}
	grant, ok := LookupGrant(s, dataset)
	if !ok {
		return Change{Version: s.Version}, nil
	}
	if grant.Version != expect {
		return Change{}, storage.ErrConflict
	}
	retired := storage.Grant{ID: grant.ID, Version: grant.Version}
	change := Change{Grants: map[string]*storage.Grant{grant.ID: &retired}, Version: s.Version}
	retireKeys(s, &change)
	return change, nil
}

// ValidateGrant refuses a stored grant without its store-assigned version.
func ValidateGrant(grant storage.Grant) error {
	if grant.Version == 0 {
		return fmt.Errorf("%w: grant has no version", credential.ErrSchema)
	}
	return nil
}

// LookupGrant returns the one grant naming dataset.
func LookupGrant(s State, dataset credential.DatasetID) (storage.Grant, bool) {
	for _, grant := range s.Grants {
		if slices.Contains(grant.Datasets, dataset) {
			return grant, true
		}
	}
	return storage.Grant{}, false
}

// GrantMembers returns the one grant naming dataset and the records of every
// Dataset it names, in credential ID order, all from s. It reads only s, so a
// caller that holds one committed state gets one committed answer.
func GrantMembers(s State, dataset credential.DatasetID) (storage.Grant, []credential.Record, bool) {
	grant, ok := LookupGrant(s, dataset)
	if !ok {
		return storage.Grant{}, nil, false
	}
	var ids []credential.ID
	for id, record := range s.Records {
		if slices.Contains(grant.Datasets, record.Dataset) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	records := make([]credential.Record, 0, len(ids))
	for _, id := range ids {
		records = append(records, s.Records[id])
	}
	return grant, records, true
}

func detach(change *Change, grant storage.Grant, dataset credential.DatasetID) {
	grant.Datasets = slices.DeleteFunc(slices.Clone(grant.Datasets), func(d credential.DatasetID) bool { return d == dataset })
	if len(grant.Datasets) == 0 {
		// TODO: compact retired grant IDs once Resume enforces a checkpoint lifetime.
		change.Grants[grant.ID] = &storage.Grant{ID: grant.ID, Version: grant.Version}
	} else {
		change.Grants[grant.ID] = &grant
	}
}

func retireKeys(s State, change *Change) {
	for id := range change.Grants {
		previous := s.Grants[id]
		retireUnreferencedKey(s, change, previous.KeyID)
		retireUnreferencedKey(s, change, previous.ClientInstanceKeyID)
	}
}

// AcknowledgeKeyDeletion acknowledges a previously retired key.
func AcknowledgeKeyDeletion(s State, id string) (Change, error) {
	if err := storage.ValidateID(id); err != nil {
		return Change{}, err
	}
	change := Change{Version: s.Version}
	if !s.GrantKeys[id] {
		return change, nil
	}
	if hasKeyReference(s, Change{}, id) {
		return Change{}, storage.ErrConflict
	}
	change.GrantKeys = map[string]bool{id: false}
	for issuanceID, end := range s.Ends {
		if !slices.Contains(end.HolderKeys, id) {
			continue
		}
		end.HolderKeys = slices.DeleteFunc(slices.Clone(end.HolderKeys), func(key string) bool { return key == id })
		if change.Ends == nil {
			change.Ends = make(map[issuance.ID]storage.IssuanceEnd)
		}
		change.Ends[issuanceID] = end
	}
	recordAcknowledged(s, &change)
	return change, nil
}

// ValidateState checks relationships that require a complete stored snapshot.
func ValidateState(s State) error {
	for _, record := range s.Records {
		if err := recordcodec.ValidateMetadata(record); err != nil {
			return err
		}
	}
	if err := validateStateRelationships(s); err != nil {
		return err
	}
	if err := validateAllocations(s); err != nil {
		return err
	}
	return validateMembers(s)
}

// LegacyState holds every historical row and the store high-water mark.
type LegacyState = Snapshot[recordcodec.Record2]

func ValidateLegacyState(s LegacyState) error {
	metadata := State{Records: make(map[credential.ID]credential.Record), Grants: s.Grants, Version: s.Version, GrantKeys: s.GrantKeys, Ends: s.Ends}
	for id, r := range s.Records {
		if err := errors.Join(recordcodec.ValidateLegacyMetadata(r), r.Validate()); err != nil {
			return err
		}
		// Only relationship facts enter the shared snapshot validator, never a live Record.
		metadata.Records[id] = credential.Record{Raw: r.Raw, Dataset: r.Dataset, BoundKey: r.BoundKey, Version: r.Version}
	}
	return validateStateRelationships(metadata)
}

func validateStateRelationships(s State) error {
	keys := make(map[string]credential.Record)
	datasets := make(map[credential.DatasetID]bool)
	for id, record := range s.Records {
		if id != ID(record.Raw) || record.Version > s.Version {
			return fmt.Errorf("%w: stored record identity or high-water", credential.ErrSchema)
		}
		if record.BoundKey != "" {
			if previous, exists := keys[record.BoundKey]; exists && !shareStandaloneHolderKey(previous, record) {
				return fmt.Errorf("%w: incompatible records sharing a holder key", credential.ErrSchema)
			}
			keys[record.BoundKey] = record
		}
		datasets[record.Dataset] = true
	}
	owners := make(map[credential.DatasetID]bool)
	for id, grant := range s.Grants {
		if err := ValidateGrant(grant); err != nil {
			return err
		}
		if err := storage.ValidateID(id); err != nil {
			return fmt.Errorf("%w: grant ID: %w", credential.ErrSchema, err)
		}
		if grant.ID != id || grant.Version > s.Version {
			return fmt.Errorf("%w: grant identity or high-water", credential.ErrSchema)
		}
		if len(grant.Datasets) == 0 {
			if grant.Value != nil || grant.KeyID != "" || grant.ClientInstanceKeyID != "" {
				return fmt.Errorf("%w: retired grant has live authority", credential.ErrSchema)
			}
			continue
		}
		if grant.Value == nil {
			return fmt.Errorf("%w: live grant has no value", credential.ErrSchema)
		}
		for _, id := range [2]string{grant.KeyID, grant.ClientInstanceKeyID} {
			if id == "" {
				continue
			}
			if err := storage.ValidateID(id); err != nil {
				return fmt.Errorf("%w: grant key: %w", credential.ErrSchema, err)
			}
			if s.GrantKeys[id] {
				return fmt.Errorf("%w: pending grant key is live", credential.ErrSchema)
			}
		}
		for _, dataset := range grant.Datasets {
			if !datasets[dataset] || owners[dataset] {
				return fmt.Errorf("%w: grant dataset is absent or multiply owned", credential.ErrSchema)
			}
			owners[dataset] = true
		}
	}
	for id, pending := range s.GrantKeys {
		if err := storage.ValidateID(id); err != nil {
			return fmt.Errorf("%w: pending grant key: %w", credential.ErrSchema, err)
		}
		if !pending {
			return fmt.Errorf("%w: invalid pending grant key", credential.ErrSchema)
		}
	}
	return nil
}

func terminalHolderKeyPending(s State, id string) bool {
	for _, end := range s.Ends {
		if slices.Contains(end.HolderKeys, id) {
			return true
		}
	}
	return false
}

func shareStandaloneHolderKey(a, b credential.Record) bool {
	return a.Dataset == credential.DatasetID(ID(a.Raw)) && b.Dataset == credential.DatasetID(ID(b.Raw)) &&
		a.Issuance.CredentialIssuer == "" && b.Issuance.CredentialIssuer == "" && equalHolderPublic(a, b)
}

func equalHolderPublic(a, b credential.Record) bool {
	if a.HolderPublic == nil || b.HolderPublic == nil {
		return a.HolderPublic == nil && b.HolderPublic == nil
	}
	left, err := recordcodec.MarshalHolderPublic(a.HolderPublic)
	if err != nil {
		return false
	}
	right, err := recordcodec.MarshalHolderPublic(b.HolderPublic)
	return err == nil && bytes.Equal(left, right)
}
