package repository

import (
	"encoding/json/jsontext"
	"fmt"
	"maps"
	"slices"
	"strings"

	json "encoding/json/v2"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

type endRecord struct {
	ID            issuance.ID          `json:"id"`
	Mode          issuance.EndMode     `json:"mode"`
	State         issuance.State       `json:"state"`
	Dataset       credential.DatasetID `json:"dataset"`
	CredentialIDs []credential.ID      `json:"credential_ids"`
	ByUser        bool                 `json:"by_user"`
	Failure       issuance.EndFailure  `json:"failure"`
	HolderKeys    []string             `json:"holder_keys"`
	GrantKeys     []string             `json:"grant_keys"`
}

// MarshalEnd marshals persisted facts, retaining required grant references after acknowledgment.
func MarshalEnd(end storage.IssuanceEnd) ([]byte, error) {
	if err := storage.ValidateIssuanceEnd(end); err != nil {
		return nil, err
	}
	return json.Marshal(endRecord{end.ID, end.Mode, end.State, end.Dataset, slices.Clone(end.CredentialIDs), end.ByUser, end.Failure, slices.Clone(end.HolderKeys), slices.Clone(end.GrantKeys)})
}

// UnmarshalEnd unmarshals every required terminal fact and validates its storage key.
func UnmarshalEnd(id issuance.ID, raw []byte) (storage.IssuanceEnd, error) {
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(raw, &fields, json.RejectUnknownMembers(true)); err != nil {
		return storage.IssuanceEnd{}, fmt.Errorf("%w: terminal row: %w", credential.ErrSchema, err)
	}
	for _, field := range []string{"id", "mode", "state", "dataset", "credential_ids", "by_user", "failure", "holder_keys", "grant_keys"} {
		if value, ok := fields[field]; !ok || strings.TrimSpace(string(value)) == "null" {
			return storage.IssuanceEnd{}, fmt.Errorf("%w: terminal row requires %s", credential.ErrSchema, field)
		}
	}
	var row endRecord
	if err := json.Unmarshal(raw, &row, json.RejectUnknownMembers(true)); err != nil {
		return storage.IssuanceEnd{}, fmt.Errorf("%w: terminal row: %w", credential.ErrSchema, err)
	}
	end := storage.IssuanceEnd{ID: row.ID, Mode: row.Mode, State: row.State, Dataset: row.Dataset, CredentialIDs: row.CredentialIDs, ByUser: row.ByUser, Failure: row.Failure, HolderKeys: row.HolderKeys, GrantKeys: row.GrantKeys}
	if end.ID != id {
		return storage.IssuanceEnd{}, fmt.Errorf("%w: terminal row ID differs", credential.ErrSchema)
	}
	return end, storage.ValidateIssuanceEnd(end)
}

// endKeyWork interprets terminal key roles against one Repository snapshot.
// A holder key only needs to be unreferenced. A grant key also needs to be
// in the shared queue because the terminal row retains its grant history.
type endKeyWork struct {
	queuedGrants map[string]bool
	unreferenced func(string) bool
}

func (w endKeyWork) grant(id string) bool {
	return w.queuedGrants[id] && w.unreferenced(id)
}

// LookupIssuanceEnd returns pending grant work from the same snapshot as the decision.
func LookupIssuanceEnd(s State, id issuance.ID) (storage.IssuanceEnd, bool) {
	end, ok := s.Ends[id]
	end.NewDecision = false
	end.CredentialIDs = slices.Clone(end.CredentialIDs)
	work := endKeyWork{s.GrantKeys, func(id string) bool { return !hasKeyReference(s, Change{}, id) }}
	end.HolderKeys = slices.DeleteFunc(slices.Clone(end.HolderKeys), func(id string) bool {
		return !work.unreferenced(id)
	})
	end.GrantKeys = slices.DeleteFunc(slices.Clone(end.GrantKeys), func(id string) bool {
		return !work.grant(id)
	})
	return end, ok
}

// PutIssuanceEnd commits one decision and all record and grant removals together.
func PutIssuanceEnd(s State, request storage.IssuanceEndRequest) (Change, storage.IssuanceEnd, error) {
	if err := request.Validate(); err != nil {
		return Change{}, storage.IssuanceEnd{}, err
	}
	if end, ok := LookupIssuanceEnd(s, request.Record.ID); ok {
		if end.Mode != request.Mode || len(end.HolderKeys)+len(end.GrantKeys) == 0 {
			return Change{}, end, issuance.ErrTransition
		}
		return Change{Version: s.Version}, end, nil
	}
	records := slices.Collect(maps.Values(s.Records))
	decision, err := issuance.AcceptEnd(request.Record, records, request.Mode, request.HasCause)
	if err != nil {
		return Change{}, storage.IssuanceEnd{}, err
	}
	change := Change{Records: make(map[credential.ID]*credential.Record), Grants: make(map[string]*storage.Grant), Version: s.Version}
	remaining := maps.Clone(s.Records)
	for _, r := range decision.Remove {
		id := ID(r.Raw)
		change.Records[id] = nil
		delete(remaining, id)
	}
	for _, grant := range s.Grants {
		for _, dataset := range slices.Clone(grant.Datasets) {
			affected := false
			for _, r := range decision.Remove {
				if r.Dataset == dataset {
					affected = true
					break
				}
			}
			if !affected {
				continue
			}
			live := false
			for _, r := range remaining {
				if r.Dataset == dataset {
					live = true
					break
				}
			}
			if !live {
				grant.Datasets = slices.DeleteFunc(slices.Clone(grant.Datasets), func(d credential.DatasetID) bool { return d == dataset })
			}
		}
		if !slices.Equal(grant.Datasets, s.Grants[grant.ID].Datasets) {
			if len(grant.Datasets) == 0 {
				grant = storage.Grant{ID: grant.ID, Version: grant.Version}
			}
			change.Grants[grant.ID] = &grant
		}
	}
	retireKeys(s, &change)
	holderOwner, flowOwner := storage.IssuanceKeyOwner(request.Record.ID), ""
	if request.CandidateKeyFlow != "" {
		flowOwner = storage.FlowKeyOwner(request.CandidateKeyFlow)
	}
	var candidates []string
	if decision.Record.State == issuance.StateFailed {
		candidates = slices.DeleteFunc(slices.Clone(request.CandidateGrantKeys), func(id string) bool {
			return !keyAuthorized(s, id, flowOwner, key.UseDPoP, key.UseClientInstance)
		})
		for _, id := range candidates {
			retireUnreferencedKey(s, &change, id)
		}
	}
	abortOwned(s, &change, holderOwner, candidates)
	holderKeys := slices.DeleteFunc(slices.Clone(decision.HolderKeys), func(id string) bool {
		return !keyAuthorized(s, id, holderOwner, key.UseCredentialBinding)
	})
	end := storage.IssuanceEnd{NewDecision: true, ID: request.Record.ID, Mode: request.Mode, State: decision.Record.State, Dataset: decision.Dataset, CredentialIDs: decision.CredentialIDs, ByUser: request.Mode == issuance.EndModeFailByUser, Failure: decision.Failure, HolderKeys: holderKeys}
	end.HolderKeys = slices.DeleteFunc(slices.Clone(end.HolderKeys), func(id string) bool {
		return hasKeyReference(s, change, id) || !retireMember(s, &change, id)
	})
	for id, pending := range change.GrantKeys {
		if pending {
			end.GrantKeys = append(end.GrantKeys, id)
		}
	}
	slices.Sort(end.GrantKeys)
	if err := storage.ValidateIssuanceEnd(end); err != nil {
		return Change{}, storage.IssuanceEnd{}, err
	}
	stored := end
	stored.NewDecision = false
	change.Ends = map[issuance.ID]storage.IssuanceEnd{end.ID: stored}
	return change, end, nil
}

// AcknowledgeIssuanceKeyDeletions acknowledges only keys required by the named terminal decision.
func AcknowledgeIssuanceKeyDeletions(s State, keys storage.IssuanceKeyDeletions) (Change, error) {
	if err := storage.ValidateIssuanceKeyDeletions(keys); err != nil {
		return Change{}, err
	}
	end, ok := s.Ends[keys.ID]
	if !ok {
		return Change{}, storage.ErrNotFound
	}
	for _, id := range keys.GrantKeys {
		if !slices.Contains(end.GrantKeys, id) {
			return Change{}, fmt.Errorf("%w: grant key outside terminal decision", storage.ErrConflict)
		}
	}
	end.HolderKeys = slices.DeleteFunc(slices.Clone(end.HolderKeys), func(id string) bool { return slices.Contains(keys.HolderKeys, id) })
	change := Change{Version: s.Version, Ends: map[issuance.ID]storage.IssuanceEnd{keys.ID: end}, GrantKeys: make(map[string]bool)}
	for _, id := range keys.GrantKeys {
		change.GrantKeys[id] = false
	}
	recordAcknowledged(s, &change)
	return change, nil
}
