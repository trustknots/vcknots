// Package abitest supplies the byte-binding contract shared by ABI bindings.
package scenario

import (
	"context"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

// Decode reads a fixture port input using the public ABI codec.
func Decode[T any](data []byte) (T, error) {
	var value T
	err := abi.Unmarshal(data, &value)
	return value, err
}

// RepositoryOutput calls the fixture Repository using a decoded port input.
func RepositoryOutput(ctx context.Context, repo wallet.Repository, method string, data []byte) (any, error) {
	switch method {
	case "repository.capabilities":
		return map[string]any{"contract": abi.RepositoryWireContract, "repository_version": abi.RepositoryWireVersion}, nil
	case "repository.list":
		return repo.List(ctx)
	case "repository.get":
		r, err := Decode[struct {
			ID credential.ID `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return repo.Get(ctx, r.ID)
	case "repository.add":
		r, err := Decode[struct {
			Records    []credential.Record `json:"records"`
			Grant      wallet.GrantWrite   `json:"grant"`
			IssuanceID issuance.ID         `json:"issuance_id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return repo.Add(ctx, r.Records, r.Grant, r.IssuanceID)
	case "repository.put":
		r, err := Decode[struct {
			Record credential.Record `json:"record"`
			Expect uint64            `json:"expect"`
		}](data)
		if err != nil {
			return nil, err
		}
		return repo.Put(ctx, r.Record, r.Expect)
	case "repository.delete", "repository.retire_credential":
		r, err := Decode[struct {
			ID           credential.ID `json:"id"`
			AddedVersion uint64        `json:"added_version"`
		}](data)
		if err != nil {
			return nil, err
		}
		if method == "repository.retire_credential" {
			return struct{}{}, repo.RetireCredential(ctx, r.ID, r.AddedVersion)
		}
		return struct{}{}, repo.Delete(ctx, r.ID, r.AddedVersion)
	case "repository.put_grant":
		r, err := Decode[wallet.GrantUpdate](data)
		if err != nil {
			return nil, err
		}
		return repo.PutGrant(ctx, r)
	case "repository.lookup_grant":
		r, err := Decode[struct {
			Dataset credential.DatasetID `json:"dataset"`
		}](data)
		if err != nil {
			return nil, err
		}
		grant, ok, err := repo.LookupGrant(ctx, r.Dataset)
		return struct {
			Grant wallet.Grant `json:"grant"`
			OK    bool         `json:"ok"`
		}{grant, ok}, err
	case "repository.delete_grant":
		r, err := Decode[struct {
			Dataset credential.DatasetID `json:"dataset"`
			Expect  uint64               `json:"expect"`
		}](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, repo.DeleteGrant(ctx, r.Dataset, r.Expect)
	case "repository.list_pending_key_deletions":
		return repo.ListPendingKeyDeletions(ctx)
	case "repository.acknowledge_key_deletion":
		r, err := Decode[struct {
			ID string `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, repo.AcknowledgeKeyDeletion(ctx, r.ID)
	case "repository.put_issuance_end":
		r, err := Decode[wallet.IssuanceEndRequest](data)
		if err != nil {
			return nil, err
		}
		end, err := repo.PutIssuanceEnd(ctx, r)
		transition := errors.Is(err, issuance.ErrTransition) && end.ID != ""
		if err != nil && !transition {
			return nil, err
		}
		return struct {
			End        wallet.IssuanceEnd `json:"end"`
			Transition bool               `json:"transition"`
		}{end, transition}, nil
	case "repository.lookup_issuance_end":
		r, err := Decode[struct {
			ID issuance.ID `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		end, ok, err := repo.LookupIssuanceEnd(ctx, r.ID)
		var result *wallet.IssuanceEnd
		if ok {
			result = &end
		}
		return struct {
			End *wallet.IssuanceEnd `json:"end"`
			OK  bool                `json:"ok"`
		}{result, ok}, err
	case "repository.acknowledge_issuance_key_deletions":
		r, err := Decode[wallet.IssuanceKeyDeletions](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, repo.AcknowledgeIssuanceKeyDeletions(ctx, r)
	case "repository.begin_key_allocation":
		r, err := Decode[struct {
			ID    key.AllocationID `json:"id"`
			Owner string           `json:"owner"`
			Spec  key.Spec         `json:"spec"`
		}](data)
		if err != nil {
			return nil, err
		}
		return allocationOutput(repo.BeginKeyAllocation(ctx, wallet.KeyAllocation{ID: r.ID, Owner: r.Owner, Spec: r.Spec}))
	case "repository.record_allocated_keys":
		r, err := Decode[struct {
			ID   key.AllocationID `json:"id"`
			Keys []string         `json:"keys"`
		}](data)
		if err != nil {
			return nil, err
		}
		return allocationOutput(repo.RecordAllocatedKeys(ctx, r.ID, r.Keys))
	case "repository.abort_key_allocation":
		r, err := Decode[struct {
			ID    key.AllocationID `json:"id"`
			Owner string           `json:"owner"`
		}](data)
		if err != nil {
			return nil, err
		}
		return allocationOutput(repo.AbortKeyAllocation(ctx, r.ID, r.Owner))
	case "repository.lookup_key_allocation":
		r, err := Decode[struct {
			ID key.AllocationID `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return allocationLookup(repo.LookupKeyAllocation(ctx, r.ID))
	case "repository.key_allocation_of":
		r, err := Decode[struct {
			KeyID string `json:"key_id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return allocationLookup(repo.KeyAllocationOf(ctx, r.KeyID))
	case "repository.key_referenced":
		r, err := Decode[struct {
			KeyID string `json:"key_id"`
		}](data)
		if err != nil {
			return nil, err
		}
		referenced, err := repo.KeyReferenced(ctx, r.KeyID)
		return struct {
			Referenced bool `json:"referenced"`
		}{referenced}, err
	case "repository.retire_unallocated_key":
		r, err := Decode[struct {
			KeyID string `json:"key_id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return struct{}{}, repo.RetireUnallocatedKey(ctx, r.KeyID)
	case "repository.list_key_releases":
		return repo.ListKeyReleases(ctx)
	case "repository.acknowledge_key_release":
		r, err := Decode[struct {
			ID key.AllocationID `json:"id"`
		}](data)
		if err != nil {
			return nil, err
		}
		return allocationOutput(repo.AcknowledgeKeyRelease(ctx, r.ID))
	default:
		return nil, fmt.Errorf("unknown repository method %s", method)
	}
}

func allocationOutput(a wallet.KeyAllocation, err error) (any, error) {
	transition := errors.Is(err, issuance.ErrTransition) && a.ID != ""
	if err != nil && !transition {
		return nil, err
	}
	return struct {
		Allocation wallet.KeyAllocation `json:"allocation"`
		Transition bool                 `json:"transition"`
	}{a, transition}, nil
}

func allocationLookup(a wallet.KeyAllocation, ok bool, err error) (any, error) {
	var result *wallet.KeyAllocation
	if ok {
		result = &a
	}
	return struct {
		Allocation *wallet.KeyAllocation `json:"allocation"`
		OK         bool                  `json:"ok"`
	}{result, ok}, err
}
