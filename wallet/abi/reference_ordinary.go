//go:build vcknots_admission_candidate

package abi

import (
	"context"
	"errors"
	"fmt"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// ordinaryAnswer answers the ordinary Repository methods from repo with the
// same wire types the proxy sends, so a reference Repository and the proxy
// cannot drift apart.
func ordinaryAnswer(repo storage.Repository) ordinaryOutput {
	return func(ctx context.Context, method string, data []byte) (any, error) {
		switch method {
		case "repository.list":
			return repo.List(ctx)
		case "repository.get":
			return answer(data, func(in recordID) (any, error) { return repo.Get(ctx, in.ID) })
		case "repository.add":
			return answer(data, func(in recordBatch) (any, error) { return repo.Add(ctx, in.Records, in.Grant, in.IssuanceID) })
		case "repository.put":
			return answer(data, func(in recordVersion) (any, error) { return repo.Put(ctx, in.Record, in.Expect) })
		case "repository.delete":
			return answer(data, func(in recordDeleteRequest) (any, error) {
				return emptyReceipt{}, repo.Delete(ctx, in.ID, in.AddedVersion)
			})
		case "repository.retire_credential":
			return answer(data, func(in recordDeleteRequest) (any, error) {
				return emptyReceipt{}, repo.RetireCredential(ctx, in.ID, in.AddedVersion)
			})
		case "repository.put_grant":
			return answer(data, func(in wallet.GrantUpdate) (any, error) { return repo.PutGrant(ctx, in) })
		case "repository.lookup_grant":
			return answer(data, func(in grantDataset) (any, error) {
				grant, ok, err := repo.LookupGrant(ctx, in.Dataset)
				return grantLookup{Grant: grant, OK: ok}, err
			})
		case "repository.delete_grant":
			return answer(data, func(in grantExpect) (any, error) { return emptyReceipt{}, repo.DeleteGrant(ctx, in.Dataset, in.Expect) })
		case "repository.list_pending_key_deletions":
			return repo.ListPendingKeyDeletions(ctx)
		case "repository.acknowledge_key_deletion":
			return answer(data, func(in keyID) (any, error) { return emptyReceipt{}, repo.AcknowledgeKeyDeletion(ctx, in.ID) })
		case "repository.put_issuance_end":
			return answer(data, func(in wallet.IssuanceEndRequest) (any, error) {
				end, err := repo.PutIssuanceEnd(ctx, in)
				if transition := errors.Is(err, issuance.ErrTransition) && end.ID != ""; err != nil && !transition {
					return nil, err
				}
				return issuanceEndResult{End: end, Transition: err != nil}, nil
			})
		case "repository.lookup_issuance_end":
			return answer(data, func(in issuanceID) (any, error) {
				end, ok, err := repo.LookupIssuanceEnd(ctx, in.ID)
				out := issuanceEndLookup{OK: ok}
				if ok {
					out.End = &end
				}
				return out, err
			})
		case "repository.acknowledge_issuance_key_deletions":
			return answer(data, func(in wallet.IssuanceKeyDeletions) (any, error) {
				return emptyReceipt{}, repo.AcknowledgeIssuanceKeyDeletions(ctx, in)
			})
		case "repository.begin_key_allocation":
			return answer(data, func(in keyAllocationBeginRequest) (any, error) {
				return allocationAnswer(repo.BeginKeyAllocation(ctx, wallet.KeyAllocation{ID: in.ID, Owner: in.Owner, Spec: in.Spec}))
			})
		case "repository.record_allocated_keys":
			return answer(data, func(in keyAllocationKeys) (any, error) {
				return allocationAnswer(repo.RecordAllocatedKeys(ctx, in.ID, in.Keys))
			})
		case "repository.abort_key_allocation":
			return answer(data, func(in keyAllocationOwner) (any, error) {
				return allocationAnswer(repo.AbortKeyAllocation(ctx, in.ID, in.Owner))
			})
		case "repository.acknowledge_key_release":
			return answer(data, func(in keyAllocationID) (any, error) { return allocationAnswer(repo.AcknowledgeKeyRelease(ctx, in.ID)) })
		case "repository.lookup_key_allocation":
			return answer(data, func(in keyAllocationID) (any, error) { return allocationFound(repo.LookupKeyAllocation(ctx, in.ID)) })
		case "repository.key_allocation_of":
			return answer(data, func(in allocatedKeyID) (any, error) { return allocationFound(repo.KeyAllocationOf(ctx, in.KeyID)) })
		case "repository.key_referenced":
			return answer(data, func(in allocatedKeyID) (any, error) {
				referenced, err := repo.KeyReferenced(ctx, in.KeyID)
				return keyReferenceResult{Referenced: referenced}, err
			})
		case "repository.retire_unallocated_key":
			return answer(data, func(in allocatedKeyID) (any, error) { return emptyReceipt{}, repo.RetireUnallocatedKey(ctx, in.KeyID) })
		case "repository.list_key_releases":
			return repo.ListKeyReleases(ctx)
		default:
			return nil, fmt.Errorf("%w: unknown repository method %s", credential.ErrMalformed, method)
		}
	}
}

func answer[T any](data []byte, decide func(T) (any, error)) (any, error) {
	var in T
	if err := Unmarshal(data, &in); err != nil {
		return nil, err
	}
	return decide(in)
}

// allocationAnswer reports a committed transition beside its allocation, as
// the proxy expects, and every other error as a refusal.
func allocationAnswer(a wallet.KeyAllocation, err error) (any, error) {
	if transition := errors.Is(err, issuance.ErrTransition) && a.ID != ""; err != nil && !transition {
		return nil, err
	}
	return keyAllocationResult{Allocation: a, Transition: err != nil}, nil
}

func allocationFound(a wallet.KeyAllocation, ok bool, err error) (any, error) {
	out := keyAllocationLookup{OK: ok}
	if ok {
		out.Allocation = &a
	}
	return out, err
}

// ordinaryHost serves repo at the ordinary revision.
func ordinaryHost(repo storage.Repository) HostFunc {
	answer := ordinaryAnswer(repo)
	return func(ctx context.Context, method string, data []byte) ([]byte, error) {
		var request RepositoryRequest
		err := Unmarshal(data, &request)
		if err == nil {
			err = ValidateRepositoryRequest(method, request)
		}
		var value any
		if err == nil {
			if method == "repository.capabilities" {
				value = repositoryCapabilities{Contract: RepositoryWireContract, RepositoryVersion: RepositoryWireVersion}
			} else {
				value, err = answer(ctx, method, request.Input)
			}
		}
		return respond(ctx, value, err, NewError)
	}
}

// respond encodes one Repository answer; a canceled call returns its error
// to the transport instead of a refusal.
func respond(ctx context.Context, value any, err error, refusal func(error) *Error) ([]byte, error) {
	if err != nil && ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return nil, err
	}
	response := Response{Error: refusal(err)}
	if err == nil {
		if response.Output, err = Marshal(value); err != nil {
			return nil, err
		}
	}
	return Marshal(response)
}
