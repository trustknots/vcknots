package abi

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// ordinaryOutput answers one ordinary Repository method for a host.
type ordinaryOutput func(ctx context.Context, method string, input []byte) (any, error)

// hostRepository is what a Go host Repository offers the candidate wire: the
// port's decisions and the replay outcomes the wire reports, which the Wallet
// never needs.
type hostRepository interface {
	storage.AdmissionRepository
	AllocateAdmissionOutcome(ctx context.Context, request storage.CreationRequest, policy storage.AdmissionPolicy) (result storage.AdmissionResult, replay bool, err error)
	AddAdmittedOutcome(ctx context.Context, ref issuance.AdmissionRef, records []credential.Record, grant storage.GrantWrite, id issuance.ID) (version uint64, replay bool, err error)
	ListPendingIssuanceEnds(ctx context.Context) ([]issuance.ID, error)
}

// candidateHost serves a Go AdmissionRepository at a candidate revision. Each
// admission call reaches the repository's own decision, which commits in one
// transaction with the state it reads. The ordinary calls go to the answerer
// ordinary builds for the same repository, so one store owns every
// repository.* transaction. Every Repository request must name version.
func candidateHost(version string, repo hostRepository, ordinary func(storage.Repository) ordinaryOutput) (HostFunc, error) {
	w, err := newAdmissionWire(version)
	if err != nil {
		return nil, err
	}
	var answer ordinaryOutput
	if ordinary != nil {
		answer = ordinary(repo)
	}
	return func(ctx context.Context, method string, data []byte) ([]byte, error) {
		if !strings.HasPrefix(method, "repository.") {
			return nil, fmt.Errorf("abi: candidate host serves only the Repository, not %s", method)
		}
		var request RepositoryRequest
		err := Unmarshal(data, &request)
		if err == nil {
			err = validateCandidateRequest(w.version, method, data, request)
		}
		var value any
		if err == nil {
			value, err = w.serve(ctx, repo, answer, method, request.Input)
		}
		if err != nil && ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return nil, err
		}
		response := Response{Error: candidateRefusal(err)}
		if err == nil {
			if response.Output, err = Marshal(value); err != nil {
				return nil, err
			}
		}
		return Marshal(response)
	}, nil
}

// validateCandidateRequest applies the ordinary input rules at the candidate
// revision, and the candidate rules to the candidate calls.
func validateCandidateRequest(version string, method string, data []byte, request RepositoryRequest) error {
	if candidateMethods[method] {
		return validateAdmissionRequest(version, method, data)
	}
	if request.RepositoryVersion != version {
		return fmt.Errorf("%w: repository_version %s required", credential.ErrSchema, version)
	}
	if method == refreshMembersMethod {
		return nil // The candidate handler validates its Dataset input.
	}
	request.RepositoryVersion = RepositoryWireVersion
	return ValidateRepositoryRequest(method, request)
}

var candidateMethods = map[string]bool{
	admissionAllocateMethod: true, admissionUpdateStatusMethod: true, admissionGetMethod: true, addReceiptLookupMethod: true,
	admittedAddMethod: true, admittedRefreshGrantPutMethod: true, admissionNamespaceMethod: true, admittedEndMethod: true,
	targetReserveMethod: true, targetClaimMethod: true, targetOutcomeMethod: true, targetAdvanceMethod: true,
	pendingEndsMethod: true,
}

// candidateRefusal encodes an error with the candidate codes beside the
// registered ones.
func candidateRefusal(err error) *Error {
	return encodeRefusal(err, errorCodes, admissionErrorCodes)
}

// serve checks the candidate wire's generation field. The host registration
// binds the committing writer; an input field cannot select that writer.
func (w admissionWire) serve(ctx context.Context, repo hostRepository, ordinary ordinaryOutput, method string, input []byte) (any, error) {
	fenced := func(generation uint64) error {
		if generation != unfencedWriter {
			return fmt.Errorf("%w: writer generation %d", storage.ErrStaleWriter, generation)
		}
		return nil
	}
	switch method {
	case "repository.capabilities":
		return repositoryCapabilities{Contract: RepositoryWireContract, RepositoryVersion: w.version}, nil
	case refreshMembersMethod:
		return serveRefreshMembers(ctx, repo, input)
	case pendingEndsMethod:
		return servePendingEnds(ctx, repo)
	case admissionNamespaceMethod:
		namespace, err := repo.AdmissionNamespace(ctx)
		return admissionNamespaceOutput{Namespace: namespace}, err
	case admissionAllocateMethod:
		var in admissionAllocateInput
		if err := decodeAdmission(input, &in); err != nil {
			return nil, err
		}
		if err := fenced(in.Generation); err != nil {
			return nil, err
		}
		request, err := in.Request.request()
		if err != nil {
			return nil, err
		}
		result, replay, err := repo.AllocateAdmissionOutcome(ctx, request, storage.AdmissionPolicy{Lifetime: time.Duration(in.Policy.Lifetime)})
		creation := creationTags[admissionCreated]
		if replay {
			creation = creationTags[admissionReplayed]
		}
		return admissionAllocateOutput{Result: resultToWire(result), Creation: creation}, err
	case admissionUpdateStatusMethod:
		var in admissionStatusUpdateInput
		if err := decodeAdmission(input, &in); err != nil {
			return nil, err
		}
		if err := fenced(in.Generation); err != nil {
			return nil, err
		}
		result, err := repo.UpdateAdmissionStatus(ctx, issuance.AdmissionRef(in.Admission))
		return admissionStatusUpdateOutput{Result: resultToWire(result)}, err
	case admissionGetMethod:
		var in admissionGetInput
		if err := decodeAdmission(input, &in); err != nil {
			return nil, err
		}
		seen, err := repo.GetAdmission(ctx, issuance.AdmissionRef(in.Admission))
		return wireAdmissionObservation{Admission: admissionToWire(seen.Admission), Status: admissionStatuses[seen.Status], RecoveryPending: seen.RecoveryPending}, err
	case addReceiptLookupMethod:
		var in addReceiptLookupInput
		if err := decodeAdmission(input, &in); err != nil {
			return nil, err
		}
		receipt, ok, err := repo.LookupAddReceipt(ctx, issuance.AdmissionRef(in.Admission), in.IssuanceID)
		out := addReceiptLookupOutput{OK: ok}
		if ok {
			wire := receiptToWire(receipt)
			out.Receipt = &wire
		}
		return out, err
	case admittedAddMethod:
		var in admittedAddInput
		if err := decodeAdmission(input, &in); err != nil {
			return nil, err
		}
		if err := fenced(in.Generation); err != nil {
			return nil, err
		}
		version, replay, err := repo.AddAdmittedOutcome(ctx, issuance.AdmissionRef(in.Admission), in.Records, in.Grant, in.IssuanceID)
		switch {
		case errors.Is(err, storage.ErrAdmissionExpired):
			return admittedAddOutput{Outcome: addOutcomes[admittedAddExpired]}, nil
		case replay:
			return admittedAddOutput{Outcome: addOutcomes[admittedAddReplayed], GrantVersion: version}, err
		}
		return admittedAddOutput{Outcome: addOutcomes[admittedAddCommitted], GrantVersion: version}, err
	case admittedRefreshGrantPutMethod:
		var in admittedRefreshGrantPutInput
		if err := decodeAdmission(input, &in); err != nil {
			return nil, err
		}
		if err := fenced(in.Generation); err != nil {
			return nil, err
		}
		version, err := repo.PutAdmittedRefreshGrant(ctx, issuance.AdmissionRef(in.Admission), in.Update)
		return admittedRefreshGrantPutOutput{Version: version}, err
	case admittedEndMethod:
		var in admittedEndInput
		if err := decodeAdmission(input, &in); err != nil {
			return nil, err
		}
		if err := fenced(in.Generation); err != nil {
			return nil, err
		}
		end, err := repo.PutIssuanceEndAdmitted(ctx, issuance.AdmissionRef(in.Admission), in.request)
		if errors.Is(err, issuance.ErrTransition) {
			return issuanceEndResult{End: end, Transition: true}, nil
		}
		return issuanceEndResult{End: end}, err
	case targetReserveMethod:
		var in targetReserveInput
		if err := decodeAdmission(input, &in); err != nil {
			return nil, err
		}
		if err := fenced(in.Generation); err != nil {
			return nil, err
		}
		resolution, err := repo.ReserveTarget(ctx, in.request)
		return resolutionToWire(resolution), err
	case targetClaimMethod:
		var in targetClaimInput
		if err := decodeAdmission(input, &in); err != nil {
			return nil, err
		}
		if err := fenced(in.Generation); err != nil {
			return nil, err
		}
		outcome, slot, err := repo.ClaimTargetDispatch(ctx, issuance.AdmissionRef(in.Admission), storage.TargetAt(in.At), in.Observed, in.operation, in.Dispatch)
		return targetClaimOutput{Outcome: claimOutcomes[outcome], Slot: slotToWire(slot)}, err
	case targetOutcomeMethod:
		var in targetOutcomeInput
		if err := decodeAdmission(input, &in); err != nil {
			return nil, err
		}
		if err := fenced(in.Generation); err != nil {
			return nil, err
		}
		slot, err := repo.RecordTargetOutcome(ctx, issuance.AdmissionRef(in.Admission), storage.TargetAt(in.At), in.Attempt, in.Dispatch, in.outcome)
		return targetSlotOutput{Slot: slotToWire(slot)}, err
	case targetAdvanceMethod:
		var in targetAdvanceInput
		if err := decodeAdmission(input, &in); err != nil {
			return nil, err
		}
		if err := fenced(in.Generation); err != nil {
			return nil, err
		}
		resolution, err := repo.AdvanceTarget(ctx, issuance.AdmissionRef(in.Admission), storage.TargetAt(in.At), in.next)
		return resolutionToWire(resolution), err
	}
	if ordinary == nil {
		return nil, fmt.Errorf("%w: no ordinary Repository for %s", credential.ErrMalformed, method)
	}
	return ordinary(ctx, method, input)
}
