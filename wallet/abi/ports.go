package abi

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/trust"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/bslentry"
	"github.com/trustknots/vcknots/wallet/internal/formatwire"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/keyreservation"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/storage"
)

// NewRepository adapts a host implementing the wire contract identified by
// [RepositoryWireVersion]. The host must enforce the atomicity and version
// checks of [wallet.Repository].
// Key-use and cleanup reservations are shared within the returned adapter.
func NewRepository(host HostFunc) wallet.Repository {
	return &repositoryProxy{host: host, holderKeys: new(keyreservation.Set)}
}

type repositoryProxy struct {
	host       HostFunc
	holderKeys *keyreservation.Set
	// version is the Repository revision every call names; zero is
	// RepositoryWireVersion.
	version string
}

func (p repositoryProxy) revision() string {
	if p.version == "" {
		return RepositoryWireVersion
	}
	return p.version
}

func (p repositoryProxy) ReserveKeyCleanup(ctx context.Context, id string) (func(), error) {
	return p.holderKeys.Reserve(ctx, id)
}

func (p repositoryProxy) ReserveKeyUse(ctx context.Context, id string) (func(), error) {
	return p.holderKeys.ReserveUse(ctx, id)
}

func (p repositoryProxy) Get(ctx context.Context, id credential.ID) (credential.Record, error) {
	var out credential.Record
	err := p.invoke(ctx, "repository.get", recordID{ID: id}, &out)
	return out, err
}

func (p repositoryProxy) List(ctx context.Context) ([]credential.Record, error) {
	var out []credential.Record
	err := p.invoke(ctx, "repository.list", struct{}{}, &out)
	return out, err
}

func (p repositoryProxy) Put(ctx context.Context, r credential.Record, expect uint64) (uint64, error) {
	if err := r.Validate(); err != nil {
		return 0, err
	}
	var out uint64
	err := p.invoke(ctx, "repository.put", recordVersion{Record: r, Expect: expect}, &out)
	return out, err
}

func (p repositoryProxy) Add(ctx context.Context, records []credential.Record, grant wallet.GrantWrite, id issuance.ID) (uint64, error) {
	if err := wallet.ValidateGrantWrite(records, grant); err != nil {
		return 0, err
	}
	for _, record := range records {
		if err := record.Validate(); err != nil {
			return 0, err
		}
	}
	if records == nil {
		records = []credential.Record{}
	}
	var out uint64
	err := p.invoke(ctx, "repository.add", recordBatch{Records: records, Grant: grant, IssuanceID: id}, &out)
	return out, err
}

func (p repositoryProxy) Delete(ctx context.Context, id credential.ID, added uint64) error {
	return p.invoke(ctx, "repository.delete", recordDeleteRequest{ID: id, AddedVersion: added}, &emptyReceipt{})
}

func (p repositoryProxy) RetireCredential(ctx context.Context, id credential.ID, added uint64) error {
	return p.invoke(ctx, "repository.retire_credential", recordDeleteRequest{ID: id, AddedVersion: added}, &emptyReceipt{})
}

func (p repositoryProxy) PutGrant(ctx context.Context, update wallet.GrantUpdate) (uint64, error) {
	if err := wallet.ValidateGrantUpdate(update); err != nil {
		return 0, err
	}
	var out uint64
	err := p.invoke(ctx, "repository.put_grant", update, &out)
	return out, err
}

func (p repositoryProxy) LookupGrant(ctx context.Context, dataset credential.DatasetID) (wallet.Grant, bool, error) {
	if err := storage.ValidateID(string(dataset)); err != nil {
		return wallet.Grant{}, false, err
	}
	var out grantLookup
	err := p.invoke(ctx, "repository.lookup_grant", grantDataset{Dataset: dataset}, &out)
	return out.Grant, out.OK, err
}

func (p repositoryProxy) DeleteGrant(ctx context.Context, dataset credential.DatasetID, expect uint64) error {
	if err := storage.ValidateID(string(dataset)); err != nil {
		return err
	}
	return p.invoke(ctx, "repository.delete_grant", grantExpect{Dataset: dataset, Expect: expect}, &emptyReceipt{})
}

func (p repositoryProxy) invoke(ctx context.Context, method string, input, output any) error {
	err := p.capabilities(ctx)
	if err == nil {
		err = p.host.call(ctx, method, p.revision(), input, func(data []byte) error { return Unmarshal(data, output) }, p.refusal)
	}
	var cancellation *cancellationError
	if errors.As(err, &cancellation) {
		return fmt.Errorf("%w: %w", wallet.ErrUnavailable, err)
	}
	return err
}

func (p repositoryProxy) refusal(refusal *Error) error {
	if fixtureCandidate != "" && p.revision() == fixtureCandidate {
		for _, code := range refusal.Codes {
			if errorSentinel(admissionErrorCodes, code) != nil {
				return admissionError{refusal: refusal}
			}
		}
	}
	return refusal
}

// NewKeyStore adapts a host key store that implements the allocation
// contract identified by [KeyStoreWireVersion]; it is also a [key.Allocator].
// The sign response declares "raw" for JOSE signature bytes or "der" for
// DER-encoded ECDSA. The adapter returns ECDSA signatures in P1363 form.
// Generate and Allocate return a complete valid batch or no Ref.
func NewKeyStore(host HostFunc) key.AllocatingStore { return keyStoreProxy{host} }

type keyStoreProxy struct{ host HostFunc }

var _ key.Allocator = keyStoreProxy{}

// KeyStoreWireVersion identifies the key store callback contract with
// allocation-scoped key creation, release and retirement. The host answers
// key_store.capabilities with it before the Wallet opens and before every
// allocation call.
const KeyStoreWireVersion = "1.0.0"

func (p keyStoreProxy) capabilities(ctx context.Context) error {
	var out keyStoreCapabilities
	if err := p.host.invoke(ctx, "key_store.capabilities", struct{}{}, &out); err != nil {
		return fmt.Errorf("%w: key_store_version %s required: %w", wallet.ErrConfig, KeyStoreWireVersion, err)
	}
	if out.KeyStoreVersion != KeyStoreWireVersion {
		return fmt.Errorf("%w: key_store_version %s required", wallet.ErrConfig, KeyStoreWireVersion)
	}
	return nil
}

func (p keyStoreProxy) Allocate(ctx context.Context, id key.AllocationID, s key.Spec) ([]key.Ref, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if err := storage.ValidateID(string(id)); err != nil {
		return nil, err
	}
	if err := p.capabilities(ctx); err != nil {
		return nil, err
	}
	var out []key.Ref
	if err := p.host.invoke(ctx, "key_store.allocate", keyAllocationRequest{ID: id, Spec: s}, &out); err != nil {
		return nil, err
	}
	if err := key.ValidateBatch(s, out); err != nil {
		return nil, fmt.Errorf("%w: key_store.allocate: %w", credential.ErrSchema, err)
	}
	return out, nil
}

func (p keyStoreProxy) Release(ctx context.Context, id key.AllocationID) error {
	if err := storage.ValidateID(string(id)); err != nil {
		return err
	}
	if err := p.capabilities(ctx); err != nil {
		return err
	}
	return p.host.invoke(ctx, "key_store.release", keyAllocationID{ID: id}, &emptyReceipt{})
}

func (p keyStoreProxy) Retire(ctx context.Context, id key.AllocationID, keyID string) error {
	if err := storage.ValidateID(string(id)); err != nil {
		return err
	}
	if err := storage.ValidateID(keyID); err != nil {
		return err
	}
	if err := p.capabilities(ctx); err != nil {
		return err
	}
	return p.host.invoke(ctx, "key_store.retire", keyRetirement{ID: id, KeyID: keyID}, &emptyReceipt{})
}

func (p keyStoreProxy) Algorithms(ctx context.Context) ([]key.Algorithm, error) {
	var out []key.Algorithm
	err := p.host.invoke(ctx, "key_store.algorithms", struct{}{}, &out)
	return out, err
}

func (p keyStoreProxy) Generate(ctx context.Context, s key.Spec) ([]key.Ref, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	var out []key.Ref
	if err := p.host.invoke(ctx, "key_store.generate", s, &out); err != nil {
		return nil, err
	}
	if err := key.ValidateBatch(s, out); err != nil {
		return nil, fmt.Errorf("%w: key_store.generate: %w", credential.ErrSchema, err)
	}
	return out, nil
}

func (p keyStoreProxy) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	var out signResponse
	if err := p.host.invoke(ctx, "key_store.sign", signRequest{ID: id, Algorithm: alg, Message: message}, &out); err != nil {
		return nil, err
	}
	switch out.Encoding {
	case rawSignature:
		return jws.P1363(jose.SignatureAlgorithm(alg), out.Signature)
	case derSignature:
		return jws.P1363FromDER(jose.SignatureAlgorithm(alg), out.Signature)
	default:
		return nil, fmt.Errorf("abi: unknown signature encoding %q", out.Encoding)
	}
}

func (p keyStoreProxy) Delete(ctx context.Context, ids ...string) error {
	return p.host.invoke(ctx, "key_store.delete", ids, &emptyReceipt{})
}

// NewKeyAttester returns a host-backed KeyAttester.
func NewKeyAttester(host HostFunc) oid4vci.KeyAttester { return keyAttesterProxy{host} }

type keyAttesterProxy struct{ host HostFunc }

func (p keyAttesterProxy) Attest(ctx context.Context, r oid4vci.KeyAttestationRequest) (string, error) {
	var out keyAttestation
	err := p.host.invoke(ctx, "key_attester.attest", r, &out)
	return out.JWT, err
}

// NewWalletAttester returns a host-backed WalletAttester.
func NewWalletAttester(host HostFunc) oid4vci.WalletAttester { return walletAttesterProxy{host} }

type walletAttesterProxy struct{ host HostFunc }

func (p walletAttesterProxy) Attest(ctx context.Context, instanceKey key.PublicKey, authorizationServer string) (string, string, error) {
	var out walletAttestation
	err := p.host.invoke(ctx, "wallet_attester.attest", walletAttestationRequest{InstanceKey: instanceKey, AuthorizationServer: authorizationServer}, &out)
	return out.JWT, out.ClientID, err
}

// NewFormat adapts a host format under id. The host supplies signing input and
// state in format.create_presentation_signing_input. The wallet signs with the approved key and verifies
// the signature before passing it to format.finish_presentation.
func NewFormat(host HostFunc, id string) wallet.Format { return formatProxy{host: host, id: id} }

type formatProxy struct {
	host HostFunc
	id   string
}

func (p formatProxy) ID() string { return p.id }
func (p formatProxy) Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
	var out credential.ParsedCredential
	if err := p.host.invoke(ctx, "format.parse", formatInput[[]byte]{Format: p.id, Value: raw}, &out); err != nil {
		return out, err
	}
	return formatwire.NewParsedCredential(raw, out, bslentry.ValidateIfBitstring)
}

func (p formatProxy) VerifyProof(ctx context.Context, raw []byte, keys []credential.ResolvedKeys, at credential.VerificationTime) (credential.ProofVerification, error) {
	if err := at.Validate(); err != nil {
		return credential.ProofVerification{}, err
	}
	var out credential.ProofVerification
	err := p.host.invoke(ctx, "format.verify_proof", formatInput[verifyRequest]{Format: p.id, Value: verifyRequest{Raw: raw, Keys: keys, Now: at.Now, ClockSkewNS: int64(at.ClockSkew)}}, &out)
	return out, err
}

func (p formatProxy) CreatePresentation(ctx context.Context, in presentation.TokenInput, sign format.HolderSigner) (presentation.Presentation, error) {
	var signing signingInput
	if err := p.host.invoke(ctx, "format.create_presentation_signing_input", formatInput[presentation.TokenInput]{Format: p.id, Value: in}, &signing); err != nil {
		return presentation.Presentation{}, err
	}
	var signature []byte
	if in.Holder != nil {
		if sign == nil {
			return presentation.Presentation{}, fmt.Errorf("abi: nil holder signer")
		}
		if signing.Algorithm != in.Holder.Algorithm {
			return presentation.Presentation{}, fmt.Errorf("abi: host signing algorithm %q differs from holder %q", signing.Algorithm, in.Holder.Algorithm)
		}
		var err error
		signature, err = sign(ctx, signing.Message)
		if err != nil {
			return presentation.Presentation{}, fmt.Errorf("abi: sign presentation: %w", err)
		}
		if err := in.Holder.VerifySignature(signing.Message, signature); err != nil {
			return presentation.Presentation{}, fmt.Errorf("%w: holder proof: %w", presentation.ErrRefused, err)
		}
	}
	var out presentation.Presentation
	err := p.host.invoke(ctx, "format.finish_presentation", formatInput[finishPresentationRequest]{Format: p.id, Value: finishPresentationRequest{State: signing.State, Signature: signature}}, &out)
	return out, err
}

// NewRootsOfTrust returns host-configured trust roots.
func NewRootsOfTrust(host HostFunc) trust.RootsOfTrust { return rootsProxy{host} }

type rootsProxy struct{ host HostFunc }

func (p rootsProxy) Roots(ctx context.Context, purpose trust.Purpose) ([]trust.Root, error) {
	var out []trust.Root
	err := p.host.invoke(ctx, "roots_of_trust.roots", purpose, &out)
	return out, err
}

// NewTypeMetadata returns a host metadata source for a Format.
func NewTypeMetadata(host HostFunc) interface {
	Fetch(context.Context, string) ([]byte, error)
} {
	return metadataProxy{host}
}

type metadataProxy struct{ host HostFunc }

func (p metadataProxy) Fetch(ctx context.Context, uri string) ([]byte, error) {
	var out []byte
	err := p.host.invoke(ctx, "type_metadata.fetch", uri, &out)
	return out, err
}

func (p repositoryProxy) ListPendingKeyDeletions(ctx context.Context) ([]string, error) {
	var ids []string
	err := p.invoke(ctx, "repository.list_pending_key_deletions", struct{}{}, &ids)
	return ids, err
}

func (p repositoryProxy) AcknowledgeKeyDeletion(ctx context.Context, id string) error {
	if err := storage.ValidateID(id); err != nil {
		return err
	}
	return p.invoke(ctx, "repository.acknowledge_key_deletion", keyID{ID: id}, &emptyReceipt{})
}

func (p repositoryProxy) capabilities(ctx context.Context) error {
	var out repositoryCapabilities
	if err := p.host.call(ctx, "repository.capabilities", p.revision(), struct{}{}, func(data []byte) error { return Unmarshal(data, &out) }, func(refusal *Error) error { return refusal }); err != nil {
		return err
	}
	if out.Contract != RepositoryWireContract {
		return fmt.Errorf("%w: repository contract %q required", credential.ErrSchema, RepositoryWireContract)
	}
	if out.RepositoryVersion != p.revision() {
		return fmt.Errorf("%w: repository_version %s required", credential.ErrSchema, p.revision())
	}
	return nil
}

func (p repositoryProxy) PutIssuanceEnd(ctx context.Context, request wallet.IssuanceEndRequest) (wallet.IssuanceEnd, error) {
	if err := request.Validate(); err != nil {
		return wallet.IssuanceEnd{}, err
	}
	var out issuanceEndResult
	if err := p.invoke(ctx, "repository.put_issuance_end", request, &out); err != nil {
		return wallet.IssuanceEnd{}, err
	}
	if err := wallet.ValidateIssuanceEnd(out.End); err != nil {
		return wallet.IssuanceEnd{}, err
	}
	if out.End.ID != request.Record.ID || out.Transition && out.End.NewDecision || !out.Transition && (out.End.Mode != request.Mode || !out.End.NewDecision && len(out.End.HolderKeys)+len(out.End.GrantKeys) == 0) {
		return wallet.IssuanceEnd{}, fmt.Errorf("%w: incoherent terminal result", credential.ErrSchema)
	}
	if out.Transition {
		return out.End, issuance.ErrTransition
	}
	return out.End, nil
}

func (p repositoryProxy) LookupIssuanceEnd(ctx context.Context, id issuance.ID) (wallet.IssuanceEnd, bool, error) {
	if err := storage.ValidateID(string(id)); err != nil {
		return wallet.IssuanceEnd{}, false, err
	}
	var out issuanceEndLookup
	if err := p.invoke(ctx, "repository.lookup_issuance_end", issuanceID{ID: id}, &out); err != nil {
		return wallet.IssuanceEnd{}, false, err
	}
	if out.OK != (out.End != nil) || out.End != nil && (out.End.ID != id || out.End.NewDecision) {
		return wallet.IssuanceEnd{}, false, fmt.Errorf("%w: incoherent terminal lookup", credential.ErrSchema)
	}
	if out.End != nil {
		if err := wallet.ValidateIssuanceEnd(*out.End); err != nil {
			return wallet.IssuanceEnd{}, false, err
		}
	}
	if out.End == nil {
		return wallet.IssuanceEnd{}, false, nil
	}
	return *out.End, true, nil
}

func (p repositoryProxy) AcknowledgeIssuanceKeyDeletions(ctx context.Context, keys wallet.IssuanceKeyDeletions) error {
	if err := storage.ValidateIssuanceKeyDeletions(keys); err != nil {
		return err
	}
	return p.invoke(ctx, "repository.acknowledge_issuance_key_deletions", keys, &emptyReceipt{})
}

func (p repositoryProxy) BeginKeyAllocation(ctx context.Context, a wallet.KeyAllocation) (wallet.KeyAllocation, error) {
	a.State, a.Keys = wallet.KeyAllocationPending, nil
	if err := wallet.ValidateKeyAllocation(a); err != nil {
		return wallet.KeyAllocation{}, err
	}
	return p.allocationResult(ctx, "repository.begin_key_allocation", keyAllocationBeginRequest{ID: a.ID, Owner: a.Owner, Spec: a.Spec}, func(out wallet.KeyAllocation) bool {
		return out.ID == a.ID && out.Owner == a.Owner && out.Spec.Equal(a.Spec)
	})
}

func (p repositoryProxy) RecordAllocatedKeys(ctx context.Context, id key.AllocationID, keys []string) (wallet.KeyAllocation, error) {
	if err := storage.ValidateID(string(id)); err != nil {
		return wallet.KeyAllocation{}, err
	}
	return p.allocationResult(ctx, "repository.record_allocated_keys", keyAllocationKeys{ID: id, Keys: keys}, func(out wallet.KeyAllocation) bool {
		// A decided allocation answers with its own batch, which may be unrecorded.
		return out.ID == id && (out.State != wallet.KeyAllocationPending || slices.Equal(out.Keys, keys))
	})
}

func (p repositoryProxy) AbortKeyAllocation(ctx context.Context, id key.AllocationID, owner string) (wallet.KeyAllocation, error) {
	if err := storage.ValidateID(string(id)); err != nil {
		return wallet.KeyAllocation{}, err
	}
	return p.allocationResult(ctx, "repository.abort_key_allocation", keyAllocationOwner{ID: id, Owner: owner}, func(out wallet.KeyAllocation) bool {
		return out.ID == id && out.Owner == owner
	})
}

// allocationResult checks that the host answered for the request it was sent,
// with Pending only on success and a decided allocation only with a transition.
func (p repositoryProxy) allocationResult(ctx context.Context, method string, input any, matches func(wallet.KeyAllocation) bool) (wallet.KeyAllocation, error) {
	var out keyAllocationResult
	if err := p.invoke(ctx, method, input, &out); err != nil {
		return wallet.KeyAllocation{}, err
	}
	a := out.Allocation
	if err := wallet.ValidateKeyAllocation(a); err != nil {
		return wallet.KeyAllocation{}, fmt.Errorf("%w: %w", credential.ErrSchema, err)
	}
	coherent := matches(a)
	switch method {
	case "repository.abort_key_allocation":
		coherent = coherent && (out.Transition == (a.State == wallet.KeyAllocationAdopted)) && a.State != wallet.KeyAllocationPending
	case "repository.acknowledge_key_release":
		coherent = coherent && out.Transition == (a.State != wallet.KeyAllocationReleased) && a.State != wallet.KeyAllocationAborted
	case "repository.begin_key_allocation":
		coherent = coherent && !out.Transition
	default:
		coherent = coherent && out.Transition == (a.State != wallet.KeyAllocationPending)
	}
	if !coherent {
		return wallet.KeyAllocation{}, fmt.Errorf("%w: incoherent key allocation result", credential.ErrSchema)
	}
	if out.Transition {
		return a, issuance.ErrTransition
	}
	return a, nil
}

func (p repositoryProxy) AcknowledgeKeyRelease(ctx context.Context, id key.AllocationID) (wallet.KeyAllocation, error) {
	if err := storage.ValidateID(string(id)); err != nil {
		return wallet.KeyAllocation{}, err
	}
	return p.allocationResult(ctx, "repository.acknowledge_key_release", keyAllocationID{ID: id}, func(out wallet.KeyAllocation) bool {
		return out.ID == id
	})
}

func (p repositoryProxy) ListKeyReleases(ctx context.Context) ([]key.AllocationID, error) {
	var ids []key.AllocationID
	if err := p.invoke(ctx, "repository.list_key_releases", struct{}{}, &ids); err != nil {
		return nil, err
	}
	for _, id := range ids {
		if err := storage.ValidateID(string(id)); err != nil {
			return nil, fmt.Errorf("%w: key release: %w", credential.ErrSchema, err)
		}
	}
	return ids, nil
}

func (p repositoryProxy) RetireUnallocatedKey(ctx context.Context, keyID string) error {
	if err := storage.ValidateID(keyID); err != nil {
		return err
	}
	return p.invoke(ctx, "repository.retire_unallocated_key", allocatedKeyID{KeyID: keyID}, &emptyReceipt{})
}

func (p repositoryProxy) KeyReferenced(ctx context.Context, keyID string) (bool, error) {
	if err := storage.ValidateID(keyID); err != nil {
		return false, err
	}
	var out keyReferenceResult
	err := p.invoke(ctx, "repository.key_referenced", allocatedKeyID{KeyID: keyID}, &out)
	return out.Referenced, err
}

func (p repositoryProxy) LookupKeyAllocation(ctx context.Context, id key.AllocationID) (wallet.KeyAllocation, bool, error) {
	if err := storage.ValidateID(string(id)); err != nil {
		return wallet.KeyAllocation{}, false, err
	}
	return p.allocationLookup(ctx, "repository.lookup_key_allocation", keyAllocationID{ID: id}, func(a wallet.KeyAllocation) bool { return a.ID == id })
}

func (p repositoryProxy) KeyAllocationOf(ctx context.Context, keyID string) (wallet.KeyAllocation, bool, error) {
	if err := storage.ValidateID(keyID); err != nil {
		return wallet.KeyAllocation{}, false, err
	}
	return p.allocationLookup(ctx, "repository.key_allocation_of", allocatedKeyID{KeyID: keyID}, func(a wallet.KeyAllocation) bool {
		return slices.Contains(a.Keys, keyID)
	})
}

func (p repositoryProxy) allocationLookup(ctx context.Context, method string, input any, matches func(wallet.KeyAllocation) bool) (wallet.KeyAllocation, bool, error) {
	var out keyAllocationLookup
	if err := p.invoke(ctx, method, input, &out); err != nil {
		return wallet.KeyAllocation{}, false, err
	}
	if out.OK != (out.Allocation != nil) {
		return wallet.KeyAllocation{}, false, fmt.Errorf("%w: incoherent key allocation lookup", credential.ErrSchema)
	}
	if out.Allocation == nil {
		return wallet.KeyAllocation{}, false, nil
	}
	if err := wallet.ValidateKeyAllocation(*out.Allocation); err != nil || !matches(*out.Allocation) {
		return wallet.KeyAllocation{}, false, fmt.Errorf("%w: incoherent key allocation lookup: %w", credential.ErrSchema, err)
	}
	return *out.Allocation, true, nil
}
