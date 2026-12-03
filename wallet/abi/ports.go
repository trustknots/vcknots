package abi

import (
	"context"
	"errors"
	"fmt"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/formatwire"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/keyreservation"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
)

// NewRepository adapts a host implementing repository wire version 2. The
// host is responsible for the atomicity and version checks of [wallet.Repository].
func NewRepository(host HostFunc) wallet.Repository {
	return &repositoryProxy{host: host, holderKeys: new(keyreservation.Set)}
}

type repositoryProxy struct {
	host       HostFunc
	holderKeys *keyreservation.Set
}

func (p repositoryProxy) ReserveKeyCleanup(ctx context.Context, id string) (func(), error) {
	return p.holderKeys.Reserve(ctx, id)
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
	return p.invoke(ctx, "repository.delete", recordAdded{ID: id, AddedVersion: added}, &struct{}{})
}

func (p repositoryProxy) RetireCredential(ctx context.Context, id credential.ID, added uint64) error {
	return p.invoke(ctx, "repository.delete", recordAdded{ID: id, AddedVersion: added, RetireHolderKey: true}, &struct{}{})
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
	if err := wallet.ValidateGrantKey(string(dataset)); err != nil {
		return wallet.Grant{}, false, err
	}
	var out grantLookup
	err := p.invoke(ctx, "repository.lookup_grant", grantDataset{Dataset: dataset}, &out)
	return out.Grant, out.OK, err
}

func (p repositoryProxy) DeleteGrant(ctx context.Context, dataset credential.DatasetID, expect uint64) error {
	if err := wallet.ValidateGrantKey(string(dataset)); err != nil {
		return err
	}
	return p.invoke(ctx, "repository.delete_grant", grantExpect{Dataset: dataset, Expect: expect}, &struct{}{})
}

func (p repositoryProxy) invoke(ctx context.Context, method string, input, output any) error {
	err := p.capabilities(ctx)
	if err == nil {
		err = p.host.invoke(ctx, method, input, output)
	}
	var cancellation *cancellationError
	if errors.As(err, &cancellation) {
		return fmt.Errorf("%w: %w", wallet.ErrUnavailable, err)
	}
	return err
}

// NewKeyStore adapts a host key store. The sign response declares "raw"
// for JOSE signature bytes or "der" for DER-encoded ECDSA. The adapter
// returns ECDSA signatures in P1363 form.
func NewKeyStore(host HostFunc) key.Store { return keyStoreProxy{host} }

type keyStoreProxy struct{ host HostFunc }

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
	err := p.host.invoke(ctx, "key_store.generate", s, &out)
	return out, err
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
	return p.host.invoke(ctx, "key_store.delete", ids, &struct{}{})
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

// NewFormat adapts a host format under id. For presentation, the host supplies
// signing input and opaque state in format.present. The wallet signs with the
// holder's key store when a holder key is present and passes the state and
// signature to format.finish.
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
	return formatwire.NewParsedCredential(raw, out)
}

func (p formatProxy) VerifyProof(ctx context.Context, raw []byte, keys []credential.IssuerKey) (credential.ProofVerification, error) {
	var out credential.ProofVerification
	err := p.host.invoke(ctx, "format.verify_proof", formatInput[verifyRequest]{Format: p.id, Value: verifyRequest{Raw: raw, Keys: keys}}, &out)
	return out, err
}

func (p formatProxy) Present(ctx context.Context, in presentation.PresentInput, store key.Store) (presentation.Presentation, error) {
	var signing signingInput
	if err := p.host.invoke(ctx, "format.present", formatInput[presentation.PresentInput]{Format: p.id, Value: in}, &signing); err != nil {
		return presentation.Presentation{}, err
	}
	var signature []byte
	if in.Holder != nil {
		if store == nil {
			return presentation.Presentation{}, fmt.Errorf("abi: nil holder key store")
		}
		if signing.Algorithm != in.Holder.Algorithm {
			return presentation.Presentation{}, fmt.Errorf("abi: host signing algorithm %q differs from holder %q", signing.Algorithm, in.Holder.Algorithm)
		}
		var err error
		signature, err = store.Sign(ctx, in.Holder.ID, signing.Algorithm, signing.Message)
		if err != nil {
			return presentation.Presentation{}, fmt.Errorf("abi: sign presentation: %w", err)
		}
	}
	var out presentation.Presentation
	err := p.host.invoke(ctx, "format.finish", formatInput[finishRequest]{Format: p.id, Value: finishRequest{State: signing.State, Signature: signature}}, &out)
	return out, err
}

// NewRootsOfTrust returns host-configured trust roots.
func NewRootsOfTrust(host HostFunc) wallet.RootsOfTrust { return rootsProxy{host} }

type rootsProxy struct{ host HostFunc }

func (p rootsProxy) Roots(ctx context.Context, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	var out []credential.RootOfTrust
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

func (p repositoryProxy) ListGrantKeys(ctx context.Context) ([]string, error) {
	var ids []string
	err := p.invoke(ctx, "repository.list_grant_keys", struct{}{}, &ids)
	return ids, err
}

func (p repositoryProxy) DeleteGrantKey(ctx context.Context, id string) error {
	if err := wallet.ValidateGrantKey(id); err != nil {
		return err
	}
	return p.invoke(ctx, "repository.delete_grant_key", keyID{ID: id}, &struct{}{})
}

func (p repositoryProxy) capabilities(ctx context.Context) error {
	var out repositoryCapabilities
	if err := p.host.invoke(ctx, "repository.capabilities", struct{}{}, &out); err != nil {
		return err
	}
	if out.RepositoryVersion != 2 || !out.RetireHolderKey {
		return fmt.Errorf("%w: repository version 2 with holder-key retirement required", credential.ErrSchema)
	}
	return nil
}

func (p repositoryProxy) PutIssuanceEnd(ctx context.Context, request wallet.IssuanceEndRequest) (wallet.IssuanceEnd, error) {
	if err := issuance.ValidateEnd(request.Record, request.Mode, request.HasCause); err != nil {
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
	if err := wallet.ValidateGrantKey(string(id)); err != nil {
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

func (p repositoryProxy) DeleteIssuanceKeys(ctx context.Context, keys wallet.IssuanceKeys) error {
	if err := wallet.ValidateIssuanceKeys(keys); err != nil {
		return err
	}
	return p.invoke(ctx, "repository.delete_issuance_keys", keys, &struct{}{})
}
