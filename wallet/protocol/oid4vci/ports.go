package oid4vci

import (
	"context"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"

	"github.com/trustknots/vcknots/wallet/key"
)

// IssuanceOperations is the Wallet contract used by the OID4VCI client.
type IssuanceOperations interface {
	Begin(string, []string) (*issuance.Issuance, error)
	BindKeys(context.Context, *issuance.Issuance, key.Spec) ([]key.Ref, error)
	GrantKeyStore() key.Store
	HolderKeyAlgorithms(context.Context) ([]key.Algorithm, error)
	SignHolderProof(context.Context, *issuance.Issuance, string, []byte) ([]byte, error)
	Defer(*issuance.Issuance, time.Duration) error
	Resume(*issuance.Issuance) error
	ReceiveIssuedBatch(context.Context, *issuance.Issuance, wallet.Batch) (wallet.BatchResult, error)
	Fail(context.Context, *issuance.Issuance, error) (issuance.Failed, error)
	BeginRefresh(context.Context, credential.DatasetID) (*issuance.Issuance, wallet.RefreshGrant, error)
	PutRefreshGrant(context.Context, *issuance.Issuance, wallet.GrantUpdate) (uint64, error)
	LookupRefreshGrant(context.Context, credential.DatasetID) (wallet.Grant, bool, error)
	DeleteRefreshGrant(context.Context, *issuance.Issuance) error
}

// WalletAttester attests the client instance key for one Authorization Server.
type WalletAttester interface {
	Attest(ctx context.Context, instanceKey key.PublicKey, authorizationServer string) (jwt, clientID string, err error)
}

// KeyAttestationRequest binds one batch to the issuer's nonce, audience and required protection.
type KeyAttestationRequest struct {
	Keys     []key.PublicKey
	Nonce    string
	Audience string
	Required key.Protection
}

// KeyAttester signs a Key Attestation for a batch.
type KeyAttester interface {
	Attest(ctx context.Context, request KeyAttestationRequest) (jwt string, err error)
}
