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
	CheckCredentialFormatAllowed(string) error
	BindKeys(context.Context, *issuance.Issuance, key.Spec) ([]key.Ref, error)
	// GrantKeyStore signs with the Wallet's grant keys and protects signatures
	// against cleanup; it is nil without a key store.
	GrantKeyStore() key.SigningStore
	// AllocateGrantKey returns the one key flow uses for spec.Use; a retry
	// with the same flow and Spec returns the same key.
	AllocateGrantKey(ctx context.Context, flow string, spec key.Spec) (key.Ref, error)
	// AbandonGrantKey releases the key flow allocated for use unless a stored
	// grant adopted it; keyID names the key the flow holds, or is empty.
	AbandonGrantKey(ctx context.Context, flow string, use key.Use, keyID string) error
	// DeleteUnallocatedGrantKey deletes an unused grant key that has no
	// allocation record and that the caller created and holds; it refuses a
	// key any allocation holds.
	DeleteUnallocatedGrantKey(ctx context.Context, keyID string) error
	HolderKeyAlgorithms(context.Context) ([]key.Algorithm, error)
	SignHolderProof(context.Context, *issuance.Issuance, string, []byte) ([]byte, error)
	Defer(*issuance.Issuance, time.Duration) error
	Resume(*issuance.Issuance) error
	ReceiveIssuedBatch(context.Context, *issuance.Issuance, wallet.Batch) (wallet.BatchResult, error)
	Fail(context.Context, *issuance.Issuance, error) (issuance.Failed, error)
	BeginRefresh(context.Context, credential.DatasetID) (*issuance.Issuance, wallet.RefreshGrant, error)
	PinRefreshFormat(context.Context, *issuance.Issuance) error
	// PutRefreshGrantWithReconciliation replaces the original grant and adopts the version the store committed.
	PutRefreshGrantWithReconciliation(context.Context, *issuance.Issuance, wallet.Grant, wallet.GrantUpdate) (uint64, error)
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
