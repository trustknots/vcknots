// Package format defines the common contract for credential formats.
package format

import (
	"context"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// HolderSigner signs a message with the approved holder key during CreatePresentation.
// A format calls it synchronously and does not retain it.
type HolderSigner func(context.Context, []byte) ([]byte, error)

// Format parses without port calls, verifies resolved keys in locator order, and creates presentation tokens.
// VerifyProof uses at for all proof time checks, returns at.Now in the result, and selects one candidate per locator.
// CreatePresentation uses a nil signer for unbound presentations and verifies any resulting holder proof before returning success.
type Format interface {
	ID() string
	Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error)
	VerifyProof(ctx context.Context, raw []byte, keys []credential.ResolvedKeys, at credential.VerificationTime) (credential.ProofVerification, error)
	CreatePresentation(ctx context.Context, in presentation.TokenInput, sign HolderSigner) (presentation.Presentation, error)
}

// HolderBindingRequirement identifies a format that cannot present without signing with the holder's key.
type HolderBindingRequirement interface {
	RequiresHolderBinding() bool
}

// RequiresHolderBinding reports whether the format always requires a holder proof.
func RequiresHolderBinding(f Format) bool {
	requirement, ok := f.(HolderBindingRequirement)
	return ok && requirement.RequiresHolderBinding()
}

// TransactionDataHashAlgorithmsProvider supplies the transaction hash algorithms a Format can bind.
type TransactionDataHashAlgorithmsProvider interface {
	TransactionDataHashAlgorithms() []string
}
