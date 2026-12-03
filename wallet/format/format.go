// Package format defines the common contract for credential formats.
package format

import (
	"context"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// Format parses without port calls, verifies resolved keys in locator order, and presents approved claims.
// VerifyProof selects one candidate per locator; the wallet derives the issuer fields.
// Present must verify the generated holder signature with in.Holder.Public before returning success.
type Format interface {
	ID() string
	Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error)
	VerifyProof(ctx context.Context, raw []byte, keys []credential.IssuerKey) (credential.ProofVerification, error)
	Present(ctx context.Context, in presentation.PresentInput, store key.Store) (presentation.Presentation, error)
}

// TransactionDataHashAlgorithmsProvider supplies the transaction hash algorithms a Format can bind.
type TransactionDataHashAlgorithmsProvider interface {
	TransactionDataHashAlgorithms() []string
}
