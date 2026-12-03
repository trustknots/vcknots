// Package status defines the Wallet's status resolution ports.
package status

import (
	"context"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
)

// ErrUnavailable reports that a port could not complete a request.
var ErrUnavailable = porterr.ErrUnavailable

// Query pairs a status reference with its credential's trust requirements.
type Query struct {
	Reference credential.StatusReference
	Trust     ListTrust
}

// Outcome carries one query's verified check or its resolution error.
// ErrUnavailable leaves it unchecked; a retrieved but invalid list uses MeaningListRefused in Check.
type Outcome struct {
	Check credential.StatusCheck
	Err   error
}

// Resolver fetches one URI once per call and verifies each query's trust independently.
type Resolver interface {
	Mechanism() credential.StatusMechanism
	// Resolve uses at for verification and returns one outcome per query in order; its error applies to the whole call.
	// Every query must have this mechanism and URI; each successful outcome matches its query's reference.
	Resolve(ctx context.Context, uri string, at credential.VerificationTime, queries []Query) ([]Outcome, error)
}

// ListTrust verifies lists under the referenced credential's issuer rule.
type ListTrust interface {
	ResolveKey(ctx context.Context, locator credential.KeyLocator, claimedIssuer string) (credential.IssuerKey, error)
	VerifyCredential(ctx context.Context, raw []byte, format string) (credential.ParsedCredential, credential.Verification, error)
}
