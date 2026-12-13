package scenario

import (
	"context"
	"net/http"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
)

// StatusResolver returns test status outcomes for individual queries or batches.
type StatusResolver struct {
	ListMechanism credential.StatusMechanism
	ResolveFunc   func(context.Context, credential.StatusReference, wallet.StatusListTrust) (credential.StatusCheck, error)
	ResolveBatch  func(context.Context, string, credential.VerificationTime, []wallet.StatusQuery) ([]wallet.StatusOutcome, error)
}

func (r StatusResolver) Mechanism() credential.StatusMechanism { return r.ListMechanism }
func (r StatusResolver) Resolve(ctx context.Context, uri string, clock func() credential.VerificationTime, queries []wallet.StatusQuery) ([]wallet.StatusOutcome, error) {
	if r.ResolveBatch != nil {
		return r.ResolveBatch(ctx, uri, clock(), queries)
	}
	outcomes := make([]wallet.StatusOutcome, len(queries))
	for n, query := range queries {
		outcomes[n].Check, outcomes[n].Err = r.ResolveFunc(ctx, query.Reference, query.Trust)
	}
	return outcomes, nil
}

// RoundTripFunc adapts a test response function to an HTTP transport.
type RoundTripFunc func(*http.Request) (*http.Response, error)

func (f RoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
