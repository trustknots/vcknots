// Package credentialstatus coordinates status checks using the configured resolver ports.
package status

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/credentialproof"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/status"
)

// Service supplies the ports for checking a credential's status.
type Service struct {
	Format        func(string) (credentialproof.Format, error)
	ResolveIssuer func(context.Context, credential.IssuerRule, credential.ResolveRequest) (credential.ResolvedKeys, error)
	Resolvers     map[credential.StatusMechanism]status.Resolver
	Logger        *slog.Logger
	Now           func() time.Time
}

// ResolveIncomingStatus resolves the status references of an incoming credential in reference order.
func (s Service) ResolveIncomingStatus(ctx context.Context, refs []credential.StatusReference, rule credential.IssuerRule, p credential.Policy, v credential.Verification) ([]credential.StatusCheck, error) {
	trust := statusListTrust{service: s, rule: rule, policy: p, verification: v}
	queries := make([]status.Query, 0, len(refs))
	for _, ref := range refs {
		queries = append(queries, status.Query{Reference: ref, Trust: trust})
	}
	ordered := make([]*credential.StatusCheck, len(refs))
	for _, batch := range groupStatusQueries(queries) {
		resolved, err := s.resolveStatus(ctx, p.ClockSkew, queries, batch)
		if err != nil {
			return nil, fmt.Errorf("resolve credential status: %w", err)
		}
		for n := range resolved {
			if resolved[n].err == nil {
				ordered[batch[n]] = &resolved[n].check
			}
		}
	}
	var checks []credential.StatusCheck
	for _, check := range ordered {
		if check != nil {
			checks = append(checks, *check)
		}
	}
	return checks, nil
}

// groupStatusQueries groups positions by list while keeping the query order in each batch.
func groupStatusQueries(queries []status.Query) [][]int {
	type listID struct {
		mechanism credential.StatusMechanism
		uri       string
	}
	indices := make(map[listID]int)
	var batches [][]int
	for i, query := range queries {
		id := listID{query.Reference.Mechanism, query.Reference.URI}
		n, ok := indices[id]
		if !ok {
			n = len(batches)
			indices[id] = n
			batches = append(batches, nil)
		}
		batches[n] = append(batches[n], i)
	}
	return batches
}

type statusResolution struct {
	check credential.StatusCheck
	err   error
}

func (s Service) resolveStatus(ctx context.Context, skew time.Duration, queries []status.Query, batch []int) ([]statusResolution, error) {
	ref := queries[batch[0]].Reference
	resolver := s.Resolvers[ref.Mechanism]
	if resolver == nil {
		return nil, nil
	}
	input := make([]status.Query, len(batch))
	for n, i := range batch {
		input[n] = queries[i]
		input[n].Reference = input[n].Reference.Clone()
	}
	outcomes, err := resolver.Resolve(ctx, ref.URI, func() credential.VerificationTime {
		return credential.VerificationTime{Now: s.Now(), ClockSkew: skew}
	}, input)
	if err != nil {
		return nil, err
	}
	if len(outcomes) != len(batch) {
		return nil, fmt.Errorf("%w: status resolver returned %d outcomes for %d queries", errconfig.ErrConfig, len(outcomes), len(batch))
	}
	resolved := make([]statusResolution, len(batch))
	for n, outcome := range outcomes {
		if errors.Is(outcome.Err, porterr.ErrUnavailable) && !errors.Is(outcome.Err, errconfig.ErrConfig) {
			// An unavailable status check preserves the previous result.
			s.Logger.WarnContext(ctx, "status reference unavailable", "count", 1, "error", "unavailable")
			resolved[n].err = outcome.Err
			continue
		}
		if outcome.Err != nil {
			return nil, fmt.Errorf("status query %d: %w", n, outcome.Err)
		}
		check := outcome.Check
		if !check.Reference.Equal(queries[batch[n]].Reference) {
			return nil, fmt.Errorf("%w: status resolver returned a different reference at index %d", errconfig.ErrConfig, n)
		}
		resolved[n].check = check
	}
	return resolved, nil
}

func (s Service) verifyProof(ctx context.Context, f credentialproof.Format, raw []byte, r credential.ParsedCredential, rule credential.IssuerRule, p credential.Policy, subject credential.KeySubject, tm credential.VerificationTime) (credential.Verification, error) {
	return credentialproof.Verify(ctx, raw, r, rule, p, subject, tm, func(ctx context.Context, request credential.ResolveRequest) (credential.ResolvedKeys, error) {
		return s.ResolveIssuer(ctx, rule, request)
	}, f.VerifyProof)
}
