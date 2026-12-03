// Package credentialstatus coordinates status checks using the configured resolver ports.
package credentialstatus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/internal/credentialproof"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/status"
)

// Service supplies the ports for checking a credential's status.
type Service struct {
	Format        func(string) (format.Format, error)
	ResolveIssuer func(context.Context, credential.IssuerRule, credential.ResolveRequest) (credential.IssuerKey, error)
	Resolvers     map[credential.StatusMechanism]status.Resolver
	Logger        *slog.Logger
}

// CheckIncoming resolves the status references of an incoming credential in reference order.
func (s Service) CheckIncoming(ctx context.Context, refs []credential.StatusReference, rule credential.IssuerRule, p credential.Policy, v credential.Verification, tm credential.VerificationTime) ([]credential.StatusCheck, error) {
	trust := statusListTrust{service: s, rule: rule, policy: p, verification: v, time: tm}
	queries := make([]status.Query, 0, len(refs))
	for _, ref := range refs {
		queries = append(queries, status.Query{Reference: ref, Trust: trust})
	}
	var resolvedChecks []credential.StatusCheck
	for _, batch := range groupStatusQueries(queries) {
		resolved, err := s.resolveStatus(ctx, tm, batch)
		if err != nil {
			return nil, fmt.Errorf("resolve credential status: %w", err)
		}
		for _, resolution := range resolved {
			if resolution.err != nil {
				continue
			}
			check := resolution.check
			resolvedChecks = append(resolvedChecks, check)
		}
	}
	var checks []credential.StatusCheck
	for _, ref := range refs {
		if i := slices.IndexFunc(resolvedChecks, func(check credential.StatusCheck) bool { return check.Reference.Equal(ref) }); i >= 0 {
			checks = append(checks, resolvedChecks[i])
			resolvedChecks = slices.Delete(resolvedChecks, i, i+1)
		}
	}
	return checks, nil
}

func groupStatusQueries(queries []status.Query) [][]status.Query {
	type listID struct {
		mechanism credential.StatusMechanism
		uri       string
	}
	indices := make(map[listID]int)
	var batches [][]status.Query
	for _, query := range queries {
		id := listID{query.Reference.Mechanism, query.Reference.URI}
		n, ok := indices[id]
		if !ok {
			n = len(batches)
			indices[id] = n
			batches = append(batches, nil)
		}
		batches[n] = append(batches[n], query)
	}
	return batches
}

type statusResolution struct {
	query status.Query
	check credential.StatusCheck
	err   error
}

func (s Service) resolveStatus(ctx context.Context, at credential.VerificationTime, queries []status.Query) ([]statusResolution, error) {
	ref := queries[0].Reference
	resolver := s.Resolvers[ref.Mechanism]
	if resolver == nil {
		return nil, nil
	}
	input := slices.Clone(queries)
	for i := range input {
		input[i].Reference = input[i].Reference.Clone()
	}
	outcomes, err := resolver.Resolve(ctx, ref.URI, at, input)
	if err != nil {
		return nil, err
	}
	if len(outcomes) != len(queries) {
		return nil, fmt.Errorf("%w: status resolver returned %d outcomes for %d queries", errconfig.ErrConfig, len(outcomes), len(queries))
	}
	var resolved []statusResolution
	for n, outcome := range outcomes {
		if errors.Is(outcome.Err, porterr.ErrUnavailable) && !errors.Is(outcome.Err, errconfig.ErrConfig) {
			// A failed retrieval leaves this reference unchecked and preserves any stored check.
			s.Logger.WarnContext(ctx, "status reference unavailable", "count", 1, "error", "unavailable")
			resolved = append(resolved, statusResolution{query: queries[n], err: outcome.Err})
			continue
		}
		if outcome.Err != nil {
			return nil, fmt.Errorf("status query %d: %w", n, outcome.Err)
		}
		check := outcome.Check
		if !check.Reference.Equal(queries[n].Reference) {
			return nil, fmt.Errorf("%w: status resolver returned a different reference at index %d", errconfig.ErrConfig, n)
		}
		resolved = append(resolved, statusResolution{query: queries[n], check: check})
	}
	return resolved, nil
}

func (s Service) verifyProof(ctx context.Context, f format.Format, raw []byte, r credential.ParsedCredential, rule credential.IssuerRule, p credential.Policy, subject credential.KeySubject, tm credential.VerificationTime) (credential.Verification, error) {
	return credentialproof.Verify(ctx, raw, r, rule, p, subject, tm, func(ctx context.Context, request credential.ResolveRequest) (credential.IssuerKey, error) {
		return s.ResolveIssuer(ctx, rule, request)
	}, f.VerifyProof)
}
