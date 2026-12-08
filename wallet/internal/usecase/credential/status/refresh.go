package status

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/status"
	"github.com/trustknots/vcknots/wallet/storage"
)

// Inventory supplies the held credentials used to schedule and apply status checks.
type Inventory interface {
	List(context.Context) ([]credential.Credential, error)
	Restore(context.Context, credential.Record) (credential.Credential, error)
}

var errStatusUnchanged = errors.New("status check unchanged by refresh")

// Refresh updates due references and returns the next recheck time.
func (s Service) Refresh(ctx context.Context, inventory Inventory, records storage.RecordUpdater, policy credential.Policy, interval time.Duration) (time.Time, []credential.StatusChangeEvent, error) {
	stored, err := inventory.List(ctx)
	if err != nil {
		return time.Time{}, nil, err
	}
	now := s.Now()
	instances := make(map[credential.ID]credential.Credential, len(stored))
	type statusEntry struct {
		id        credential.ID
		reference credential.StatusReference
	}
	var unavailable []statusEntry
	var failures []error
	var queries []status.Query
	var owners []int
	for i, instance := range stored {
		rule, err := policy.RuleFor(instance.Issuance().CredentialIssuer)
		if err != nil {
			failures = append(failures, fmt.Errorf("refresh status %s issuer rule: %w", instance.ID(), err))
			continue
		}
		instances[instance.ID()] = instance
		trust := &statusListTrust{service: s, rule: rule, policy: policy, verification: instance.Verification()}
		checks := instance.StatusChecks()
		for _, ref := range instance.ParsedCredential().StatusReferences {
			n := slices.IndexFunc(checks, func(check credential.StatusCheck) bool { return check.Reference.Equal(ref) })
			if n >= 0 && (checks[n].Final || checks[n].RecheckDeadline(time.Time{}).After(now)) {
				continue
			}
			queries = append(queries, status.Query{Reference: ref, Trust: trust})
			owners = append(owners, i)
		}
	}
	var events []credential.StatusChangeEvent
	for _, batch := range groupStatusQueries(queries) {
		resolved, err := s.resolveStatus(ctx, policy.ClockSkew, queries, batch)
		if err != nil {
			return time.Time{}, events, errors.Join(append(failures, fmt.Errorf("refresh status %s: %w", queries[batch[0]].Reference.URI, err))...)
		}
		for n, resolution := range resolved {
			i := batch[n]
			original := stored[owners[i]]
			id := original.ID()
			_, exists := instances[id]
			if !exists {
				continue
			}
			ref := queries[i].Reference
			if resolution.err != nil {
				unavailable = append(unavailable, statusEntry{id, ref})
				failures = append(failures, fmt.Errorf("refresh status %s %s#%d: %w", id, ref.URI, ref.Index, resolution.err))
				continue
			}
			check := resolution.check
			if check.Meaning == credential.MeaningListRefused {
				failures = append(failures, fmt.Errorf("refresh status %s %s#%d: %w", id, ref.URI, ref.Index, credential.ErrListRefused))
				continue
			}
			expected := original.Record()
			baseline := statusCheck(expected.StatusChecks, check.Reference)
			var changed *credential.StatusChangeEvent
			var updated credential.Credential
			_, err := storage.UpdateRecord(ctx, records, id, func(record *credential.Record) error {
				changed = nil
				if record.AddedVersion != expected.AddedVersion ||
					record.Issuance.CredentialIssuer != expected.Issuance.CredentialIssuer ||
					record.Verification.Issuer.Kind != expected.Verification.Issuer.Kind ||
					record.Verification.Issuer.Value != expected.Verification.Issuer.Value ||
					record.Verification.Root != expected.Verification.Root {
					return storage.ErrNotFound
				}
				current, err := inventory.Restore(ctx, *record)
				if err != nil {
					return err
				}
				before := statusCheck(current.StatusChecks(), check.Reference)
				candidate, err := current.WithStatusCheck(check)
				if err != nil {
					return err
				}
				after := statusCheck(candidate.StatusChecks(), check.Reference)
				if after.Equal(before) || concurrentObservation(check, baseline, before) {
					updated = current
					return errStatusUnchanged
				}
				if before.Meaning != after.Meaning {
					changed = &credential.StatusChangeEvent{ID: id, From: before.Meaning, To: after.Meaning}
				}
				updated = candidate
				*record = candidate.Record()
				return nil
			})
			if errors.Is(err, storage.ErrNotFound) {
				delete(instances, id)
				continue
			}
			if errors.Is(err, errStatusUnchanged) {
				instances[id] = updated
				continue
			}
			if err != nil {
				return time.Time{}, events, errors.Join(append(failures, err)...)
			}
			instances[id] = updated
			if changed != nil {
				events = append(events, *changed)
			}
		}
	}
	var next time.Time
	retryAt := now.Add(interval)
	for id, instance := range instances {
		for _, check := range instance.StatusChecks() {
			if check.Final || slices.ContainsFunc(unavailable, func(entry statusEntry) bool { return entry.id == id && entry.reference.Equal(check.Reference) }) {
				continue
			}
			recheck := check.RecheckDeadline(retryAt)
			if !recheck.After(now) {
				recheck = retryAt
				if expiry := check.ValidUntil; expiry.After(now) && expiry.Before(recheck) {
					recheck = expiry
				}
			}
			if next.IsZero() || recheck.Before(next) {
				next = recheck
			}
		}
	}
	return next, events, errors.Join(failures...)
}

func statusCheck(checks []credential.StatusCheck, ref credential.StatusReference) credential.StatusCheck {
	for _, check := range checks {
		if check.Reference.Equal(ref) {
			return check
		}
	}
	return credential.StatusCheck{}
}

func concurrentObservation(incoming, baseline, current credential.StatusCheck) bool {
	// A tied timestamp cannot order competing observations. Final checks remain decisive.
	return !incoming.Final && incoming.CheckedAt.Equal(current.CheckedAt) && !current.Equal(baseline)
}
