package issuance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// Begin creates an issuance using the configured policy.
func (s Service) Begin(credentialIssuer string, types []string) (*issuance.Issuance, error) {
	return issuance.Begin(issuance.ID(s.NewID()), credentialIssuer, types, s.Policy)
}

// BeginRefresh begins a refresh and captures every original member's issuance identity.
func (s Service) BeginRefresh(ctx context.Context, dataset credential.DatasetID) (*issuance.Issuance, storage.RefreshGrant, error) {
	return s.beginRefresh(ctx, dataset, nil)
}

func (s Service) beginRefresh(ctx context.Context, dataset credential.DatasetID, admission *storage.Admission) (*issuance.Issuance, storage.RefreshGrant, error) {
	if s.GrantMembers != nil {
		return s.beginRefreshSnapshot(ctx, s.GrantMembers, dataset, admission)
	}
	if admission != nil {
		return nil, storage.RefreshGrant{}, fmt.Errorf("%w: the Repository cannot capture refresh members", errconfig.ErrConfig)
	}
	return s.beginRefreshLegacy(ctx, dataset)
}

func (s Service) beginRefreshSnapshot(ctx context.Context, members GrantMembers, dataset credential.DatasetID, admission *storage.Admission) (*issuance.Issuance, storage.RefreshGrant, error) {
	grant, records, exists, err := members(ctx, dataset)
	if err != nil {
		return nil, storage.RefreshGrant{}, fmt.Errorf("lookup refresh grant members: %w", err)
	}
	if !exists {
		return nil, storage.RefreshGrant{}, fmt.Errorf("%w: refresh grant", storage.ErrNotFound)
	}
	return s.captureRefresh(ctx, dataset, grant, records, true, admission)
}

// beginRefreshLegacy keeps the published ordinary Repository wire usable.
func (s Service) beginRefreshLegacy(ctx context.Context, dataset credential.DatasetID) (*issuance.Issuance, storage.RefreshGrant, error) {
	grant, exists, err := s.Repository.LookupGrant(ctx, dataset)
	if err != nil {
		return nil, storage.RefreshGrant{}, fmt.Errorf("lookup refresh grant: %w", err)
	}
	if !exists {
		return nil, storage.RefreshGrant{}, fmt.Errorf("%w: refresh grant", storage.ErrNotFound)
	}
	records, err := s.Repository.List(ctx)
	if err != nil {
		return nil, storage.RefreshGrant{}, fmt.Errorf("lookup refresh datasets: %w", err)
	}
	return s.captureRefresh(ctx, dataset, grant, records, false, nil)
}

// GrantMembers reads a Dataset's grant and, in credential ID order, the
// records of every Dataset the grant names, all from one committed state.
// It reports false when no grant names the Dataset.
type GrantMembers func(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)

// captureRefresh checks the grant's membership and each member's issuance
// identity in records, and begins the refresh from the selected Dataset's
// last record in records' order.
func (s Service) captureRefresh(ctx context.Context, dataset credential.DatasetID, grant storage.Grant, records []credential.Record, complete bool, admission *storage.Admission) (*issuance.Issuance, storage.RefreshGrant, error) {
	grant.Value = slices.Clone(grant.Value)
	grant.Datasets = slices.Clone(grant.Datasets)
	slices.Sort(grant.Datasets)
	members := make(map[credential.DatasetID]*credential.Record, len(grant.Datasets))
	for _, member := range grant.Datasets {
		if err := storage.ValidateID(string(member)); err != nil {
			return nil, storage.RefreshGrant{}, err
		}
		if _, ok := members[member]; ok {
			return nil, storage.RefreshGrant{}, fmt.Errorf("%w: inconsistent refresh membership", credential.ErrMalformed)
		}
		members[member] = nil
	}
	if _, ok := members[dataset]; !ok {
		return nil, storage.RefreshGrant{}, fmt.Errorf("%w: inconsistent refresh membership", credential.ErrMalformed)
	}
	for n := range records {
		record := &records[n]
		previous, ok := members[record.Dataset]
		if !ok {
			if complete {
				return nil, storage.RefreshGrant{}, fmt.Errorf("%w: unrelated refresh record", credential.ErrMalformed)
			}
			continue
		}
		if err := validateRefreshRecord(previous, record); err != nil {
			return nil, storage.RefreshGrant{}, err
		}
		members[record.Dataset] = record
	}
	captured := storage.RefreshGrant{Grant: grant}
	selected := members[dataset]
	for _, member := range grant.Datasets {
		record := members[member]
		if record == nil {
			return nil, storage.RefreshGrant{}, fmt.Errorf("%w: refresh member has no records", storage.ErrConflict)
		}
		snapshot := record.Issuance
		snapshot.Display = slices.Clone(snapshot.Display)
		snapshot.ClaimDisplay = slices.Clone(snapshot.ClaimDisplay)
		for n := range snapshot.ClaimDisplay {
			snapshot.ClaimDisplay[n].Path = slices.Clone(snapshot.ClaimDisplay[n].Path)
		}
		captured.Datasets = append(captured.Datasets, storage.RefreshDataset{ID: member, Issuance: snapshot})
	}
	for _, member := range captured.Datasets {
		if member.Issuance.CredentialIssuer != selected.Issuance.CredentialIssuer {
			return nil, storage.RefreshGrant{}, fmt.Errorf("%w: mixed refresh issuers", credential.ErrMalformed)
		}
	}
	if admission != nil && (grant.ID != admission.GrantID || grant.Version != admission.GrantVersion || !slices.Equal(grant.Datasets, admission.GrantDatasets)) {
		return nil, storage.RefreshGrant{}, fmt.Errorf("%w: the grant changed since the admission captured it", storage.ErrConflict)
	}
	issuer := selected.Issuance.CredentialIssuer
	if issuer == "" || strings.ContainsRune(issuer, 0) {
		return nil, storage.RefreshGrant{}, fmt.Errorf("%w: Credential Issuer %q", issuance.ErrMalformed, issuer)
	}
	stored, err := s.RestoreCredential(ctx, *selected)
	if err != nil {
		return nil, storage.RefreshGrant{}, err
	}
	is, err := s.Begin(issuer, stored.ParsedCredential().Types)
	if err != nil {
		return nil, storage.RefreshGrant{}, err
	}
	rec := is.Record()
	rec.Refresh = &issuance.RefreshContext{Dataset: dataset, Version: grant.Version, GrantID: grant.ID, ConfigurationID: selected.Issuance.ConfigurationID, Format: selected.Format}
	is, err = issuance.Restore(rec)
	if err != nil {
		return nil, storage.RefreshGrant{}, err
	}
	return is, captured, nil
}

func refreshRecord(records []credential.Record, dataset credential.DatasetID) (*credential.Record, error) {
	var selected *credential.Record
	for n := range records {
		record := &records[n]
		if record.Dataset != dataset {
			continue
		}
		if err := validateRefreshRecord(selected, record); err != nil {
			return nil, err
		}
		selected = record
	}
	if selected == nil {
		return nil, fmt.Errorf("%w: refresh member has no records", storage.ErrConflict)
	}
	return selected, nil
}

func validateRefreshRecord(previous, record *credential.Record) error {
	if previous != nil && (previous.Issuance.CredentialIssuer != record.Issuance.CredentialIssuer ||
		previous.Issuance.ConfigurationID != record.Issuance.ConfigurationID || previous.Format != record.Format) {
		return fmt.Errorf("%w: conflicting refresh issuance identity", credential.ErrMalformed)
	}
	return record.Validate()
}

// PinRefreshFormat recovers the stored format for a refresh begun before the format was recorded.
func (s Service) PinRefreshFormat(ctx context.Context, is *issuance.Issuance) error {
	if is == nil {
		return fmt.Errorf("%w: missing issuance", issuance.ErrMalformed)
	}
	rec := is.Record()
	if rec.Refresh == nil || rec.Refresh.Format != "" {
		return nil
	}
	records, err := s.Repository.List(ctx)
	if err != nil {
		return fmt.Errorf("lookup refresh dataset: %w", err)
	}
	record, err := refreshRecord(records, rec.Refresh.Dataset)
	if err != nil {
		return err
	}
	if record.Issuance.CredentialIssuer != rec.CredentialIssuer ||
		record.Issuance.ConfigurationID != rec.Refresh.ConfigurationID || record.Format == "" {
		return fmt.Errorf("%w: stored refresh credential configuration changed", issuance.ErrMalformed)
	}
	stored, err := s.RestoreCredential(ctx, *record)
	if err != nil {
		return err
	}
	rec.Refresh.Format = stored.ParsedCredential().Format
	next, err := issuance.Restore(rec)
	if err != nil {
		return err
	}
	*is = *next
	return nil
}

// PutRefreshGrant stores the original candidate and adopts only a known successful version.
func (s Service) PutRefreshGrant(ctx context.Context, is *issuance.Issuance, update storage.GrantUpdate) (uint64, error) {
	next, err := refreshUpdate(is, update)
	if err != nil {
		return 0, err
	}
	version, err := s.Repository.PutGrant(ctx, update)
	if err != nil {
		return 0, fmt.Errorf("persist refresh grant: %w", err)
	}
	return version, adoptRefreshGrant(is, next, update, version)
}

// PutRefreshGrantWithReconciliation stores candidate in place of the original grant this refresh captured.
// When the write fails, it reads every original member: all original returns the write error,
// one committed candidate version is adopted, and any other state adds ErrConflict to it.
func (s Service) PutRefreshGrantWithReconciliation(ctx context.Context, is *issuance.Issuance, original storage.Grant, candidate storage.GrantUpdate) (uint64, error) {
	next, err := refreshUpdate(is, candidate)
	if err != nil {
		return 0, err
	}
	if original.ID != candidate.ID || original.Version != candidate.Expect || !slices.Equal(original.Datasets, candidate.ExpectDatasets) {
		return 0, fmt.Errorf("%w: refresh candidate differs from its original grant", issuance.ErrMalformed)
	}
	if admitted, ok := is.Admission(); ok {
		// The admission's receipt settles the rotation at its original CAS;
		// an exact retry returns the same version, so nothing is reconciled.
		a, err := s.admissions()
		if err != nil {
			return 0, err
		}
		version, err := a.PutAdmittedRefreshGrant(ctx, admitted.Ref, candidate)
		if err != nil {
			return 0, fmt.Errorf("persist refresh grant: %w", err)
		}
		return version, adoptRefreshGrant(is, next, candidate, version)
	}
	version, err := s.Repository.PutGrant(ctx, candidate)
	if err == nil {
		return version, adoptRefreshGrant(is, next, candidate, version)
	}
	cause := fmt.Errorf("persist refresh grant: %w", err)
	version, err = s.reconcileRefreshGrant(ctx, original, candidate)
	if err != nil {
		return 0, errors.Join(cause, err)
	}
	if version == 0 {
		return 0, cause
	}
	if err := adoptRefreshGrant(is, next, candidate, version); err != nil {
		return 0, errors.Join(cause, err)
	}
	return version, nil
}

// reconcileRefreshGrant returns 0 when every member still holds original, or the one version
// at which every member holds candidate.
func (s Service) reconcileRefreshGrant(ctx context.Context, original storage.Grant, candidate storage.GrantUpdate) (uint64, error) {
	var version uint64
	var originals int
	for _, member := range original.Datasets {
		current, ok, err := s.Repository.LookupGrant(ctx, member)
		if err != nil {
			return 0, fmt.Errorf("reconcile refresh grant: %w", err)
		}
		members := slices.Sorted(slices.Values(current.Datasets))
		switch {
		case !ok || current.ID != original.ID || current.KeyID != original.KeyID || current.ClientInstanceKeyID != original.ClientInstanceKeyID:
			return 0, fmt.Errorf("%w: refresh grant owner changed", storage.ErrConflict)
		case current.Version == original.Version && bytes.Equal(current.Value, original.Value) && slices.Equal(members, original.Datasets):
			originals++
		case current.Version > candidate.Expect && bytes.Equal(current.Value, candidate.Value) && slices.Equal(members, candidate.ExpectDatasets) && (version == 0 || version == current.Version):
			version = current.Version
		default:
			return 0, fmt.Errorf("%w: foreign refresh grant", storage.ErrConflict)
		}
	}
	if originals > 0 && version != 0 {
		return 0, fmt.Errorf("%w: mixed refresh grant members", storage.ErrConflict)
	}
	return version, nil
}

func refreshUpdate(is *issuance.Issuance, update storage.GrantUpdate) (*issuance.Issuance, error) {
	next, err := workingCopy(is)
	if err != nil {
		return nil, err
	}
	rec := next.Record()
	if rec.Refresh == nil || rec.Refresh.GrantID != update.ID || rec.Refresh.Version != update.Expect || !slices.Contains(update.ExpectDatasets, rec.Refresh.Dataset) {
		return nil, fmt.Errorf("%w: refresh update differs from its original expectation", issuance.ErrMalformed)
	}
	if err := storage.ValidateGrantUpdate(update); err != nil {
		return nil, err
	}
	return next, nil
}

func adoptRefreshGrant(is, next *issuance.Issuance, update storage.GrantUpdate, version uint64) error {
	if err := next.AdoptRefreshGrantVersion(update.ID, update.Expect, version); err != nil {
		return err
	}
	*is = *next
	return nil
}

// LookupRefreshGrant returns the current grant associated with dataset and whether it exists.
func (s Service) LookupRefreshGrant(ctx context.Context, dataset credential.DatasetID) (storage.Grant, bool, error) {
	return s.Repository.LookupGrant(ctx, dataset)
}

// DeleteRefreshGrant retires only the grant version this refresh issuance read,
// under ctx. Absence on its Dataset succeeds; key removal waits for reconciliation.
func (s Service) DeleteRefreshGrant(ctx context.Context, is *issuance.Issuance) error {
	if _, ok := is.Admission(); ok {
		// An admitted refresh keeps a refused grant until it is deleted
		// explicitly; a refusal does not delete it.
		return fmt.Errorf("%w: an admitted refresh does not delete its grant", issuance.ErrTransition)
	}
	next, err := workingCopy(is)
	if err != nil {
		return err
	}
	refresh := next.Record().Refresh
	if refresh == nil {
		return fmt.Errorf("%w: refresh issuance required", issuance.ErrMalformed)
	}
	if err := s.Repository.DeleteGrant(ctx, refresh.Dataset, refresh.Version); err != nil {
		return fmt.Errorf("delete refused refresh grant: %w", err)
	}
	return nil
}
