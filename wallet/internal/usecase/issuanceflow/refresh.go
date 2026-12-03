package issuanceflow

import (
	"context"
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/storage"
)

// Begin creates an issuance using the configured policy.
func (s Service) Begin(credentialIssuer string, types []string) (*issuance.Issuance, error) {
	return issuance.Begin(issuance.ID(s.NewID()), credentialIssuer, types, s.Policy)
}

// BeginRefresh begins a refresh and captures every original member's issuance identity.
func (s Service) BeginRefresh(ctx context.Context, dataset credential.DatasetID) (*issuance.Issuance, storage.RefreshGrant, error) {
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
	grant.Value = slices.Clone(grant.Value)
	grant.Datasets = slices.Clone(grant.Datasets)
	slices.Sort(grant.Datasets)
	if len(grant.Datasets) == 0 || len(slices.Compact(slices.Clone(grant.Datasets))) != len(grant.Datasets) || !slices.Contains(grant.Datasets, dataset) {
		return nil, storage.RefreshGrant{}, fmt.Errorf("%w: inconsistent refresh membership", credential.ErrMalformed)
	}
	captured := storage.RefreshGrant{Grant: grant}
	var selected *credential.Record
	for _, member := range grant.Datasets {
		var snapshot *credential.IssuanceSnapshot
		for n := range records {
			record := &records[n]
			if record.Dataset != member {
				continue
			}
			if snapshot != nil && (snapshot.CredentialIssuer != record.Issuance.CredentialIssuer || snapshot.ConfigurationID != record.Issuance.ConfigurationID) {
				return nil, storage.RefreshGrant{}, fmt.Errorf("%w: conflicting refresh issuance identity", credential.ErrMalformed)
			}
			if err := record.Validate(); err != nil {
				return nil, storage.RefreshGrant{}, err
			}
			independent := record.Issuance
			independent.Display = slices.Clone(independent.Display)
			independent.ClaimDisplay = slices.Clone(independent.ClaimDisplay)
			for n := range independent.ClaimDisplay {
				independent.ClaimDisplay[n].Path = slices.Clone(independent.ClaimDisplay[n].Path)
			}
			snapshot = &independent
			if member == dataset {
				selected = record
			}
		}
		if snapshot == nil {
			return nil, storage.RefreshGrant{}, fmt.Errorf("%w: refresh member has no records", storage.ErrConflict)
		}
		captured.Datasets = append(captured.Datasets, storage.RefreshDataset{ID: member, Issuance: *snapshot})
	}
	if selected == nil {
		return nil, storage.RefreshGrant{}, fmt.Errorf("%w: refresh dataset", storage.ErrNotFound)
	}
	for _, member := range captured.Datasets {
		if member.Issuance.CredentialIssuer != selected.Issuance.CredentialIssuer {
			return nil, storage.RefreshGrant{}, fmt.Errorf("%w: mixed refresh issuers", credential.ErrMalformed)
		}
	}
	stored, err := s.RestoreCredential(ctx, *selected)
	if err != nil {
		return nil, storage.RefreshGrant{}, err
	}
	is, err := s.Begin(selected.Issuance.CredentialIssuer, stored.ParsedCredential().Types)
	if err != nil {
		return nil, storage.RefreshGrant{}, err
	}
	rec := is.Record()
	rec.Refresh = &issuance.RefreshContext{Dataset: dataset, Version: grant.Version, GrantID: grant.ID, ConfigurationID: selected.Issuance.ConfigurationID}
	is, err = issuance.Restore(rec)
	if err != nil {
		return nil, storage.RefreshGrant{}, err
	}
	return is, captured, nil
}

// PutRefreshGrant stores the original candidate and adopts only a known successful version.
func (s Service) PutRefreshGrant(ctx context.Context, is *issuance.Issuance, update storage.GrantUpdate) (uint64, error) {
	next, err := workingCopy(is)
	if err != nil {
		return 0, err
	}
	rec := next.Record()
	if rec.Refresh == nil || rec.Refresh.GrantID != update.ID || rec.Refresh.Version != update.Expect || !slices.Contains(update.ExpectDatasets, rec.Refresh.Dataset) {
		return 0, fmt.Errorf("%w: refresh update differs from its original expectation", issuance.ErrMalformed)
	}
	if err := storage.ValidateGrantUpdate(update); err != nil {
		return 0, err
	}
	version, err := s.Repository.PutGrant(ctx, update)
	if err != nil {
		return 0, fmt.Errorf("persist refresh grant: %w", err)
	}
	rec.Refresh.Version = version
	next, err = issuance.Restore(rec)
	if err != nil {
		return version, err
	}
	*is = *next
	return version, nil
}

// LookupRefreshGrant returns the current grant associated with dataset and whether it exists.
func (s Service) LookupRefreshGrant(ctx context.Context, dataset credential.DatasetID) (storage.Grant, bool, error) {
	return s.Repository.LookupGrant(ctx, dataset)
}

// DeleteRefreshGrant deletes only the grant version this refresh issuance read.
func (s Service) DeleteRefreshGrant(ctx context.Context, is *issuance.Issuance) error {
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
	return keycleanup.DeleteRetired(context.WithoutCancel(ctx), s.Repository, s.Keys)
}
