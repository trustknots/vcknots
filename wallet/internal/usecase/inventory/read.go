// Package inventory reads stored credentials through the configured ports.
package inventory

import (
	"context"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// Reader provides the stored credential records needed by the inventory.
type Reader interface {
	Get(context.Context, credential.ID) (credential.Record, error)
	List(context.Context) ([]credential.Record, error)
}

// Service supplies the ports for reading stored credentials.
type Service struct {
	Repository Reader
	Format     func(string) (format.Format, error)
}

// Get restores one stored credential by identifier.
func (s Service) Get(ctx context.Context, id credential.ID) (credential.Credential, error) {
	record, err := s.Repository.Get(ctx, id)
	if err != nil {
		return credential.Credential{}, fmt.Errorf("get credential %s: %w", id, err)
	}
	return s.Restore(ctx, record)
}

// List restores all stored credentials in repository order.
func (s Service) List(ctx context.Context) ([]credential.Credential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	records, err := s.Repository.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list credentials: %w", err)
	}
	credentials := make([]credential.Credential, 0, len(records))
	for _, record := range records {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		stored, err := s.Restore(ctx, record)
		if err != nil {
			return nil, err
		}
		credentials = append(credentials, stored)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return credentials, nil
}

// RegistryEntries projects stored credentials into locale-filtered Dataset entries.
func (s Service) RegistryEntries(ctx context.Context, locales []string) ([]presentation.RegistryEntry, error) {
	stored, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	return presentation.RegistryEntries(stored, locales), nil
}

// Restore parses the stored bytes and reconciles them with the record.
func (s Service) Restore(ctx context.Context, record credential.Record) (credential.Credential, error) {
	f, err := s.Format(record.Format)
	if err != nil {
		return credential.Credential{}, err
	}
	return RestoreWithFormat(ctx, record, f)
}

// RestoreWithFormat reconciles a stored record with its parsed credential.
func RestoreWithFormat(ctx context.Context, record credential.Record, f format.Format) (credential.Credential, error) {
	r, err := f.Parse(ctx, record.Raw)
	if err != nil {
		return credential.Credential{}, fmt.Errorf("parse stored credential: %w", err)
	}
	return credential.Restore(record, r)
}
