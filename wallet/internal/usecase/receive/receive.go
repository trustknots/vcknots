// Package receive adds individual credentials to the Wallet.
package receive

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/storage"
)

// Service verifies and stores individual credentials under the Wallet policy.
type Service struct {
	Add    func(context.Context, []credential.Record, storage.GrantWrite, issuance.ID) (uint64, error)
	Policy credential.Policy
	Now    func() time.Time
	Verify func(context.Context, []byte, string, credential.Expectation, credential.Policy, credential.VerificationTime) (credential.Credential, error)
}

// Import adds an independent credential using its content ID as the Dataset.
func (s Service) Import(ctx context.Context, raw []byte, format string, keys []key.Ref) (credential.StorageEvent, error) {
	return s.Receive(ctx, raw, format, credential.Expectation{
		Dataset: credential.DatasetID(credential.IDFromRaw(raw)), BoundKeys: keys,
	})
}

// Receive verifies an independent credential and stores its record atomically.
func (s Service) Receive(ctx context.Context, raw []byte, format string, e credential.Expectation) (credential.StorageEvent, error) {
	tm := credential.VerificationTime{Now: s.Now(), ClockSkew: s.Policy.ClockSkew}
	accepted, err := s.Verify(ctx, raw, format, e, s.Policy, tm)
	if err != nil {
		return credential.StorageEvent{}, err
	}
	if _, err := s.Add(ctx, []credential.Record{accepted.Record()}, storage.GrantWrite{}, ""); err != nil {
		if errors.Is(err, issuance.ErrBoundKey) {
			err = fmt.Errorf("%w: %w", credential.ErrRefused, err)
		}
		return credential.StorageEvent{}, fmt.Errorf("store credential %s: %w", accepted.ID(), err)
	}
	return credential.StorageEvent{ID: accepted.ID(), Dataset: accepted.Dataset()}, nil
}
