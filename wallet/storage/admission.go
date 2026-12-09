package storage

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
)

// These values are the candidate admission contract. No Repository method or
// adapter uses them yet.

var (
	// ErrAdmissionClosed refuses a well-formed admission this namespace does not
	// hold, a foreign namespace, or a creation request whose window has closed.
	ErrAdmissionClosed = errors.New("wallet: admission closed")
	// ErrStaleWriter refuses a write whose captured writer generation is not current.
	ErrStaleWriter = errors.New("wallet: stale writer generation")
)

const (
	// DefaultAdmissionLifetime applies when AdmissionPolicy.Lifetime is zero.
	DefaultAdmissionLifetime = 30 * 24 * time.Hour
	// MaxAdmissionLifetime is the longest configurable lifetime.
	MaxAdmissionLifetime = 365 * 24 * time.Hour
)

// AdmissionPolicy sets the lifetime of future admissions; zero selects the default.
// A change never alters an admission or creation request already accepted.
type AdmissionPolicy struct {
	Lifetime time.Duration
}

// AdmissionKind says whether an admission reserves a new grant or captures a live one.
type AdmissionKind uint8

const (
	AdmissionInitial AdmissionKind = iota + 1
	AdmissionRefresh
)

// AdmissionStatus is the persisted state of an admission. Expired is a
// committed result, not a refusal.
type AdmissionStatus uint8

const (
	AdmissionActive AdmissionStatus = iota + 1
	AdmissionExpired
)

// CreationRequest is the host's immutable creation request. The host persists
// it before the first allocation and retries it unchanged. RetryID keys it;
// its other fields must match on every retry.
type CreationRequest struct {
	Namespace string
	RetryID   string
	// NotAfter bounds when an unseen request may first be accepted. It is not a deadline.
	NotAfter time.Time
	Kind     AdmissionKind
	Dataset  credential.DatasetID
}

// ValidateCreationRequest checks the request's shape before stored state is read.
func ValidateCreationRequest(request CreationRequest) error {
	if err := issuance.ValidateNamespace(request.Namespace); err != nil {
		return err
	}
	if err := ValidateRetryID(request.RetryID); err != nil {
		return err
	}
	if request.NotAfter.IsZero() || !RepresentableTime(request.NotAfter) {
		return fmt.Errorf("%w: creation NotAfter", credential.ErrMalformed)
	}
	switch request.Kind {
	case AdmissionInitial:
		if request.Dataset != "" {
			return fmt.Errorf("%w: initial creation names a Dataset", credential.ErrMalformed)
		}
	case AdmissionRefresh:
		if err := ValidateID(string(request.Dataset)); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: creation kind %d", credential.ErrMalformed, request.Kind)
	}
	return nil
}

// SameCreation reports whether two requests are the same immutable request.
func SameCreation(a, b CreationRequest) bool {
	return a.Namespace == b.Namespace && a.RetryID == b.RetryID && a.NotAfter.Equal(b.NotAfter) && a.Kind == b.Kind && a.Dataset == b.Dataset
}

// ValidateRetryID accepts the host's RetryID form: 32 bytes as unpadded
// base64url, 43 characters, with no other spelling of the same bytes.
func ValidateRetryID(id string) error {
	decoded, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != id {
		return fmt.Errorf("%w: RetryID requires 32 bytes as unpadded base64url", credential.ErrMalformed)
	}
	return nil
}

// RepresentableTime reports whether t survives an RFC 3339 round trip.
func RepresentableTime(t time.Time) bool {
	year := t.UTC().Year()
	return year >= 1 && year <= 9999
}

// Admission holds the facts fixed by the first successful creation.
type Admission struct {
	Ref      issuance.AdmissionRef
	Origin   time.Time
	Deadline time.Time
	Kind     AdmissionKind
	// GrantID is the reserved grant for initial, the captured live grant for refresh.
	GrantID string
	// GrantVersion is zero for initial and the captured version for refresh.
	GrantVersion uint64
	// GrantDatasets is the refresh grant's complete sorted membership at capture.
	GrantDatasets []credential.DatasetID
	// Dataset is the refresh admission's selected member.
	Dataset credential.DatasetID
	// Generation is the writer generation that created the admission.
	Generation uint64
}

// AdmissionResult is an admission and its status after the transaction.
type AdmissionResult struct {
	Admission Admission
	Status    AdmissionStatus
}

// AddReceipt is one child's committed Add under its admission. Request is the
// digest of the immutable request: parent, child, ordered records without the
// versions the store assigns, and the grant write. The other fields are the
// committed result. Only a committed write records it.
type AddReceipt struct {
	Request     [sha256.Size]byte
	Issuance    issuance.ID
	Dataset     credential.DatasetID
	Credentials []credential.ID // in request order
	// GrantID is the grant the write associated, empty when it stored records only.
	GrantID string
	// GrantVersion is the version Add returned, zero without an association.
	GrantVersion uint64
}

// RefreshReceipt is a refresh admission's one committed grant update: the
// digest of the exact GrantUpdate and the version it assigned.
type RefreshReceipt struct {
	Request [sha256.Size]byte
	Version uint64
}
