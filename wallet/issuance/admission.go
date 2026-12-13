package issuance

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
)

// AdmissionRef names one admission in one Repository namespace. Holding it
// grants nothing: the Repository decides in each transaction what it permits.
type AdmissionRef struct {
	Namespace string
	ID        string
}

// IsZero reports whether r names no admission, as a grant-free import does.
func (r AdmissionRef) IsZero() bool { return r == AdmissionRef{} }

// Validate checks the exact spelling of both fields without normalizing them.
func (r AdmissionRef) Validate() error {
	if err := ValidateNamespace(r.Namespace); err != nil {
		return err
	}
	if _, err := AdmissionSequence(r.ID); err != nil {
		return err
	}
	return nil
}

// ValidateNamespace accepts the bbolt store namespace form: 16 bytes as exactly
// 32 lowercase hexadecimal characters.
func ValidateNamespace(namespace string) error {
	if len(namespace) != 32 {
		return fmt.Errorf("%w: namespace has %d bytes, want 32 lowercase hex", credential.ErrMalformed, len(namespace))
	}
	for i := range len(namespace) {
		if c := namespace[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("%w: namespace is not lowercase hex", credential.ErrMalformed)
		}
	}
	return nil
}

// AdmissionSequence returns n from the canonical admission ID "a/n", n >= 1.
func AdmissionSequence(id string) (uint64, error) {
	digits, ok := strings.CutPrefix(id, "a/")
	if !ok || digits == "" || digits[0] == '0' {
		return 0, fmt.Errorf("%w: admission ID %q", credential.ErrMalformed, id)
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != digits {
		return 0, fmt.Errorf("%w: admission ID %q", credential.ErrMalformed, id)
	}
	return n, nil
}

// AdmissionID is the canonical admission ID for sequence n.
func AdmissionID(n uint64) string { return "a/" + strconv.FormatUint(n, 10) }

// Admitted binds an Issuance to its admission and the deadline the
// Repository fixed when it created the admission. The deadline tells the
// caller when normal effects end; only the Repository decides whether they
// may proceed.
type Admitted struct {
	Ref      AdmissionRef
	Deadline time.Time
}

// Validate checks the ref and that the deadline is a UTC instant.
func (a Admitted) Validate() error {
	if err := a.Ref.Validate(); err != nil {
		return err
	}
	if a.Deadline.IsZero() || a.Deadline.Location() != time.UTC || !a.Deadline.Equal(a.Deadline.Round(0)) {
		return fmt.Errorf("%w: admission deadline must be a UTC instant", credential.ErrMalformed)
	}
	return nil
}
