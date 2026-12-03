package credential

import (
	"fmt"
	"net/url"
	"slices"
	"time"
)

// StatusMechanism identifies the status resolver for a reference.
type StatusMechanism string

const (
	StatusMechanismTokenStatusList     StatusMechanism = "token-status-list"
	StatusMechanismBitstringStatusList StatusMechanism = "bitstring-status-list"
)

// StatusReference identifies a credential status entry within a list shared by many credentials.
type StatusReference struct {
	Mechanism StatusMechanism
	URI       string
	Index     int
	Purpose   string          // meaning of the entry as declared by its mechanism
	Size      int             // bits per entry
	Messages  []StatusMessage // ordered by Value; nil when the entry has no mapping
}

// Validate checks the reference fields shared by status mechanisms.
func (r StatusReference) Validate() error {
	if r.Mechanism == "" {
		return fmt.Errorf("credential: status mechanism is required")
	}
	u, err := url.Parse(r.URI)
	if err != nil {
		return fmt.Errorf("credential: status URI: %w", err)
	}
	if !u.IsAbs() || (u.Scheme == "https" || u.Scheme == "http") && u.Host == "" {
		return fmt.Errorf("credential: status URI must be absolute")
	}
	if r.Index < 0 {
		return fmt.Errorf("credential: status index must be nonnegative")
	}

	return nil
}

// StatusMessage associates an encoded status value with its entry message.
type StatusMessage struct {
	Value   int
	Message string
}

// Equal reports whether references carry the same location, purpose, size and messages.
func (r StatusReference) Equal(other StatusReference) bool {
	return r.Mechanism == other.Mechanism && r.URI == other.URI && r.Index == other.Index && r.Purpose == other.Purpose && r.Size == other.Size && slices.Equal(r.Messages, other.Messages)
}

// Meaning is a status value's meaning or a refused list; the zero value is MeaningUnknown.
type Meaning int

const (
	MeaningUnknown Meaning = iota
	MeaningValid
	MeaningRevoked
	MeaningSuspended
	MeaningRefresh
	MeaningMessage
	MeaningApplicationSpecific
	MeaningListRefused
)

// StatusCheck reports a status reading or a retrieved list's refusal.
type StatusCheck struct {
	Reference    StatusReference
	Value        int
	Meaning      Meaning
	Final        bool   // a final reading cannot be superseded
	Message      string // explanation supplied by the resolver
	ValidUntil   time.Time
	RecheckAfter time.Time
	CheckedAt    time.Time
}

func (c StatusCheck) isBlocking() bool {
	return c.Meaning == MeaningRevoked || c.Meaning == MeaningSuspended
}

// isFresh reports whether c still counts as a check at now (TSL §8.3: exp).
func (c StatusCheck) isFresh(now time.Time) bool {
	return c.ValidUntil.IsZero() || !c.ValidUntil.Before(now)
}

// canReplace reports whether c may replace current (C4).
func (c StatusCheck) canReplace(current StatusCheck) bool {
	return !current.Final && !c.CheckedAt.Before(current.CheckedAt)
}
