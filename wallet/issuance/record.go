package issuance

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/key"
)

// RecordSchema is the Record.Schema this package writes and restores.
const RecordSchema = "1.0.0"

// Record is the stored form of an Issuance; Restore is the only way back.
type Record struct {
	// Admission is the admission the Issuance began under; absent on the
	// legacy path and on records written before admissions.
	Admission *Admitted `json:",omitempty"`
	// Refresh is a persistence representation that hosts must not interpret.
	Refresh              *RefreshContext `json:",omitempty"`
	Schema               string          `json:"version"`
	ID                   ID
	State                State
	CredentialIssuer     string
	Policy               credential.Policy
	Types                []string
	BoundKeys            []key.Ref
	NotBefore            time.Time          // set in Deferred only
	CredentialIdentifier string             // of the added batch; "" when absent or no batch is added
	Issued               []IssuedCredential // the added batch
}

// RefreshContext stores the selected Dataset and its known grant version.
type RefreshContext struct {
	GrantID         string
	ConfigurationID string
	Format          string `json:",omitempty"` // Empty on checkpoints written before the format was pinned.
	Dataset         credential.DatasetID
	Version         uint64
}

// IssuedCredential is one Credential of the added batch.
type IssuedCredential struct {
	ID           credential.ID
	BoundKey     string // key.Ref ID; "" when not key-bound
	PolicyDigest string
}

// Record returns the stored form of i.
func (i *Issuance) Record() Record {
	var admission *Admitted
	if i.admission != nil {
		copied := *i.admission
		admission = &copied
	}
	return Record{
		Admission:            admission,
		Refresh:              i.refreshContext(),
		Schema:               RecordSchema,
		ID:                   i.id,
		State:                i.state,
		CredentialIssuer:     i.credentialIssuer,
		Policy:               i.policy.Clone(),
		Types:                slices.Clone(i.types),
		BoundKeys:            cloneRefs(i.boundKeys),
		NotBefore:            i.notBefore,
		CredentialIdentifier: i.credentialIdentifier,
		Issued:               slices.Clone(i.issued),
	}
}

// Restore rebuilds the Issuance rec stores through the checks Begin, BindKeys and Add
// apply, refusing a state no transition leaves (I1 to I5).
func Restore(rec Record) (*Issuance, error) {
	if rec.Schema != RecordSchema {
		return nil, fmt.Errorf("%w: %q", credential.ErrSchema, rec.Schema)
	}
	i, err := Begin(rec.ID, rec.CredentialIssuer, rec.Types, rec.Policy)
	if err != nil {
		if errors.Is(err, errconfig.ErrConfig) {
			// The stored policy is malformed input, not this call's configuration.
			return nil, fmt.Errorf("%w: stored policy: %v", ErrMalformed, err) //nolint:errorlint // A stored policy failure is malformed input and must not expose ErrConfig.
		}
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if len(rec.BoundKeys) > 0 {
		if err := i.BindKeys(rec.BoundKeys); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
	}
	if err := checkIssuedFits(i.policyDigest, i.boundKeys, rec.Issued); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := checkFieldsFitState(rec); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if rec.Refresh != nil {
		if rec.Refresh.Dataset == "" || rec.Refresh.GrantID == "" || rec.Refresh.Version == 0 {
			return nil, fmt.Errorf("%w: incomplete refresh context", ErrMalformed)
		}
		refresh := *rec.Refresh
		i.refresh = &refresh
	}
	if rec.Admission != nil {
		if err := rec.Admission.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		admitted := *rec.Admission
		i.admission = &admitted
	}
	i.state, i.notBefore = rec.State, rec.NotBefore
	i.credentialIdentifier, i.issued = rec.CredentialIdentifier, slices.Clone(rec.Issued)
	return i, nil
}

// checkFieldsFitState checks that NotBefore, the batch and its credential_identifier fit
// the State (I4, I5).
func checkFieldsFitState(rec Record) error {
	added := len(rec.Issued) > 0
	switch {
	case !isKnown(rec.State):
		return fmt.Errorf("%w: unknown state %d", ErrMalformed, rec.State)
	case (rec.State == StateDeferred) == rec.NotBefore.IsZero():
		return fmt.Errorf("%w: NotBefore %v in state %s", ErrMalformed, rec.NotBefore, rec.State)
	case rec.State == StateCompleted && !added:
		return fmt.Errorf("%w: Completed with no batch", ErrMalformed)
	case (rec.State == StateDeferred || rec.State == StateFailed) && added:
		return fmt.Errorf("%w: batch in state %s", ErrMalformed, rec.State)
	case rec.CredentialIdentifier != "" && !added:
		return fmt.Errorf("%w: credential_identifier with no batch", ErrMalformed)
	}
	return nil
}

// stateNames are the stored names, so a Record decodes the same after constants are reordered.
var stateNames = map[State]string{
	StateStarted: "started", StateDeferred: "deferred", StateCompleted: "completed", StateFailed: "failed",
}

func isKnown(s State) bool {
	_, ok := stateNames[s]
	return ok
}

// String returns the stored name of s, or State(n) when s is unknown.
func (s State) String() string {
	if name, ok := stateNames[s]; ok {
		return name
	}
	return fmt.Sprintf("State(%d)", int(s))
}

// MarshalText encodes s as its stored name and refuses an unknown State.
func (s State) MarshalText() ([]byte, error) {
	if !isKnown(s) {
		return nil, fmt.Errorf("issuance: unknown state %d", int(s))
	}
	return []byte(stateNames[s]), nil
}

// UnmarshalText decodes a stored name and refuses any other.
func (s *State) UnmarshalText(b []byte) error {
	for state, name := range stateNames {
		if name == string(b) {
			*s = state
			return nil
		}
	}
	return fmt.Errorf("%w: unknown state %q", ErrMalformed, b)
}

func (i *Issuance) refreshContext() *RefreshContext {
	if i.refresh == nil {
		return nil
	}
	r := *i.refresh
	return &r
}
