// Package issuance holds the Issuance aggregate: one Credential Request to a Credential
// Issuer (OpenID4VCI §8), through deferral, to the batch the wallet stores or its failure.
package issuance

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
)

// Expected refusals match these sentinels with errors.Is.
var (
	ErrMalformed  = errors.New("issuance: malformed input")
	ErrTransition = errors.New("issuance: not allowed in the current state")
	ErrTooEarly   = errors.New("issuance: deferred credential requested before the interval passed")
	ErrBoundKey   = errors.New("issuance: credentials share a bound key")
	ErrBatch      = errors.New("issuance: batch repeats a credential or differs in Format, Types or Issuer")
)

// ID identifies one Issuance; the batch Dataset is derived from it when no
// credential_identifier names the Dataset.
type ID string

// State is where an Issuance is in its lifecycle; the zero value is no state.
type State int

const (
	StateStarted State = iota + 1
	StateDeferred
	StateCompleted
	StateFailed
)

// Issuance is one Credential Request and its outcome; only Begin and Restore build one.
type Issuance struct {
	admission            *Admitted
	refresh              *RefreshContext
	id                   ID
	state                State
	credentialIssuer     string
	policy               credential.Policy
	policyDigest         string
	types                []string
	boundKeys            []key.Ref
	notBefore            time.Time
	credentialIdentifier string
	issued               []IssuedCredential
}

// Completed reports an Issuance whose batch is stored.
type Completed struct {
	ID            ID
	Dataset       credential.DatasetID
	CredentialIDs []credential.ID
}

// Failed reports an Issuance ended with a failure. ByUser identifies a holder refusal.
type Failed struct {
	ID     ID
	Reason error
	ByUser bool
}

// BeginAdmitted begins an Issuance as Begin does, bound to its admission.
// The binding is fixed: Record and Restore carry it unchanged.
func BeginAdmitted(id ID, credentialIssuer string, types []string, p credential.Policy, admitted Admitted) (*Issuance, error) {
	if err := admitted.Validate(); err != nil {
		return nil, err
	}
	i, err := Begin(id, credentialIssuer, types, p)
	if err != nil {
		return nil, err
	}
	i.admission = &admitted
	return i, nil
}

// Begin begins an Issuance from credentialIssuer whose Credentials are accepted under p
// and expected to carry types; all three stay fixed (I1).
func Begin(id ID, credentialIssuer string, types []string, p credential.Policy) (*Issuance, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	digest, err := p.Digest()
	if err != nil {
		return nil, err
	}
	// NUL is refused so the Dataset derivation (I7) stays injective.
	switch {
	case id == "" || strings.ContainsRune(string(id), 0):
		return nil, fmt.Errorf("issuance: issuance ID %q", id)
	case credentialIssuer == "" || strings.ContainsRune(credentialIssuer, 0):
		return nil, fmt.Errorf("%w: Credential Issuer %q", ErrMalformed, credentialIssuer)
	}
	return &Issuance{
		id:               id,
		state:            StateStarted,
		credentialIssuer: credentialIssuer,
		policy:           p.Clone(),
		policyDigest:     digest,
		types:            slices.Clone(types),
	}, nil
}

func (i *Issuance) require(op string, states ...State) error {
	if !slices.Contains(states, i.state) {
		return fmt.Errorf("%w: %s in state %s", ErrTransition, op, i.state)
	}
	return nil
}

// CheckCanBindKeys reports whether initial holder keys can still be bound.
func (i *Issuance) CheckCanBindKeys() error {
	if err := i.require("BindKeys", StateStarted); err != nil {
		return err
	}
	if len(i.boundKeys) > 0 || len(i.issued) > 0 {
		return fmt.Errorf("%w: BindKeys after keys were bound or a batch was added", ErrTransition)
	}
	return nil
}

// BindKeys binds the keys the batch's Credentials must be bound to, once and before Add.
func (i *Issuance) BindKeys(keys []key.Ref) error {
	if err := i.CheckCanBindKeys(); err != nil {
		return err
	}
	if len(keys) == 0 {
		return fmt.Errorf("issuance: no keys to bind")
	}
	seen := make(map[string]bool, len(keys))
	for _, k := range keys {
		if k.ID == "" || seen[k.ID] {
			return fmt.Errorf("issuance: key ID %q is empty or repeated", k.ID)
		}
		if _, err := k.Public.Thumbprint(); err != nil {
			return fmt.Errorf("issuance: key %q: %w", k.ID, err)
		}
		seen[k.ID] = true
	}
	i.boundKeys = cloneRefs(keys)
	return nil
}

// Add adds batch, the Credentials of one Credential Response for credentialIdentifier
// ("" when absent), refusing a batch that breaks I2, I3 or I7; it is allowed once.
func (i *Issuance) Add(credentialIdentifier string, batch []credential.Credential) error {
	if err := i.require("Add", StateStarted); err != nil {
		return err
	}
	if len(i.issued) > 0 {
		return fmt.Errorf("%w: a batch is already added", ErrTransition)
	}
	if len(batch) == 0 {
		return fmt.Errorf("issuance: empty batch")
	}
	issued := make([]IssuedCredential, len(batch))
	for n, c := range batch {
		issued[n] = IssuedCredential{ID: c.ID(), BoundKey: c.BoundKey(), PolicyDigest: c.PolicyDigest()}
	}
	if err := checkIssuedFits(i.policyDigest, i.boundKeys, issued); err != nil {
		if errors.Is(err, ErrBoundKey) || errors.Is(err, ErrBatch) {
			return fmt.Errorf("%w: %w", credential.ErrRefused, err)
		}
		return err
	}
	if err := checkDatasetShared(i.Dataset(credentialIdentifier), batch); err != nil {
		if errors.Is(err, ErrBatch) {
			return fmt.Errorf("%w: %w", credential.ErrRefused, err)
		}
		return err
	}
	i.credentialIdentifier, i.issued = credentialIdentifier, issued
	return nil
}

// checkIssuedFits checks that each issued Credential has its own non-empty ID, the Policy
// digest (I3), and a bound key no other uses, or none when no key was bound (I2).
func checkIssuedFits(digest string, bound []key.Ref, issued []IssuedCredential) error {
	ids := make(map[credential.ID]bool, len(issued))
	keys := make(map[string]bool, len(issued))
	for _, c := range issued {
		switch {
		case c.ID == "":
			return fmt.Errorf("issuance: empty credential ID")
		case ids[c.ID]:
			return fmt.Errorf("%w: credential ID %q repeated", ErrBatch, c.ID)
		case c.PolicyDigest != digest:
			return fmt.Errorf("issuance: credential %s accepted under another policy", c.ID)
		case len(bound) == 0 && c.BoundKey == "":
			// Not key-bound, as no key was bound.
		case c.BoundKey == "":
			return fmt.Errorf("issuance: credential %s is not key-bound", c.ID)
		case !slices.ContainsFunc(bound, func(r key.Ref) bool { return r.ID == c.BoundKey }):
			return fmt.Errorf("issuance: credential %s is bound to %q, which this issuance did not bind", c.ID, c.BoundKey)
		case keys[c.BoundKey]:
			return fmt.Errorf("%w: key %q binds two credentials", ErrBoundKey, c.BoundKey)
		}
		ids[c.ID], keys[c.BoundKey] = true, true
	}
	return nil
}

// checkDatasetShared checks that every Credential of batch is in dataset and shares the
// first one's Format, Types and Issuer (I7; OpenID4VCI §3.3.2).
func checkDatasetShared(dataset credential.DatasetID, batch []credential.Credential) error {
	first, firstIssuer := batch[0].ParsedCredential(), batch[0].Verification().Issuer
	for _, c := range batch {
		r, issuer := c.ParsedCredential(), c.Verification().Issuer
		switch {
		case c.Dataset() != dataset:
			return fmt.Errorf("issuance: credential %s is in Dataset %q, not %q", c.ID(), c.Dataset(), dataset)
		case r.Format != first.Format:
			return fmt.Errorf("%w: formats %q and %q", ErrBatch, first.Format, r.Format)
		case !equalSets(r.Types, first.Types):
			return fmt.Errorf("%w: types %q and %q", ErrBatch, first.Types, r.Types)
		case issuer.Kind != firstIssuer.Kind || issuer.Value != firstIssuer.Value:
			return fmt.Errorf("%w: issuers %q and %q", ErrBatch, firstIssuer.Value, issuer.Value)
		}
	}
	return nil
}

func equalSets(a, b []string) bool {
	return slices.Equal(slices.Compact(slices.Sorted(slices.Values(a))), slices.Compact(slices.Sorted(slices.Values(b))))
}

// Defer defers the Issuance until now plus interval, after a Credential Response carrying
// a transaction_id (OpenID4VCI §8.3).
func (i *Issuance) Defer(now time.Time, interval time.Duration) error {
	if err := i.require("Defer", StateStarted); err != nil {
		return err
	}
	if len(i.issued) > 0 {
		return fmt.Errorf("%w: Defer after a batch was added", ErrTransition)
	}
	if interval <= 0 {
		return fmt.Errorf("issuance: interval %v is not positive", interval)
	}
	i.state, i.notBefore = StateDeferred, now.Add(interval)
	return nil
}

// Resume resumes a Deferred Issuance to send the Deferred Credential Request; before
// NextAttemptAt it refuses with ErrTooEarly (I4).
func (i *Issuance) Resume(now time.Time) error {
	if err := i.require("Resume", StateDeferred); err != nil {
		return err
	}
	if now.Before(i.notBefore) {
		return fmt.Errorf("%w: %s is before %s", ErrTooEarly, now.Format(time.RFC3339), i.notBefore.Format(time.RFC3339))
	}
	i.state, i.notBefore = StateStarted, time.Time{}
	return nil
}

// NextAttemptAt returns when a Deferred Issuance may Resume; ok is false in any other state.
func (i *Issuance) NextAttemptAt() (at time.Time, ok bool) {
	return i.notBefore, i.state == StateDeferred
}

// Complete marks a started Issuance with an added batch as completed and returns
// the bound keys unused by that batch (I9). The caller verifies storage before
// making this transition.
func (i *Issuance) Complete() (Completed, []key.Ref, error) {
	if err := i.require("Complete", StateStarted); err != nil {
		return Completed{}, nil, err
	}
	if len(i.issued) == 0 {
		return Completed{}, nil, fmt.Errorf("%w: Complete with no batch added", ErrTransition)
	}
	unused := slices.DeleteFunc(cloneRefs(i.boundKeys), func(r key.Ref) bool {
		return slices.ContainsFunc(i.issued, func(c IssuedCredential) bool { return c.BoundKey == r.ID })
	})
	ids := make([]credential.ID, len(i.issued))
	for n, c := range i.issued {
		ids[n] = c.ID
	}
	i.state = StateCompleted
	return Completed{ID: i.id, Dataset: i.Dataset(i.credentialIdentifier), CredentialIDs: ids}, unused, nil
}

// Fail fails an unstored Issuance without user refusal and returns its bound keys.
// The caller deletes them only after proving no stored Credential uses them.
func (i *Issuance) Fail(reason error) (Failed, []key.Ref, error) {
	return i.fail("Fail", reason, false)
}

// FailByUser fails an unstored Issuance after user refusal and returns its bound keys.
// The caller deletes them only after proving no stored Credential uses them.
func (i *Issuance) FailByUser(reason error) (Failed, []key.Ref, error) {
	return i.fail("FailByUser", reason, true)
}

func (i *Issuance) fail(op string, reason error, byUser bool) (Failed, []key.Ref, error) {
	if err := i.require(op, StateStarted, StateDeferred); err != nil {
		return Failed{}, nil, err
	}
	if reason == nil {
		return Failed{}, nil, fmt.Errorf("issuance: %s without a reason", op)
	}
	i.state, i.notBefore, i.credentialIdentifier, i.issued = StateFailed, time.Time{}, "", nil
	return Failed{ID: i.id, Reason: reason, ByUser: byUser}, cloneRefs(i.boundKeys), nil
}

// Dataset returns the refresh Dataset, or derives it from the issuer and credentialIdentifier or issuance ID (I7).
func (i *Issuance) Dataset(credentialIdentifier string) credential.DatasetID {
	if i.refresh != nil {
		return i.refresh.Dataset
	}
	return i.OriginDataset(credentialIdentifier)
}

// OriginDataset derives the Dataset from the issuer and identifier or the issuance ID.
func (i *Issuance) OriginDataset(credentialIdentifier string) credential.DatasetID {
	if i.state == 0 {
		return "" // credential.Accept refuses an empty Dataset
	}
	var sum [sha256.Size]byte
	if credentialIdentifier != "" {
		sum = sha256.Sum256([]byte(i.credentialIssuer + "\x00" + credentialIdentifier))
	} else {
		sum = sha256.Sum256([]byte("batch" + string(i.id)))
	}
	return credential.DatasetID(base64.RawURLEncoding.EncodeToString(sum[:]))
}

// AdoptRefreshGrantVersion applies an acknowledged grant version to this refresh.
// The caller supplies the version confirmed by the repository.
func (i *Issuance) AdoptRefreshGrantVersion(grantID string, expected, committed uint64) error {
	if i.refresh == nil || i.refresh.GrantID != grantID || i.refresh.Version != expected {
		return fmt.Errorf("%w: refresh grant differs from its original expectation", ErrMalformed)
	}
	if committed <= expected {
		return fmt.Errorf("%w: acknowledged refresh grant version %d must exceed %d", ErrMalformed, committed, expected)
	}
	refresh := *i.refresh
	refresh.Version = committed
	i.refresh = &refresh
	return nil
}

// Admission returns the admission the Issuance began under, if any.
func (i *Issuance) Admission() (Admitted, bool) {
	if i == nil || i.admission == nil {
		return Admitted{}, false
	}
	return *i.admission, true
}

// ID returns the Issuance ID.
func (i *Issuance) ID() ID { return i.id }

// State returns the current state.
func (i *Issuance) State() State { return i.state }

// CredentialIssuer returns the Credential Issuer Identifier the Issuance began with.
func (i *Issuance) CredentialIssuer() string { return i.credentialIssuer }

// Policy returns the Policy every Credential of the batch must be accepted under.
func (i *Issuance) Policy() credential.Policy { return i.policy.Clone() }

// Types returns the expected Types the Issuance began with.
func (i *Issuance) Types() []string { return slices.Clone(i.types) }

// BoundKeys returns the keys BindKeys bound.
func (i *Issuance) BoundKeys() []key.Ref { return cloneRefs(i.boundKeys) }

func cloneRefs(refs []key.Ref) []key.Ref { return slices.Clone(refs) }
