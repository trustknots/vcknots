package credential

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/key"
)

// Display is one localized rendering of an issuer or a credential.
type Display struct {
	Locale, Name, Description, LogoURI, LogoAltText, BackgroundColor, TextColor string
}

// ClaimDisplay is one localized label for a claim.
type ClaimDisplay struct {
	Path                       ClaimPath
	Locale, Label, Description string
}

// IssuanceSnapshot is what an issuance knew; stored for display and refresh only.
type IssuanceSnapshot struct {
	CredentialIssuer string // VCI Credential Issuer Identifier; "" for imports
	ConfigurationID  string // credential_configuration_id; "" for imports
	Display          []Display
	ClaimDisplay     []ClaimDisplay
}

// Expectation is what the wallet asked for before the credential arrived.
type Expectation struct {
	Issuance  IssuanceSnapshot
	Types     []string // compact, never JSON-LD expanded
	BoundKeys []key.Ref
	Dataset   DatasetID
}

// Credential is one accepted instance of a Credential Dataset; only Accept and Restore build one.
type Credential struct {
	received                   ParsedCredential
	verification               Verification
	statusChecks               []StatusCheck
	dataset                    DatasetID
	boundKey                   string
	holderPublic               *key.PublicKey
	issuance                   IssuanceSnapshot
	lastPresentationPreparedAt time.Time
	policyDigest               string
	version                    uint64
	addedVersion               uint64
}

// Accept returns the Credential r, v and checks prove under p and e at now, or the first clause that refuses it.
// holderKeys contains the DID holder's resolved authentication keys; a DID binding ignores KeyBinding.Public.
func Accept(r ParsedCredential, v Verification, checks []StatusCheck, p Policy, e Expectation, now time.Time, holderKeys ...key.PublicKey) (Credential, error) {
	if err := p.Validate(); err != nil {
		return Credential{}, err
	}
	if err := r.validate(); err != nil {
		return Credential{}, err
	}
	var err error
	if v, e.Issuance, err = normalizeRecorded(v, e.Issuance); err != nil {
		if errors.Is(err, ErrMalformed) {
			return Credential{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
		return Credential{}, err
	}
	if e.Dataset == "" {
		return Credential{}, fmt.Errorf("credential: expectation names no Dataset")
	}
	policyDigest, err := p.Digest()
	if err != nil {
		return Credential{}, err
	}
	if v.RawDigest != r.Digest() {
		return Credential{}, fmt.Errorf("%w: %w", ErrRefused, ErrRawDigest)
	}
	if err := p.CheckFormatAllowed(r.Format); err != nil {
		return Credential{}, err
	}
	if !slices.Contains(p.SigningAlgorithms, v.Algorithm) {
		return Credential{}, fmt.Errorf("%w: %w: %q", ErrRefused, ErrAlgorithm, v.Algorithm)
	}
	ci := e.Issuance.CredentialIssuer
	rule, err := p.RuleFor(ci)
	if err != nil {
		return Credential{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if v.KeyResolution != rule.KeyResolution {
		return Credential{}, fmt.Errorf("%w: %w: got %q, rule for %q names %q", ErrRefused, ErrKeyResolution, v.KeyResolution, ci, rule.KeyResolution)
	}
	if ci != "" {
		if err := rule.validateBinding(v.Issuer, ci); err != nil {
			return Credential{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
	}
	for _, t := range e.Types {
		if !slices.Contains(r.Types, t) {
			return Credential{}, fmt.Errorf("%w: %w: %q", ErrRefused, ErrTypes, t)
		}
	}
	if err := r.Validity.CheckAt(now, p.ClockSkew); err != nil {
		return Credential{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	matched, err := boundKeyRef(r.KeyBinding, e.BoundKeys, holderKeys, p.RequireKeyBinding)
	if err != nil {
		if !errors.Is(err, ErrKeyBinding) {
			return Credential{}, err
		}
		return Credential{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if p.Status.RequireReference && len(r.StatusReferences) == 0 {
		return Credential{}, fmt.Errorf("%w: %w", ErrRefused, ErrNoReference)
	}
	c := Credential{
		received:     r.clone(),
		verification: v,
		dataset:      e.Dataset,
		boundKey:     matched.ID,
		issuance:     e.Issuance,
		policyDigest: policyDigest,
	}
	if r.KeyBinding != nil && r.KeyBinding.Method == KeyBindingMethodDID {
		c.holderPublic, err = NormalizeHolderPublic(&matched.Public)
		if err != nil {
			return Credential{}, fmt.Errorf("%w: %w: holder public: %w", ErrRefused, ErrKeyBinding, err)
		}
	}
	for _, check := range checks {
		if c, err = c.WithStatusCheck(check); err != nil {
			if !errors.Is(err, ErrListRefused) {
				return Credential{}, err
			}
			return Credential{}, fmt.Errorf("%w: %w", ErrRefused, err)
		}
	}
	if err := c.checkStatusUsable(now, p); err != nil {
		return Credential{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return c, nil
}

// boundKeyRef returns the held key matching kb, refusing to drop an existing binding.
func boundKeyRef(kb *KeyBinding, bound []key.Ref, holderKeys []key.PublicKey, required bool) (key.Ref, error) {
	if kb == nil && !required && len(bound) == 0 {
		return key.Ref{}, nil
	}
	if kb == nil {
		return key.Ref{}, fmt.Errorf("%w: credential is not key-bound", ErrKeyBinding)
	}
	publicKeys := []key.PublicKey{kb.Public}
	if kb.Method == KeyBindingMethodDID {
		publicKeys = holderKeys
	}
	var thumbprints []string
	for _, public := range publicKeys {
		thumbprint, err := public.Thumbprint()
		if err != nil {
			return key.Ref{}, fmt.Errorf("%w: %w", ErrKeyBinding, err)
		}
		thumbprints = append(thumbprints, thumbprint)
	}
	matched := -1
	for i, ref := range bound {
		got, err := ref.Public.Thumbprint()
		if err != nil {
			return key.Ref{}, fmt.Errorf("credential: bound key %q: %w", ref.ID, err)
		}
		if matched < 0 && ref.ID != "" && slices.Contains(thumbprints, got) {
			matched = i
		}
	}
	if matched >= 0 {
		return bound[matched], nil
	}
	return key.Ref{}, fmt.Errorf("%w: no held key matches the holder keys", ErrKeyBinding)
}

// WithStatusCheck returns c with check applied: it replaces the check for the same reference
// only when it is not older and the current one is not Final (C4).
func (c Credential) WithStatusCheck(check StatusCheck) (Credential, error) {
	if !isKnown(meaningNames, check.Meaning) {
		return Credential{}, fmt.Errorf("credential: unknown status meaning %d", check.Meaning)
	}
	if !slices.ContainsFunc(c.received.StatusReferences, check.Reference.Equal) {
		return Credential{}, fmt.Errorf("credential: status check for a reference the credential does not carry")
	}
	if check.Meaning == MeaningListRefused {
		return Credential{}, ErrListRefused
	}
	i := slices.IndexFunc(c.statusChecks, func(s StatusCheck) bool { return s.Reference.Equal(check.Reference) })
	status := cloneStatusChecks(c.statusChecks)
	switch {
	case i < 0:
		check.Reference = check.Reference.Clone()
		status = append(status, check)
	case check.canReplace(status[i]):
		check.Reference = check.Reference.Clone()
		status[i] = check
	default:
		return c, nil
	}
	c.statusChecks = status
	return c, nil
}

// CheckUsable checks whether c may be presented at now under p, returning the first refusal (C5).
// Validity precedes status; status refusals prefer Revoked, then Suspended, then Unchecked.
func (c Credential) CheckUsable(now time.Time, p Policy) error {
	if len(c.received.raw) == 0 {
		return fmt.Errorf("credential: zero Credential")
	}
	if err := c.received.Validity.CheckAt(now, p.ClockSkew); err != nil {
		return err
	}
	return c.checkStatusUsable(now, p)
}

func (c Credential) checkStatusUsable(now time.Time, p Policy) error {
	var refusal error
	for _, s := range c.statusChecks {
		if s.isBlocking() {
			if s.Meaning == MeaningRevoked {
				return ErrRevoked
			}
			refusal = ErrSuspended
		}
	}
	if refusal != nil {
		return refusal
	}
	if !p.Status.RefuseUnchecked {
		return nil
	}
	for _, ref := range c.received.StatusReferences {
		if !slices.ContainsFunc(c.statusChecks, func(s StatusCheck) bool { return s.Reference.Equal(ref) && s.isFresh(now) }) {
			return fmt.Errorf("%w: %s#%d", ErrUnchecked, ref.URI, ref.Index)
		}
	}
	return nil
}

// ID returns the content digest of the raw credential (C2).
func (c Credential) ID() ID { return ID(c.received.Digest()) }

// ParsedCredential returns what the Format parsed.
func (c Credential) ParsedCredential() ParsedCredential { return c.received.clone() }

// Verification returns what VerifyProof established.
func (c Credential) Verification() Verification { return c.verification.clone() }

// StatusChecks returns the last recorded check for each observed reference.
func (c Credential) StatusChecks() []StatusCheck { return cloneStatusChecks(c.statusChecks) }

// Dataset returns the Dataset this instance belongs to.
func (c Credential) Dataset() DatasetID { return c.dataset }

// BoundKey returns the key.Ref ID the credential is bound to, or "" when not key-bound.
func (c Credential) BoundKey() string { return c.boundKey }

// HolderPublic returns an independent copy of the admitted DID authentication key.
func (c Credential) HolderPublic() *key.PublicKey {
	// Construction validates this immutable key.
	public, _ := NormalizeHolderPublic(c.holderPublic) //nolint:errcheck // Copying the normalized key repeats the construction checks.
	return public
}

// Issuance returns the issuance snapshot.
func (c Credential) Issuance() IssuanceSnapshot { return c.issuance.clone() }

// LastPresentationPreparedAt returns the last time the wallet recorded token preparation
// for this credential. Zero means no preparation has been recorded.
func (c Credential) LastPresentationPreparedAt() time.Time { return c.lastPresentationPreparedAt }

// PolicyDigest returns the Digest of the Policy that accepted c.
func (c Credential) PolicyDigest() string { return c.policyDigest }

// Version returns the Repository version of the record c was restored from; 0 before the first Add.
func (c Credential) Version() uint64 { return c.version }

// Meta returns ParsedCredential.Meta and Verification.Meta joined per key.
func (c Credential) Meta() map[string][][]string {
	out := make(map[string][][]string, len(c.received.Meta)+len(c.verification.Meta))
	for _, m := range []map[string][][]string{c.received.Meta, c.verification.Meta} {
		for k, sets := range m {
			for _, s := range sets {
				if !slices.ContainsFunc(out[k], func(o []string) bool { return slices.Equal(o, s) }) {
					out[k] = append(out[k], slices.Clone(s))
				}
			}
		}
	}
	return out
}

// Display returns the format metadata display when present, else the issuance display (VCI §12.2.4).
func (c Credential) Display() []Display {
	if len(c.verification.Display) > 0 {
		return slices.Clone(c.verification.Display)
	}
	return slices.Clone(c.issuance.Display)
}

// Pick picks the usable instance to present: one never presented, else the least
// recently presented, ties by lowest ID (R1), among the instances of dataset in cs.
func Pick(cs []Credential, dataset DatasetID, now time.Time, p Policy) (Credential, bool) {
	var best Credential
	found := false
	for _, c := range cs {
		if c.dataset != dataset || c.CheckUsable(now, p) != nil {
			continue
		}
		if !found || c.PrecedesForPresentation(best) {
			best, found = c, true
		}
	}
	return best, found
}

// PrecedesForPresentation reports whether c ranks ahead of other in presentation rotation.
func (c Credential) PrecedesForPresentation(other Credential) bool {
	if !c.lastPresentationPreparedAt.Equal(other.lastPresentationPreparedAt) {
		return c.lastPresentationPreparedAt.Before(other.lastPresentationPreparedAt)
	}
	return c.ID() < other.ID()
}

// RecordSchema is the Record.Schema this package writes and restores.
const RecordSchema = "1.0.0"

// Record is the stored form of a Credential; Restore is the only way back.
type Record struct {
	Schema                     string `json:"schema_version"`
	Version                    uint64 `json:"version"` // set by Repository.Add and Put
	AddedVersion               uint64 // set by Repository.Add and kept by Put
	Raw                        []byte
	Format                     string
	Verification               Verification
	StatusChecks               []StatusCheck `json:"Status"`
	Dataset                    DatasetID
	BoundKey                   string         // key.Ref ID; "" when not key-bound
	HolderPublic               *key.PublicKey // historical DID authentication key; null for other bindings
	Issuance                   IssuanceSnapshot
	LastPresentationPreparedAt time.Time `json:"LastPresented"` // zero = no preparation recorded
	PolicyDigest               string
}

// normalizeRecorded returns copies of the Verification and snapshot a Record stores, with
// path numbers as int, refusing values Record could not encode or Restore would refuse.
func normalizeRecorded(v Verification, s IssuanceSnapshot) (Verification, IssuanceSnapshot, error) {
	if !isKnown(keyIdentityKindNames, v.Issuer.Kind) {
		return Verification{}, IssuanceSnapshot{}, fmt.Errorf("credential: unknown issuer kind %d", v.Issuer.Kind)
	}
	v, s = v.clone(), s.clone()
	// Paths come from a Format or, on Restore, from a JSON decoder that yields float64.
	if err := errors.Join(normalizeClaimDisplay(v.ClaimDisplay), normalizeClaimDisplay(s.ClaimDisplay)); err != nil {
		return Verification{}, IssuanceSnapshot{}, err
	}
	return v, s, nil
}

// Record returns the stored form of c.
func (c Credential) Record() Record {
	return Record{
		Schema:                     RecordSchema,
		Version:                    c.version,
		AddedVersion:               c.addedVersion,
		Raw:                        c.received.Raw(),
		Format:                     c.received.Format,
		Verification:               c.verification.clone(),
		StatusChecks:               cloneStatusChecks(c.statusChecks),
		Dataset:                    c.dataset,
		BoundKey:                   c.boundKey,
		HolderPublic:               c.HolderPublic(),
		Issuance:                   c.issuance.clone(),
		LastPresentationPreparedAt: c.lastPresentationPreparedAt,
		PolicyDigest:               c.policyDigest,
	}
}

// Restore rebuilds the Credential rec stores from r, which Format.Parse derived from rec.Raw (C3, C7).
func Restore(rec Record, r ParsedCredential) (Credential, error) {
	if rec.Schema != RecordSchema {
		return Credential{}, fmt.Errorf("%w: %q", ErrSchema, rec.Schema)
	}
	if err := r.validate(); err != nil {
		return Credential{}, err
	}
	if !bytes.Equal(rec.Raw, r.raw) || r.Format != rec.Format {
		return Credential{}, fmt.Errorf("credential: Received is not parsed from the record's raw")
	}
	if r.Digest() != rec.Verification.RawDigest {
		return Credential{}, ErrRawDigest
	}
	if rec.Dataset == "" {
		return Credential{}, fmt.Errorf("%w: record names no Dataset", ErrMalformed)
	}
	if err := validateHolderBinding(rec, r.KeyBinding); err != nil {
		return Credential{}, err
	}
	holderPublic, err := NormalizeHolderPublic(rec.HolderPublic)
	if err != nil {
		return Credential{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	v, issuance, err := normalizeRecorded(rec.Verification, rec.Issuance)
	if err != nil {
		return Credential{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	c := Credential{
		received:                   r.clone(),
		verification:               v,
		dataset:                    rec.Dataset,
		boundKey:                   rec.BoundKey,
		holderPublic:               holderPublic,
		issuance:                   issuance,
		lastPresentationPreparedAt: rec.LastPresentationPreparedAt,
		policyDigest:               rec.PolicyDigest,
		version:                    rec.Version,
		addedVersion:               rec.AddedVersion,
	}
	for _, s := range rec.StatusChecks {
		var err error
		if c, err = c.WithStatusCheck(s); err != nil {
			return Credential{}, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
	}
	return c, nil
}

// StorageEvent reports a Credential written to the Repository.
type StorageEvent struct {
	ID      ID
	Dataset DatasetID
}

// StatusChangeEvent reports a new Meaning for a stored Credential.
type StatusChangeEvent struct {
	ID       ID
	From, To Meaning
}

// DeletionEvent reports a Credential removed from the Repository.
type DeletionEvent struct {
	ID      ID
	Dataset DatasetID
}
