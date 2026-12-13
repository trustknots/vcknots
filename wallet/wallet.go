// Package wallet receives and stores credentials, coordinates issuance batches,
// and prepares presentations from holder-approved selections. New wires these
// operations to the host's storage, key and verification adapters.
package wallet

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/internal/credentialverification"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/keycleanup"
	"github.com/trustknots/vcknots/wallet/internal/logging"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/internal/usecase/credential/deletion"
	"github.com/trustknots/vcknots/wallet/internal/usecase/credential/inventory"
	"github.com/trustknots/vcknots/wallet/internal/usecase/credential/receive"
	statususecase "github.com/trustknots/vcknots/wallet/internal/usecase/credential/status"
	issuanceusecase "github.com/trustknots/vcknots/wallet/internal/usecase/issuance"
	presentationusecase "github.com/trustknots/vcknots/wallet/internal/usecase/presentation"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/status"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/trust"
)

// Wallet provides credential, issuance and presentation operations through value accessors.
type Wallet struct {
	settings                  walletSettings
	formats                   map[string]registeredFormat
	keyResolvers              map[credential.KeyResolution]trust.KeyResolver
	statusResolvers           map[credential.StatusMechanism]StatusResolver
	transactionDataAlgorithms map[string][]string
}

type walletSettings struct {
	Repository         Repository
	grantMembers       issuanceusecase.GrantMembers
	Keys               key.AllocatingStore
	CredentialPolicy   credential.Policy
	PresentationPolicy presentation.Policy
	Now                func() time.Time
	Logger             *slog.Logger
	NewID              func() string
	StatusRecheck      time.Duration
	AdmissionLifetime  time.Duration
}

// Presentations operates on presentation sessions.
type Presentations struct{ wallet *Wallet }

// Presentations returns the wallet's presentation operations, or their zero value for an unconstructed Wallet.
func (w *Wallet) Presentations() Presentations {
	return Presentations{wallet: w.configuredWallet()}
}

// Credentials operates on stored credentials.
type Credentials struct{ wallet *Wallet }

// Issuances operates on credential issuance batches.
// The caller owns one writer per issuance and persists its Record after every call, including errors.
type Issuances struct{ wallet *Wallet }

// Credentials returns the wallet's credential operations, or their zero value for an unconstructed Wallet.
func (w *Wallet) Credentials() Credentials {
	return Credentials{wallet: w.configuredWallet()}
}

// Issuances returns the wallet's issuance operations, or their zero value for an unconstructed Wallet.
func (w *Wallet) Issuances() Issuances {
	return Issuances{wallet: w.configuredWallet()}
}

// ReconcileKeyCleanup finishes key cleanup this Wallet's Repository already
// recorded: retired keys awaiting deletion, then the keys terminal issuance
// decisions still owe when the Repository can list those decisions, then
// aborted allocations awaiting release. It makes no other decision and needs
// no issuance handle, so a host calls it after a restart or after
// Credentials.Delete and may repeat it. It continues past a failed obligation
// while ctx permits work and returns every error. An obligation whose
// acknowledgement did not commit stays recorded for the next call; an error
// does not tell whether an acknowledgement committed before its reply was
// lost. Recorded work needs Options.Keys; with none recorded it needs nothing.
func (w *Wallet) ReconcileKeyCleanup(ctx context.Context) error {
	if w.configuredWallet() == nil {
		return fmt.Errorf("%w: key cleanup requires a constructed wallet", ErrConfig)
	}
	// Listing terminal decisions is a capability of the Repository, not of the
	// port foreground issuance uses; without it those decisions keep their
	// foreground retry.
	var ends keycleanup.Ends
	if listing, ok := w.settings.Repository.(keycleanup.Ends); ok {
		ends = listing
	}
	return keycleanup.Reconcile(ctx, w.settings.Repository, ends, w.settings.Keys)
}

func (w *Wallet) configuredWallet() *Wallet {
	if w == nil || w.settings.Repository == nil {
		return nil
	}
	return w
}

// New validates both policies and their ports, defaulting the clock and discarding logs when nil.
func New(o Options) (*Wallet, error) {
	if errconfig.IsNilPort(o.Repository) {
		return nil, fmt.Errorf("%w: nil repository", ErrConfig)
	}
	if err := o.CredentialPolicy.Validate(); err != nil {
		return nil, err
	}
	if err := o.PresentationPolicy.Validate(); err != nil {
		return nil, err
	}
	formats := make(map[string]registeredFormat, len(o.Formats))
	transactionDataAlgorithms := map[string][]string{}
	for _, f := range o.Formats {
		if errconfig.IsNilPort(f) {
			return nil, fmt.Errorf("%w: nil format or empty format ID", ErrConfig)
		}
		id := f.ID()
		if id == "" {
			return nil, fmt.Errorf("%w: nil format or empty format ID", ErrConfig)
		}
		if _, ok := formats[id]; ok {
			return nil, fmt.Errorf("%w: duplicate format %q", ErrConfig, id)
		}
		formats[id] = registeredFormat{Format: f, id: id, requiresHolderBinding: format.RequiresHolderBinding(f)}
		if binder, ok := f.(TransactionDataHashAlgorithmsProvider); ok {
			transactionDataAlgorithms[id] = slices.Clone(binder.TransactionDataHashAlgorithms())
		}
	}
	for _, id := range o.CredentialPolicy.Formats {
		if _, ok := formats[id]; !ok {
			return nil, fmt.Errorf("%w: no format for %q", ErrConfig, id)
		}
	}
	keyResolvers := make(map[credential.KeyResolution]trust.KeyResolver, len(o.KeyResolvers))
	for _, r := range o.KeyResolvers {
		if errconfig.IsNilPort(r) {
			return nil, fmt.Errorf("%w: nil key resolver", ErrConfig)
		}
		mechanism := r.KeyResolution()
		if !mechanism.IsKnown() {
			return nil, fmt.Errorf("%w: key resolver names unknown key resolution %q", ErrConfig, mechanism)
		}
		if keyResolvers[mechanism] != nil {
			return nil, fmt.Errorf("%w: duplicate key resolver for %q", ErrConfig, mechanism)
		}
		keyResolvers[mechanism] = r
	}
	for _, rule := range o.CredentialPolicy.Issuers {
		if keyResolvers[rule.KeyResolution] == nil {
			return nil, fmt.Errorf("%w: no key resolver for %q", ErrConfig, rule.KeyResolution)
		}
	}
	statusResolvers := make(map[credential.StatusMechanism]StatusResolver, len(o.Status))
	for _, r := range o.Status {
		if errconfig.IsNilPort(r) {
			return nil, fmt.Errorf("%w: nil status resolver", ErrConfig)
		}
		mechanism := r.Mechanism()
		if mechanism == "" {
			return nil, fmt.Errorf("%w: status resolver names no mechanism", ErrConfig)
		}
		if statusResolvers[mechanism] != nil {
			return nil, fmt.Errorf("%w: duplicate status resolver for %q", ErrConfig, mechanism)
		}
		statusResolvers[mechanism] = r
	}
	if o.CredentialPolicy.Status.RefuseUnchecked && len(o.Status) == 0 {
		return nil, fmt.Errorf("%w: unchecked status refused without a status resolver", ErrConfig)
	}
	if o.Keys != nil && errconfig.IsNilPort(o.Keys) {
		return nil, fmt.Errorf("%w: typed nil key store", ErrConfig)
	}
	if o.Keys == nil && o.CredentialPolicy.RequireKeyBinding {
		return nil, fmt.Errorf("%w: key binding required without a key store", ErrConfig)
	}
	if o.StatusRecheck < 0 {
		return nil, fmt.Errorf("%w: negative status recheck interval", ErrConfig)
	}
	if o.StatusRecheck == 0 {
		o.StatusRecheck = 5 * time.Minute
	}
	if o.AdmissionLifetime < 0 || o.AdmissionLifetime > storage.MaxAdmissionLifetime {
		return nil, fmt.Errorf("%w: admission lifetime outside (0, %v]", ErrConfig, storage.MaxAdmissionLifetime)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	o.Logger = logging.OrDiscard(o.Logger)
	if o.NewID == nil {
		o.NewID = rand.Text
	}
	o.PresentationPolicy.Prefixes = slices.Clone(o.PresentationPolicy.Prefixes)
	var grantMembers issuanceusecase.GrantMembers
	if reader, ok := o.Repository.(interface {
		LookupGrantMembers(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)
	}); ok {
		grantMembers = reader.LookupGrantMembers
	}
	return &Wallet{
		settings: walletSettings{
			Repository: o.Repository, grantMembers: grantMembers, Keys: o.Keys, CredentialPolicy: o.CredentialPolicy.Clone(),
			PresentationPolicy: o.PresentationPolicy, Now: o.Now, Logger: o.Logger, NewID: o.NewID, StatusRecheck: o.StatusRecheck, AdmissionLifetime: o.AdmissionLifetime,
		},
		formats:                   formats,
		keyResolvers:              keyResolvers,
		statusResolvers:           statusResolvers,
		transactionDataAlgorithms: transactionDataAlgorithms,
	}, nil
}

// Options supplies the wallet's ports, policies and clock.
// New registers Formats, KeyResolvers and Status by their identifiers at construction.
type Options struct {
	Repository Repository
	Formats    []Format
	// KeyResolvers supplies public keys for credential issuers, status issuers, and holders.
	KeyResolvers []trust.KeyResolver
	Status       []StatusResolver
	// Keys manages private keys held by this wallet. The Wallet creates every
	// key it owns by allocation, so the store must also be a key.Allocator.
	Keys               key.AllocatingStore
	CredentialPolicy   credential.Policy
	PresentationPolicy presentation.Policy
	Now                func() time.Time
	Logger             *slog.Logger
	// NewID generates unique, unpredictable identifiers for issuances and presentation sessions. Nil uses crypto/rand.Text.
	NewID func() string
	// StatusRecheck is the interval for missing ttl or a recheck time at or before now; zero defaults to five minutes and negatives are refused.
	StatusRecheck time.Duration
	// AdmissionLifetime is the lifetime of admissions this Wallet creates;
	// zero selects 30 days, and the Repository refuses one outside (0, 365 days].
	AdmissionLifetime time.Duration
}

type managedKeyStore struct {
	key.AllocatingStore
	reserve func(context.Context, string) (func(), error)
}

func (w *Wallet) managedKeys() key.AllocatingStore {
	if w.settings.Keys == nil {
		return nil
	}
	return managedKeyStore{AllocatingStore: w.settings.Keys, reserve: w.settings.Repository.ReserveKeyUse}
}

func (s managedKeyStore) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	release, err := s.reserve(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("reserve signing key: %w", err)
	}
	defer release()
	return s.AllocatingStore.Sign(ctx, id, alg, message)
}

// ErrConfig reports configuration that cannot be used.
var ErrConfig = errconfig.ErrConfig

var (
	ErrNotFound    = storage.ErrNotFound
	ErrConflict    = storage.ErrConflict
	ErrUnavailable = porterr.ErrUnavailable
)

type (
	Grant       = storage.Grant
	GrantWrite  = storage.GrantWrite
	GrantUpdate = storage.GrantUpdate
)

type (
	RefreshDataset = storage.RefreshDataset
	RefreshGrant   = storage.RefreshGrant
)

type (
	IssuanceEndRequest   = storage.IssuanceEndRequest
	IssuanceEnd          = storage.IssuanceEnd
	IssuanceKeyDeletions = storage.IssuanceKeyDeletions
	Repository           = storage.Repository
	KeyAllocation        = storage.KeyAllocation
	KeyAllocationState   = storage.KeyAllocationState
)

// The admission contract below is a candidate: only a Repository that
// implements AdmissionRepository on a fresh namespace decides admissions,
// and its refusals are storage.ErrAdmissionClosed and storage.ErrAdmissionExpired.
type (
	AdmissionRepository  = storage.AdmissionRepository
	CreationRequest      = storage.CreationRequest
	AdmissionResult      = storage.AdmissionResult
	AdmissionObservation = storage.AdmissionObservation
	AddReceipt           = storage.AddReceipt
	AdmissionKind        = storage.AdmissionKind
)

// The target values of an admitted Flow, as the storage port defines them.
type (
	SelectorKind      = storage.SelectorKind
	Target            = storage.Target
	TargetPhase       = storage.TargetPhase
	TargetOperation   = storage.TargetOperation
	TargetSlot        = storage.TargetSlot
	TargetEntry       = storage.TargetEntry
	TargetAt          = storage.TargetAt
	TargetRequest     = storage.TargetRequest
	TargetAction      = storage.TargetAction
	TargetDisposition = storage.TargetDisposition
	TargetReason      = storage.TargetReason
	TargetDecision    = storage.TargetDecision
	ClaimOutcome      = storage.ClaimOutcome
	OutcomeKind       = storage.OutcomeKind
	TargetOutcome     = storage.TargetOutcome
	ReceivedResponse  = storage.ReceivedResponse
)

// The target constants of the storage port.
const (
	SelectorIdentifier    = storage.SelectorIdentifier
	SelectorConfiguration = storage.SelectorConfiguration
	TargetReserved        = storage.TargetReserved
	TargetDispatched      = storage.TargetDispatched
	TargetDeferred        = storage.TargetDeferred
	TargetReceived        = storage.TargetReceived
	TargetEnded           = storage.TargetEnded
	OperationRequest      = storage.OperationRequest
	OperationPoll         = storage.OperationPoll
	EntryRequest          = storage.EntryRequest
	EntryDeferred         = storage.EntryDeferred
	ActionNone            = storage.ActionNone
	ActionRequest         = storage.ActionRequest
	ActionPoll            = storage.ActionPoll
	ActionReceive         = storage.ActionReceive
	ActionSettle          = storage.ActionSettle
	ActionAdvance         = storage.ActionAdvance
	TargetContinue        = storage.TargetContinue
	TargetFinish          = storage.TargetFinish
	TargetHold            = storage.TargetHold
	ReasonNone            = storage.ReasonNone
	ReasonNoPlan          = storage.ReasonNoPlan
	ReasonNoCandidate     = storage.ReasonNoCandidate
	ReasonExpired         = storage.ReasonExpired
	ReasonDispatchUnknown = storage.ReasonDispatchUnknown
	ReasonReceiptMissing  = storage.ReasonReceiptMissing
	ReasonEndMissing      = storage.ReasonEndMissing
	ReasonDeferred        = storage.ReasonDeferred
	ReasonNothingToPoll   = storage.ReasonNothingToPoll
	ReasonPlanDone        = storage.ReasonPlanDone
	ReasonSuperseded      = storage.ReasonSuperseded
	ClaimGranted          = storage.ClaimGranted
	ClaimReplayed         = storage.ClaimReplayed
	ClaimExpired          = storage.ClaimExpired
	ClaimEarly            = storage.ClaimEarly
	OutcomeDeferred       = storage.OutcomeDeferred
	OutcomeReceived       = storage.OutcomeReceived
	OutcomeRetry          = storage.OutcomeRetry
)

// The admission kinds: an initial admission starts a Flow, a refresh one
// rotates the grant of one Dataset.
const (
	AdmissionInitial = storage.AdmissionInitial
	AdmissionRefresh = storage.AdmissionRefresh
)

const (
	KeyAllocationPending  = storage.KeyAllocationPending
	KeyAllocationAdopted  = storage.KeyAllocationAdopted
	KeyAllocationAborted  = storage.KeyAllocationAborted
	KeyAllocationReleased = storage.KeyAllocationReleased
)

// Format is the Wallet's credential format contract.
type Format = format.Format

type TransactionDataHashAlgorithmsProvider = format.TransactionDataHashAlgorithmsProvider

type registeredFormat struct {
	Format
	id                    string
	requiresHolderBinding bool
}

func (f registeredFormat) ID() string { return f.id }

func (f registeredFormat) RequiresHolderBinding() bool { return f.requiresHolderBinding }

func (f registeredFormat) Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
	parsed, err := f.Format.Parse(ctx, raw)
	if err != nil {
		return credential.ParsedCredential{}, err
	}
	if parsed.Format != f.id {
		return credential.ParsedCredential{}, fmt.Errorf("%w: %w: registered format %q returned %q", credential.ErrRefused, credential.ErrFormat, f.id, parsed.Format)
	}
	return parsed, nil
}

type (
	StatusQuery     = status.Query
	StatusOutcome   = status.Outcome
	StatusResolver  = status.Resolver
	StatusListTrust = status.ListTrust
)

// ValidateGrantWrite checks a batch and its grant.
func ValidateGrantWrite(records []credential.Record, grant GrantWrite) error {
	return storage.ValidateGrantWrite(records, grant)
}

// ValidateGrantUpdate checks the expected grant version and membership.
func ValidateGrantUpdate(update GrantUpdate) error { return storage.ValidateGrantUpdate(update) }

// ValidateIssuanceEnd checks a terminal decision.
func ValidateIssuanceEnd(end IssuanceEnd) error { return storage.ValidateIssuanceEnd(end) }

// ValidateKeyAllocation checks a key allocation's identity, Spec, state and recorded batch.
func ValidateKeyAllocation(a KeyAllocation) error { return storage.ValidateKeyAllocation(a) }

// Receive receives and verifies raw under the wallet policy before storing it atomically.
// An unknown storage outcome returns an error; repeating a stored credential returns ErrConflict.
func (c Credentials) Receive(ctx context.Context, raw []byte, format string, e credential.Expectation) (credential.StorageEvent, error) {
	if err := c.validate(); err != nil {
		return credential.StorageEvent{}, err
	}
	return c.wallet.receiveService().Receive(ctx, raw, format, e)
}

// Import verifies and stores a credential independently of an issuance flow,
// using the digest of raw as the Dataset. The Wallet checks the public-key
// binding against boundKeys and refuses boundKeys for a bearer credential.
//
// The caller must supply usable refs from the wallet's Key Store and keep the
// keys usable until storage commits. The caller coordinates imports using the
// same key with deletion of its last reference, cleanup, and direct deletion
// from the Key Store. Use a fresh key ref after the old key is retired.
//
// The Repository tracks its own references and pending cleanup. Import does not
// guarantee that a key can sign later. Presentation can return [key.ErrInvalidated].
func (c Credentials) Import(ctx context.Context, raw []byte, format string, boundKeys ...key.Ref) (credential.StorageEvent, error) {
	if err := c.validate(); err != nil {
		return credential.StorageEvent{}, err
	}
	return c.wallet.receiveService().Import(ctx, raw, format, boundKeys)
}

// Get gets the stored credential identified by id, or ErrNotFound.
func (c Credentials) Get(ctx context.Context, id credential.ID) (credential.Credential, error) {
	if err := c.validate(); err != nil {
		return credential.Credential{}, err
	}
	return c.wallet.inventory().Get(ctx, id)
}

// List lists every stored credential, refusing a record that cannot be restored.
func (c Credentials) List(ctx context.Context) ([]credential.Credential, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c.wallet.inventory().List(ctx)
}

// RegistryEntry describes a Dataset for platform registration without claim values.
type RegistryEntry = credential.RegistryEntry

// RegistryEntries returns one entry per Dataset, retaining neutral and requested locales, or all locales when empty.
func (c Credentials) RegistryEntries(ctx context.Context, locales []string) ([]RegistryEntry, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c.wallet.inventory().RegistryEntries(ctx, locales)
}

// Delete removes the generation of the record it reads. The Repository
// records, in the same change, the retirement of every key that loses its last
// reference; Delete calls no key store, so it needs no Options.Keys and a
// retired key may still sign when it returns. Wallet.ReconcileKeyCleanup
// invalidates the key later.
// An absent record returns its ID alone. A record replaced after the read
// returns ErrConflict. An error does not establish that nothing was removed.
func (c Credentials) Delete(ctx context.Context, id credential.ID) (credential.DeletionEvent, error) {
	if err := c.validate(); err != nil {
		return credential.DeletionEvent{}, err
	}
	return deletion.Delete(ctx, c.wallet.settings.Repository, id)
}

func (c Credentials) validate() error {
	if c.wallet == nil {
		return fmt.Errorf("%w: credentials require a constructed wallet", ErrConfig)
	}
	return nil
}

func (w *Wallet) inventory() inventory.Service {
	return inventory.Service{Repository: w.settings.Repository, Parser: w.parser}
}

// RefreshStatus updates due references once per URI; unavailable references return errors and are excluded from next for host retry scheduling.
// An unknown Put outcome may store a check without returning its event.
func (c Credentials) RefreshStatus(ctx context.Context) (time.Time, []credential.StatusChangeEvent, error) {
	if err := c.validate(); err != nil {
		return time.Time{}, nil, err
	}
	w := c.wallet
	return w.statusService().Refresh(ctx, w.inventory(), w.settings.Repository, w.settings.CredentialPolicy, w.settings.StatusRecheck)
}

func (w *Wallet) format(id string) (registeredFormat, error) {
	f, ok := w.formats[id]
	if !ok {
		return registeredFormat{}, fmt.Errorf("%w: %w: no format %q", credential.ErrRefused, credential.ErrFormat, id)
	}
	return f, nil
}

func (w *Wallet) parser(id string) (inventory.Parser, error) {
	f, err := w.format(id)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (w *Wallet) proofFormat(id string) (credentialverification.Format, error) {
	f, err := w.format(id)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (w *Wallet) restoreForPresentation(ctx context.Context, record credential.Record) (credential.Credential, presentationusecase.Format, error) {
	f, ok := w.formats[record.Format]
	if !ok {
		return credential.Credential{}, nil, fmt.Errorf("%w: no format for %q", ErrConfig, record.Format)
	}
	c, err := inventory.RestoreWith(ctx, record, f)
	return c, f, err
}

func (w *Wallet) keyResolver(mechanism credential.KeyResolution) (trust.KeyResolver, error) {
	if resolver := w.keyResolvers[mechanism]; resolver != nil {
		return resolver, nil
	}
	return nil, fmt.Errorf("%w: no public key resolver for %q", ErrConfig, mechanism)
}

func (w *Wallet) resolveIssuerKey(ctx context.Context, rule credential.IssuerRule, request credential.ResolveRequest) (credential.ResolvedKeys, error) {
	resolver, err := w.keyResolver(rule.KeyResolution)
	if err != nil {
		return credential.ResolvedKeys{}, err
	}
	return resolver.Resolve(ctx, request)
}

func (w *Wallet) receiveService() receive.Service {
	add := w.settings.Repository.Add
	store := func(ctx context.Context, record credential.Record) error {
		_, err := add(ctx, []credential.Record{record}, storage.GrantWrite{}, "")
		if errors.Is(err, issuance.ErrBoundKey) {
			return fmt.Errorf("%w: %w", credential.ErrRefused, err)
		}
		return err
	}
	return receive.Service{Store: store, Policy: w.settings.CredentialPolicy, Now: w.settings.Now, Verify: w.credentialVerifier().Verify}
}

func (w *Wallet) credentialVerifier() credentialverification.Service {
	service := credentialverification.Service{Format: w.proofFormat, ResolveIssuer: w.resolveIssuerKey, Status: w.statusService().ResolveIncomingStatus}
	if resolver := w.keyResolvers[credential.KeyResolutionDID]; resolver != nil {
		service.ResolveHolderDID = resolver.Resolve
	}
	return service
}

func (w *Wallet) statusService() statususecase.Service {
	return statususecase.Service{
		Format: w.proofFormat, ResolveIssuer: w.resolveIssuerKey, Resolvers: w.statusResolvers, Logger: w.settings.Logger, Now: w.settings.Now,
	}
}

// Batch carries one Credential Response and its optional opaque grant.
type Batch = issuance.Batch

// BatchResult distinguishes fresh outcomes from a coherently observed terminal decision.
type BatchResult struct {
	Events       []credential.StorageEvent
	Failed       *issuance.Failed
	GrantVersion uint64
	Terminal     *IssuanceEnd
}

func (i Issuances) validate() error {
	if i.wallet == nil {
		return fmt.Errorf("%w: issuances require a constructed wallet", ErrConfig)
	}
	return nil
}

// CheckCredentialFormatAllowed checks whether this Wallet can accept an issued credential format.
func (i Issuances) CheckCredentialFormatAllowed(format string) error {
	if err := i.validate(); err != nil {
		return err
	}
	return i.wallet.settings.CredentialPolicy.CheckFormatAllowed(format)
}

// Begin begins an issuance under the wallet's current policy.
func (i Issuances) Begin(credentialIssuer string, types []string) (*issuance.Issuance, error) {
	if err := i.validate(); err != nil {
		return nil, err
	}
	return i.service().Begin(credentialIssuer, types)
}

// AllocateAdmission creates the admission of one immutable creation request,
// or returns the admission an identical request already created. Persist the
// request before the first call and retry it unchanged after a lost reply.
func (i Issuances) AllocateAdmission(ctx context.Context, request CreationRequest) (AdmissionResult, error) {
	if err := i.validate(); err != nil {
		return AdmissionResult{}, err
	}
	return i.service().AllocateAdmission(ctx, request, storage.AdmissionPolicy{Lifetime: i.wallet.settings.AdmissionLifetime})
}

// BeginAdmitted begins an issuance under an active initial admission. Its
// batch must carry the same admission, and its Add and first End commit only
// while the admission is active; after the deadline they return
// ErrAdmissionExpired and keep the issuance, its batch and keys.
func (i Issuances) BeginAdmitted(ctx context.Context, ref issuance.AdmissionRef, credentialIssuer string, types []string) (*issuance.Issuance, error) {
	if err := i.validate(); err != nil {
		return nil, err
	}
	return i.service().BeginAdmitted(ctx, ref, credentialIssuer, types)
}

// UpdateAdmissionStatus checks an admission before an external effect, such as a request
// to the issuer, a signature or a key allocation. It returns the active
// admission, or storage.ErrAdmissionExpired once the expiry is committed. A
// paused caller can still act late, so the write that follows rechecks.
func (i Issuances) UpdateAdmissionStatus(ctx context.Context, ref issuance.AdmissionRef) (AdmissionResult, error) {
	if err := i.validate(); err != nil {
		return AdmissionResult{}, err
	}
	return i.service().UpdateAdmissionStatus(ctx, ref)
}

// ReserveTarget can pin an admitted Flow's verified plan and reserve a child
// for the current occurrence. A call without a candidate can record expiry
// and reports the current position.
func (i Issuances) ReserveTarget(ctx context.Context, request TargetRequest) (TargetDecision, error) {
	if err := i.validate(); err != nil {
		return TargetDecision{}, err
	}
	return i.service().ReserveTarget(ctx, request)
}

// ClaimTargetDispatch fences one credential request or deferred poll of
// the current child. Only ClaimGranted permits the send, once.
func (i Issuances) ClaimTargetDispatch(ctx context.Context, ref issuance.AdmissionRef, at TargetAt, observed uint64, operation TargetOperation, dispatch string) (ClaimOutcome, TargetSlot, error) {
	if err := i.validate(); err != nil {
		return 0, TargetSlot{}, err
	}
	return i.service().ClaimTargetDispatch(ctx, ref, at, observed, operation, dispatch)
}

// RecordTargetOutcome binds the issuer's answer to the attempt that sent it,
// without a clock.
func (i Issuances) RecordTargetOutcome(ctx context.Context, ref issuance.AdmissionRef, at TargetAt, attempt uint64, dispatch string, outcome TargetOutcome) (TargetSlot, error) {
	if err := i.validate(); err != nil {
		return TargetSlot{}, err
	}
	return i.service().RecordTargetOutcome(ctx, ref, at, attempt, dispatch, outcome)
}

// AdvanceTarget moves past a child whose End is durable and attributed.
func (i Issuances) AdvanceTarget(ctx context.Context, ref issuance.AdmissionRef, at TargetAt, next *issuance.Record) (TargetDecision, error) {
	if err := i.validate(); err != nil {
		return TargetDecision{}, err
	}
	return i.service().AdvanceTarget(ctx, ref, at, next)
}

// GetAdmission reads an admission without a clock or a write.
// An unknown reference returns ErrAdmissionClosed. Call UpdateAdmissionStatus before effects.
func (i Issuances) GetAdmission(ctx context.Context, ref issuance.AdmissionRef) (AdmissionObservation, error) {
	if err := i.validate(); err != nil {
		return AdmissionObservation{}, err
	}
	return i.service().GetAdmission(ctx, ref)
}

// PutAdmittedRefreshGrant settles a refresh admission's grant update at the grant
// ID, version and membership the admission captured, without a clock. An
// exact retry returns the original version; any other update, or the same
// update from another admission, conflicts.
func (i Issuances) PutAdmittedRefreshGrant(ctx context.Context, ref issuance.AdmissionRef, update GrantUpdate) (uint64, error) {
	if err := i.validate(); err != nil {
		return 0, err
	}
	return i.service().PutAdmittedRefreshGrant(ctx, ref, update)
}

// RecoverTargetEnd commits the attributed success for a candidate target.
func (i Issuances) RecoverTargetEnd(ctx context.Context, ref issuance.AdmissionRef, child issuance.Record) (storage.IssuanceEnd, error) {
	if err := i.validate(); err != nil {
		return storage.IssuanceEnd{}, err
	}
	return i.service().RecoverTargetEnd(ctx, ref, child)
}

// LookupAddReceipt reads an issuance's committed Add receipt under its
// admission without a clock, whatever the admission's status or the End.
func (i Issuances) LookupAddReceipt(ctx context.Context, ref issuance.AdmissionRef, id issuance.ID) (AddReceipt, bool, error) {
	if err := i.validate(); err != nil {
		return AddReceipt{}, false, err
	}
	return i.service().LookupAddReceipt(ctx, ref, id)
}

// BindKeys generates and binds the batch keys in one call, before receiving a batch or deferring the issuance.
func (i Issuances) BindKeys(ctx context.Context, is *issuance.Issuance, spec key.Spec) ([]key.Ref, error) {
	if err := i.validate(); err != nil {
		return nil, err
	}
	return i.service().BindKeys(ctx, is, spec)
}

// GrantKeyStore signs with the Wallet's grant keys, reserving each key
// against concurrent cleanup. It creates and removes no key: grant keys come
// from AllocateGrantKey. It is nil without a key store.
func (i Issuances) GrantKeyStore() key.SigningStore {
	if i.wallet == nil || i.wallet.settings.Keys == nil {
		return nil
	}
	return grantSigner{i.wallet.managedKeys()}
}

// grantSigner exposes only signing and algorithm enumeration, so the grant key
// store cannot be asserted back to a store that creates or removes keys.
type grantSigner struct{ keys key.SigningStore }

func (s grantSigner) Algorithms(ctx context.Context) ([]key.Algorithm, error) {
	return s.keys.Algorithms(ctx)
}

func (s grantSigner) Sign(ctx context.Context, id string, alg key.Algorithm, message []byte) ([]byte, error) {
	return s.keys.Sign(ctx, id, alg, message)
}

// AllocateGrantKey returns the one key a protocol flow uses for spec.Use,
// such as its DPoP or client instance key. The Wallet records the allocation
// before the key exists, so a retry with the same flow and Spec returns the
// same key. A stored grant that references the key adopts it.
func (i Issuances) AllocateGrantKey(ctx context.Context, flow string, spec key.Spec) (key.Ref, error) {
	if err := i.validate(); err != nil {
		return key.Ref{}, err
	}
	return i.service().AllocateGrantKey(ctx, flow, spec)
}

// AbandonGrantKey releases the key a flow allocated for use unless a stored
// grant adopted it. keyID names the key the flow holds, or is empty. Without
// a recorded allocation it changes nothing and refuses a held key with
// ErrNotFound.
func (i Issuances) AbandonGrantKey(ctx context.Context, flow string, use key.Use, keyID string) error {
	if err := i.validate(); err != nil {
		return err
	}
	return i.service().AbandonGrantKey(ctx, flow, use, keyID)
}

// DeleteUnallocatedGrantKey deletes an unused grant key that has no
// allocation record, which the caller created and still holds. It refuses a
// key any allocation holds.
func (i Issuances) DeleteUnallocatedGrantKey(ctx context.Context, keyID string) error {
	if err := i.validate(); err != nil {
		return err
	}
	return keycleanup.DeleteUnallocatedGrantKey(ctx, i.wallet.settings.Repository, i.wallet.managedKeys(), keyID)
}

// HolderKeyAlgorithms reports algorithms offered by the Wallet's holder key store.
func (i Issuances) HolderKeyAlgorithms(ctx context.Context) ([]key.Algorithm, error) {
	if err := i.validate(); err != nil {
		return nil, err
	}
	if i.wallet.settings.Keys == nil {
		return nil, fmt.Errorf("%w: holder proof requires a key store", ErrConfig)
	}
	return i.wallet.settings.Keys.Algorithms(ctx)
}

// SignHolderProof signs with a key bound to the started issuance.
func (i Issuances) SignHolderProof(ctx context.Context, is *issuance.Issuance, id string, message []byte) ([]byte, error) {
	if err := i.validate(); err != nil {
		return nil, err
	}
	return i.service().SignHolderProof(ctx, is, id, message)
}

// Defer defers is until the wallet clock plus interval.
func (i Issuances) Defer(is *issuance.Issuance, interval time.Duration) error {
	if err := i.validate(); err != nil {
		return err
	}
	return i.service().Defer(is, interval)
}

// Resume resumes is when the wallet clock reaches its next attempt time.
func (i Issuances) Resume(is *issuance.Issuance) error {
	if err := i.validate(); err != nil {
		return err
	}
	return i.service().Resume(is)
}

// NextAttemptAt returns when is may resume, or false when it is not deferred.
func (i Issuances) NextAttemptAt(is *issuance.Issuance) (time.Time, bool, error) {
	if err := i.validate(); err != nil {
		return time.Time{}, false, err
	}
	return i.service().NextAttemptAt(is)
}

func (i Issuances) settle(ctx context.Context, is *issuance.Issuance, request issuanceusecase.TerminalRequest) (issuanceusecase.Outcome, error) {
	if err := i.validate(); err != nil {
		return issuanceusecase.Outcome{}, err
	}
	return i.service().Settle(ctx, is, request)
}

// Complete reconciles a started issuance with an already added batch against
// the repository. It records completion when all batch records match, or a
// failure if a record is missing (ErrNotFound) or differs (ErrConflict).
// Reconciliation leaves credential records in place.
//
// The decision can persist before key cleanup finishes. Retry Complete on the
// same issuance to finish pending cleanup. A successful recovery returns a
// zero Completed. Repeating a decision after cleanup returns issuance.ErrTransition.
// Only a fresh successful decision returns a Completed event.
func (i Issuances) Complete(ctx context.Context, is *issuance.Issuance) (issuance.Completed, error) {
	result, err := i.settle(ctx, is, issuanceusecase.TerminalRequest{})
	if err != nil {
		return issuance.Completed{}, err
	}
	if result.Failed.ID != "" {
		return issuance.Completed{}, result.Failed.Reason
	}
	return result.Completed, nil
}

// Fail records failure with a non-nil reason, removing matching batch records
// and cleaning up unused keys. Retry Fail on the same issuance to finish
// pending key cleanup after a storage or key-store error.
func (i Issuances) Fail(ctx context.Context, is *issuance.Issuance, reason error) (issuance.Failed, error) {
	result, err := i.settle(ctx, is, issuanceusecase.TerminalRequest{Abort: true, Cause: reason})
	return result.Failed, err
}

// FailByUser records a user refusal with a non-nil reason. It has the same
// removal and cleanup semantics as Fail.
func (i Issuances) FailByUser(ctx context.Context, is *issuance.Issuance, reason error) (issuance.Failed, error) {
	result, err := i.settle(ctx, is, issuanceusecase.TerminalRequest{Abort: true, ByUser: true, Cause: reason})
	return result.Failed, err
}

func (i Issuances) service() issuanceusecase.Service {
	w := i.wallet
	return issuanceusecase.Service{
		Repository: w.settings.Repository, Keys: w.managedKeys(), Policy: w.settings.CredentialPolicy,
		GrantMembers: w.settings.grantMembers, RestoreCredential: w.inventory().Restore, VerifyCredential: w.credentialVerifier().Verify,
		Now: w.settings.Now, NewID: w.settings.NewID,
	}
}

// BeginRefresh begins a refresh and captures every original member's issuance identity.
func (i Issuances) BeginRefresh(ctx context.Context, dataset credential.DatasetID) (*issuance.Issuance, RefreshGrant, error) {
	if err := i.validate(); err != nil {
		return nil, RefreshGrant{}, err
	}
	return i.service().BeginRefresh(ctx, dataset)
}

// BeginRefreshAdmitted begins a refresh of the Dataset a refresh admission
// captured, at the grant version and membership it captured. The issuance
// carries the admission; its rotation settles through the admission's
// receipt, and a refused grant stays until it is deleted explicitly.
func (i Issuances) BeginRefreshAdmitted(ctx context.Context, ref issuance.AdmissionRef) (*issuance.Issuance, RefreshGrant, error) {
	if err := i.validate(); err != nil {
		return nil, RefreshGrant{}, err
	}
	return i.service().BeginRefreshAdmitted(ctx, ref)
}

// PinRefreshFormat records the stored format on a refresh that has no pinned format.
func (i Issuances) PinRefreshFormat(ctx context.Context, is *issuance.Issuance) error {
	if err := i.validate(); err != nil {
		return err
	}
	return i.service().PinRefreshFormat(ctx, is)
}

// PutRefreshGrant stores the original candidate and adopts only a known successful version.
func (i Issuances) PutRefreshGrant(ctx context.Context, is *issuance.Issuance, update GrantUpdate) (uint64, error) {
	if err := i.validate(); err != nil {
		return 0, err
	}
	return i.service().PutRefreshGrant(ctx, is, update)
}

// PutRefreshGrantWithReconciliation stores candidate in place of original and recovers a lost write acknowledgement.
// If reconciliation fails, the write error remains a cause.
func (i Issuances) PutRefreshGrantWithReconciliation(ctx context.Context, is *issuance.Issuance, original Grant, candidate GrantUpdate) (uint64, error) {
	if err := i.validate(); err != nil {
		return 0, err
	}
	return i.service().PutRefreshGrantWithReconciliation(ctx, is, original, candidate)
}

// LookupRefreshGrant returns the current grant associated with dataset and whether it exists.
func (i Issuances) LookupRefreshGrant(ctx context.Context, dataset credential.DatasetID) (Grant, bool, error) {
	if err := i.validate(); err != nil {
		return Grant{}, false, err
	}
	return i.service().LookupRefreshGrant(ctx, dataset)
}

// DeleteRefreshGrant retires only the grant version this refresh issuance read,
// as one conditional Repository write under ctx. It succeeds when the
// issuance's Dataset has no grant and returns ErrConflict when another version
// replaced it. It calls no key store: a grant key that lost its last reference
// may still sign until ReconcileKeyCleanup removes it.
func (i Issuances) DeleteRefreshGrant(ctx context.Context, is *issuance.Issuance) error {
	if err := i.validate(); err != nil {
		return err
	}
	return i.service().DeleteRefreshGrant(ctx, is)
}

// ReceiveIssuedBatch processes a batch under the fixed issuance policy and its authoritative terminal decision.
// Persist the issuance after errors and retry with the same batch; observed decisions never replay events.
// It removes only the keys its own decision lists; a grant key the batch replaced, and keys other
// operations retired, wait for ReconcileKeyCleanup.
func (i Issuances) ReceiveIssuedBatch(ctx context.Context, is *issuance.Issuance, batch Batch) (BatchResult, error) {
	if err := i.validate(); err != nil {
		return BatchResult{}, err
	}
	result, err := i.service().ReceiveIssuedBatch(ctx, is, batch)
	return BatchResult(result), err
}

// SessionInput retains the holder's choices and approved snapshot across calls.
type SessionInput = presentation.SessionInput

// BeginSession begins a session with one usable matching instance per query and Dataset.
func (p Presentations) BeginSession(ctx context.Context, req presentation.Request) (*presentation.Session, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p.service().BeginSession(ctx, req)
}

// RestoreSession restores a session with its saved ID and holder decisions.
// Saved selections are checked against current candidates. A saved decline
// is restored without reading credentials.
func (p Presentations) RestoreSession(ctx context.Context, req presentation.Request, in SessionInput) (*presentation.Session, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p.service().RestoreSession(ctx, req, in)
}

// CreateTokens builds tokens in selection order from the approved snapshot of a
// session opened by BeginSession or RestoreSession. It reloads each selected credential
// and checks that it still matches its query and is usable before building tokens.
//
// Before returning tokens, CreateTokens records the token preparation time
// and confirms that all selected credentials were still eligible at the end
// of those writes. Concurrent changes may return [presentation.ErrStale].
// Updates are per credential:
// an error returns no tokens but can leave timestamps advanced. The session
// stays approved so the caller can deliver the tokens and call
// [presentation.Session.Complete] with the outcome.
func (p Presentations) CreateTokens(ctx context.Context, s *presentation.Session) ([]presentation.Presentation, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p.service().CreateTokens(ctx, s)
}

// CheckVerifierAllowed checks the Verifier and channel against the presentation policy.
func (p Presentations) CheckVerifierAllowed(req presentation.Request) error {
	if err := p.validate(); err != nil {
		return err
	}
	return p.wallet.settings.PresentationPolicy.CheckVerifierAllowed(req)
}

func (p Presentations) service() presentationusecase.Service {
	w := p.wallet
	service := presentationusecase.Service{
		Repository: w.settings.Repository, Signer: w.settings.Keys,
		CredentialPolicy: w.settings.CredentialPolicy, PresentationPolicy: w.settings.PresentationPolicy, Now: w.settings.Now, NewID: w.settings.NewID,
		TransactionDataAlgorithms: w.transactionDataAlgorithms,
		RestoreCredential:         w.restoreForPresentation,
	}
	if resolver := w.keyResolvers[credential.KeyResolutionDID]; resolver != nil {
		service.ResolveHolderDID = resolver.Resolve
	}
	return service
}

func (p Presentations) validate() error {
	if p.wallet == nil {
		return fmt.Errorf("%w: presentations require a constructed wallet", ErrConfig)
	}
	return nil
}
