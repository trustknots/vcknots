// Package wallet receives and stores credentials, coordinates issuance batches,
// and prepares presentations from holder-approved selections. New wires these
// operations to the host's storage, key and verification adapters.
package wallet

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/internal/credentialverification"
	"github.com/trustknots/vcknots/wallet/internal/dcqlsyntax"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/logging"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/internal/usecase/credentialstatus"
	"github.com/trustknots/vcknots/wallet/internal/usecase/deletecredential"
	"github.com/trustknots/vcknots/wallet/internal/usecase/inventory"
	"github.com/trustknots/vcknots/wallet/internal/usecase/issuanceflow"
	"github.com/trustknots/vcknots/wallet/internal/usecase/present"
	"github.com/trustknots/vcknots/wallet/internal/usecase/receive"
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
	formats                   map[string]Format
	issuerKeyResolvers        map[credential.KeyResolution]PublicKeyResolver
	statusResolvers           map[credential.StatusMechanism]StatusResolver
	transactionDataAlgorithms map[string][]string
}

type walletSettings struct {
	Repository         Repository
	Keys               key.Store
	CredentialPolicy   credential.Policy
	PresentationPolicy presentation.Policy
	Now                func() time.Time
	Logger             *slog.Logger
	NewID              func() string
	StatusRecheck      time.Duration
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
	formats := make(map[string]Format, len(o.Formats))
	transactionDataAlgorithms := map[string][]string{}
	for _, f := range o.Formats {
		if errconfig.IsNilPort(f) {
			return nil, fmt.Errorf("%w: nil format or empty format ID", ErrConfig)
		}
		id := f.ID()
		if id == "" {
			return nil, fmt.Errorf("%w: nil format or empty format ID", ErrConfig)
		}
		if formats[id] != nil {
			return nil, fmt.Errorf("%w: duplicate format %q", ErrConfig, id)
		}
		formats[id] = f
		if binder, ok := f.(TransactionDataHashAlgorithmsProvider); ok {
			transactionDataAlgorithms[id] = slices.Clone(binder.TransactionDataHashAlgorithms())
		}
	}
	for _, id := range o.CredentialPolicy.Formats {
		if formats[id] == nil {
			return nil, fmt.Errorf("%w: no format for %q", ErrConfig, id)
		}
	}
	issuerKeyResolvers := make(map[credential.KeyResolution]PublicKeyResolver, len(o.IssuerKeys))
	for _, r := range o.IssuerKeys {
		if errconfig.IsNilPort(r) {
			return nil, fmt.Errorf("%w: nil issuer key resolver", ErrConfig)
		}
		mechanism := r.KeyResolution()
		if issuerKeyResolvers[mechanism] != nil {
			return nil, fmt.Errorf("%w: duplicate issuer key resolver for %q", ErrConfig, mechanism)
		}
		issuerKeyResolvers[mechanism] = r
	}
	for _, rule := range o.CredentialPolicy.Issuers {
		if issuerKeyResolvers[rule.KeyResolution] == nil {
			return nil, fmt.Errorf("%w: no issuer key resolver for %q", ErrConfig, rule.KeyResolution)
		}
	}
	statusResolvers := make(map[credential.StatusMechanism]StatusResolver, len(o.Status))
	for _, r := range o.Status {
		if errconfig.IsNilPort(r) {
			return nil, fmt.Errorf("%w: nil status resolver", ErrConfig)
		}
		mechanism := r.Mechanism()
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
	if o.Now == nil {
		o.Now = time.Now
	}
	o.Logger = logging.OrDiscard(o.Logger)
	if o.NewID == nil {
		o.NewID = rand.Text
	}
	o.PresentationPolicy.Prefixes = slices.Clone(o.PresentationPolicy.Prefixes)
	return &Wallet{
		settings: walletSettings{
			Repository: o.Repository, Keys: o.Keys, CredentialPolicy: o.CredentialPolicy.Clone(),
			PresentationPolicy: o.PresentationPolicy, Now: o.Now, Logger: o.Logger, NewID: o.NewID, StatusRecheck: o.StatusRecheck,
		},
		formats:                   formats,
		issuerKeyResolvers:        issuerKeyResolvers,
		statusResolvers:           statusResolvers,
		transactionDataAlgorithms: transactionDataAlgorithms,
	}, nil
}

// Options supplies the wallet's ports, policies and clock.
// New registers Formats, IssuerKeys and Status by their identifiers at construction.
type Options struct {
	Repository Repository
	Formats    []Format
	// IssuerKeys resolves public keys used to verify credentials.
	IssuerKeys []PublicKeyResolver
	Status     []StatusResolver
	// Keys manages private keys held by this wallet.
	Keys               key.Store
	CredentialPolicy   credential.Policy
	PresentationPolicy presentation.Policy
	Now                func() time.Time
	Logger             *slog.Logger
	// NewID generates unique, unpredictable identifiers for issuances and presentation sessions. Nil uses crypto/rand.Text.
	NewID func() string
	// StatusRecheck is the interval for missing ttl or a recheck time at or before now; zero defaults to five minutes and negatives are refused.
	StatusRecheck time.Duration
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
	IssuanceEndRequest = storage.IssuanceEndRequest
	IssuanceEnd        = storage.IssuanceEnd
	IssuanceKeys       = storage.IssuanceKeys
	Repository         = storage.Repository
)

// Format is the Wallet's credential format contract.
type Format = format.Format

type TransactionDataHashAlgorithmsProvider = format.TransactionDataHashAlgorithmsProvider

// PublicKeyResolver resolves issuer or holder key candidates.
type PublicKeyResolver = trust.KeyResolver

// RootsOfTrust returns configured roots of trust.
type RootsOfTrust = trust.RootsOfTrust

type (
	StatusQuery     = status.Query
	StatusOutcome   = status.Outcome
	StatusResolver  = status.Resolver
	StatusListTrust = status.ListTrust
)

// ValidateGrantKey checks a key accepted by the Repository.
func ValidateGrantKey(id string) error { return storage.ValidateGrantKey(id) }

// ValidateGrantWrite checks a batch and its grant.
func ValidateGrantWrite(records []credential.Record, grant GrantWrite) error {
	return storage.ValidateGrantWrite(records, grant)
}

// ValidateGrantUpdate checks the expected grant version and membership.
func ValidateGrantUpdate(update GrantUpdate) error { return storage.ValidateGrantUpdate(update) }

// ValidateIssuanceEnd checks a terminal decision.
func ValidateIssuanceEnd(end IssuanceEnd) error { return storage.ValidateIssuanceEnd(end) }

// ValidateIssuanceKeys checks a key-cleanup acknowledgment.
func ValidateIssuanceKeys(keys IssuanceKeys) error { return storage.ValidateIssuanceKeys(keys) }

// LoadRoots reads and validates the roots configured for purpose.
func LoadRoots(ctx context.Context, source RootsOfTrust, purpose credential.TrustPurpose) ([]credential.RootOfTrust, error) {
	return trust.LoadRoots(ctx, source, purpose)
}

// Receive receives and verifies raw under the wallet policy before storing it atomically.
// An unknown storage outcome returns an error; repeating a stored credential returns ErrConflict.
func (c Credentials) Receive(ctx context.Context, raw []byte, format string, e credential.Expectation) (credential.StorageEvent, error) {
	if err := c.validate(); err != nil {
		return credential.StorageEvent{}, err
	}
	return c.wallet.receiveService().Receive(ctx, raw, format, e)
}

// Import imports raw without a Credential Issuer, using its digest as the Dataset.
// It refuses a key-bound credential without a matching held key, and a bearer credential when boundKeys is nonempty.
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
type RegistryEntry = presentation.RegistryEntry

// RegistryEntries returns one entry per Dataset, retaining neutral and requested locales, or all locales when empty.
func (c Credentials) RegistryEntries(ctx context.Context, locales []string) ([]RegistryEntry, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c.wallet.inventory().RegistryEntries(ctx, locales)
}

// Delete removes the record and retires keys that lose their last reference.
// An error can follow a committed record deletion. Retry to finish key cleanup.
func (c Credentials) Delete(ctx context.Context, id credential.ID) (credential.DeletionEvent, error) {
	if err := c.validate(); err != nil {
		return credential.DeletionEvent{}, err
	}
	w := c.wallet
	return deletecredential.Delete(ctx, w.settings.Repository, w.settings.Keys, id)
}

func (c Credentials) validate() error {
	if c.wallet == nil {
		return fmt.Errorf("%w: credentials require a constructed wallet", ErrConfig)
	}
	return nil
}

func (w *Wallet) inventory() inventory.Service {
	return inventory.Service{Repository: w.settings.Repository, Format: w.format}
}

// RefreshStatus updates due references once per URI; unavailable references return errors and are excluded from next for host retry scheduling.
// An unknown Put outcome may store a check without returning its event.
func (c Credentials) RefreshStatus(ctx context.Context) (time.Time, []credential.StatusChangeEvent, error) {
	if err := c.validate(); err != nil {
		return time.Time{}, nil, err
	}
	w := c.wallet
	return w.statusService().Refresh(ctx, w.inventory(), w.settings.Repository, w.settings.CredentialPolicy, w.settings.Now, w.settings.StatusRecheck)
}

func (w *Wallet) format(id string) (Format, error) {
	f := w.findFormat(id)
	if f == nil {
		return nil, fmt.Errorf("%w: %w: no format %q", credential.ErrRefused, credential.ErrFormat, id)
	}
	return f, nil
}

func (w *Wallet) findFormat(id string) Format {
	return w.formats[id]
}

func (w *Wallet) issuerKeyResolver(mechanism credential.KeyResolution) (PublicKeyResolver, error) {
	if resolver := w.issuerKeyResolvers[mechanism]; resolver != nil {
		return resolver, nil
	}
	return nil, fmt.Errorf("%w: no public key resolver for %q", ErrConfig, mechanism)
}

func (w *Wallet) resolveIssuerKey(ctx context.Context, rule credential.IssuerRule, request credential.ResolveRequest) (credential.IssuerKey, error) {
	resolver, err := w.issuerKeyResolver(rule.KeyResolution)
	if err != nil {
		return credential.IssuerKey{}, err
	}
	return resolver.Resolve(ctx, request)
}

func (w *Wallet) receiveService() receive.Service {
	return receive.Service{Add: w.settings.Repository.Add, Policy: w.settings.CredentialPolicy, Now: w.settings.Now, Verify: w.credentialVerifier().Verify}
}

func (w *Wallet) credentialVerifier() credentialverification.Service {
	service := credentialverification.Service{Format: w.format, ResolveIssuer: w.resolveIssuerKey, Status: w.statusService().CheckIncoming}
	if resolver := w.issuerKeyResolvers[credential.KeyResolutionDID]; resolver != nil {
		service.ResolveHolderDID = resolver.Resolve
	}
	return service
}

func (w *Wallet) statusService() credentialstatus.Service {
	return credentialstatus.Service{
		Format: w.format, ResolveIssuer: w.resolveIssuerKey, Resolvers: w.statusResolvers, Logger: w.settings.Logger,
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

// Begin begins an issuance under the wallet's current policy.
func (i Issuances) Begin(credentialIssuer string, types []string) (*issuance.Issuance, error) {
	if err := i.validate(); err != nil {
		return nil, err
	}
	return i.service().Begin(credentialIssuer, types)
}

// BindKeys generates and binds the batch keys in one call, before receiving a batch or deferring the issuance.
func (i Issuances) BindKeys(ctx context.Context, is *issuance.Issuance, spec key.Spec) ([]key.Ref, error) {
	if err := i.validate(); err != nil {
		return nil, err
	}
	return i.service().BindKeys(ctx, is, spec)
}

// GrantKeyStore supplies the key store that owns refresh grant keys for this Wallet.
// The OID4VCI adapter uses this store for DPoP throughout the grant's lifetime.
func (i Issuances) GrantKeyStore() key.Store {
	if i.wallet == nil {
		return nil
	}
	return i.wallet.settings.Keys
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
	if i.wallet.settings.Keys == nil {
		return nil, fmt.Errorf("%w: holder proof requires a key store", ErrConfig)
	}
	if is == nil || is.State() != issuance.StateStarted {
		return nil, fmt.Errorf("%w: holder proof requires a started issuance", issuance.ErrTransition)
	}
	for _, ref := range is.BoundKeys() {
		if ref.ID == id {
			return i.wallet.settings.Keys.Sign(ctx, ref.ID, ref.Algorithm, message)
		}
	}
	return nil, fmt.Errorf("%w: key is not bound to this issuance", issuance.ErrBoundKey)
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

func (i Issuances) settle(ctx context.Context, is *issuance.Issuance, request issuanceflow.TerminalRequest) (issuanceflow.Outcome, error) {
	if err := i.validate(); err != nil {
		return issuanceflow.Outcome{}, err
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
	result, err := i.settle(ctx, is, issuanceflow.TerminalRequest{})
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
	result, err := i.settle(ctx, is, issuanceflow.TerminalRequest{Abort: true, Cause: reason})
	return result.Failed, err
}

// FailByUser records a user refusal with a non-nil reason. It has the same
// removal and cleanup semantics as Fail.
func (i Issuances) FailByUser(ctx context.Context, is *issuance.Issuance, reason error) (issuance.Failed, error) {
	result, err := i.settle(ctx, is, issuanceflow.TerminalRequest{Abort: true, ByUser: true, Cause: reason})
	return result.Failed, err
}

func (i Issuances) service() issuanceflow.Service {
	w := i.wallet
	return issuanceflow.Service{
		Repository: w.settings.Repository, Keys: w.settings.Keys, Policy: w.settings.CredentialPolicy,
		RestoreCredential: w.inventory().Restore, Logger: w.settings.Logger,
		VerifyCredential: w.credentialVerifier().Verify, Now: w.settings.Now, NewID: w.settings.NewID,
	}
}

// BeginRefresh begins a refresh and captures every original member's issuance identity.
func (i Issuances) BeginRefresh(ctx context.Context, dataset credential.DatasetID) (*issuance.Issuance, RefreshGrant, error) {
	if err := i.validate(); err != nil {
		return nil, RefreshGrant{}, err
	}
	return i.service().BeginRefresh(ctx, dataset)
}

// PutRefreshGrant stores the original candidate and adopts only a known successful version.
func (i Issuances) PutRefreshGrant(ctx context.Context, is *issuance.Issuance, update GrantUpdate) (uint64, error) {
	if err := i.validate(); err != nil {
		return 0, err
	}
	return i.service().PutRefreshGrant(ctx, is, update)
}

// LookupRefreshGrant returns the current grant associated with dataset and whether it exists.
func (i Issuances) LookupRefreshGrant(ctx context.Context, dataset credential.DatasetID) (Grant, bool, error) {
	if err := i.validate(); err != nil {
		return Grant{}, false, err
	}
	return i.service().LookupRefreshGrant(ctx, dataset)
}

// DeleteRefreshGrant deletes only the grant version this refresh issuance read.
func (i Issuances) DeleteRefreshGrant(ctx context.Context, is *issuance.Issuance) error {
	if err := i.validate(); err != nil {
		return err
	}
	return i.service().DeleteRefreshGrant(ctx, is)
}

// ReceiveIssuedBatch processes a batch under the fixed issuance policy and its authoritative terminal decision.
// Persist the issuance after errors and retry with the same batch; observed decisions never replay events.
func (i Issuances) ReceiveIssuedBatch(ctx context.Context, is *issuance.Issuance, batch Batch) (BatchResult, error) {
	if err := i.validate(); err != nil {
		return BatchResult{}, err
	}
	result, err := i.service().ReceiveIssuedBatch(ctx, is, batch)
	return BatchResult(result), err
}

// SessionInput retains the holder's choices and approved snapshot across calls.
type SessionInput = presentation.SessionInput

// StartSession opens a session with one candidate per usable Dataset, chosen by [credential.Pick].
func (p Presentations) StartSession(ctx context.Context, req presentation.Request) (*presentation.Session, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p.requestService(req).StartSession(ctx, presentationRequest(req))
}

// RestoreSession restores a session with its saved ID and holder decisions.
// Saved selections are checked against current candidates. A saved decline
// is restored without reading credentials.
func (p Presentations) RestoreSession(ctx context.Context, req presentation.Request, in SessionInput) (*presentation.Session, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p.requestService(req).RestoreSession(ctx, presentationRequest(req), in)
}

// presentationRequest handles callers using the original Wallet request fields.
func presentationRequest(req presentation.Request) presentation.Request {
	req.ProofAudience = req.Audience()
	return req
}

// BuildPresentations prepares tokens for delivery, in selection order, from the approved snapshot of a
// session opened by StartSession or RestoreSession. It reloads each selected credential
// and checks that it still matches its query and is usable before building tokens.
//
// Before returning tokens, BuildPresentations advances each selected credential's
// LastPresented if the wallet time is later. Updates are per credential:
// an error returns no tokens but can leave timestamps advanced. The session
// stays approved so the caller can deliver the tokens and call
// [presentation.Session.Complete] with the outcome.
func (p Presentations) BuildPresentations(ctx context.Context, s *presentation.Session) ([]presentation.Presentation, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p.service().BuildPresentations(ctx, s)
}

// ValidateVerifier validates the Verifier against the wallet's presentation policy without accessing credentials.
func (p Presentations) ValidateVerifier(req presentation.Request) error {
	if err := p.validate(); err != nil {
		return err
	}
	return p.requestService(req).ValidateVerifier(req)
}

func (p Presentations) requestService(req presentation.Request) present.Service {
	service := p.service()
	if req.ProofAudience == "" {
		service.ValidateIdentifiers = validateLegacyClientIDs
		service.ValidateQuery = func(q presentation.Query) error {
			if err := dcqlsyntax.Validate(q); err != nil {
				return fmt.Errorf("%w: %w", presentation.ErrMalformed, err)
			}
			return nil
		}
	}
	return service
}

func validateLegacyClientIDs(verifier presentation.Verifier) error {
	for _, a := range verifier.Authentications {
		if id, ok := strings.CutPrefix(a.ClientID, string(a.Prefix)+":"); !ok || id == "" {
			return fmt.Errorf("%w: client_id %q does not carry prefix %s", presentation.ErrMalformed, a.ClientID, a.Prefix)
		}
	}
	return nil
}

func (p Presentations) service() present.Service {
	w := p.wallet
	service := present.Service{
		Repository: w.settings.Repository, Keys: w.settings.Keys,
		CredentialPolicy: w.settings.CredentialPolicy, PresentationPolicy: w.settings.PresentationPolicy, Now: w.settings.Now, NewID: w.settings.NewID,
		TransactionDataAlgorithms: w.transactionDataAlgorithms,
		FindFormat:                w.findFormat,
	}
	if resolver := w.issuerKeyResolvers[credential.KeyResolutionDID]; resolver != nil {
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
