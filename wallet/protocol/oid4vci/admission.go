package oid4vci

import (
	"context"
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/issuance"
)

// admissionOperations is the Wallet capability an admitted Flow needs: the
// Repository decides each check with its own clock, and the children of the
// Flow begin under the same admission.
type admissionOperations interface {
	UpdateAdmissionStatus(context.Context, issuance.AdmissionRef) (wallet.AdmissionResult, error)
	BeginAdmitted(context.Context, issuance.AdmissionRef, string, []string) (*issuance.Issuance, error)
	BeginRefreshAdmitted(context.Context, issuance.AdmissionRef) (*issuance.Issuance, wallet.RefreshGrant, error)
	ReserveTarget(context.Context, wallet.TargetRequest) (wallet.TargetDecision, error)
	ClaimTargetDispatch(context.Context, issuance.AdmissionRef, wallet.TargetAt, uint64, wallet.TargetOperation, string) (wallet.ClaimOutcome, wallet.TargetSlot, error)
	RecordTargetOutcome(context.Context, issuance.AdmissionRef, wallet.TargetAt, uint64, string, wallet.TargetOutcome) (wallet.TargetSlot, error)
	AdvanceTarget(context.Context, issuance.AdmissionRef, wallet.TargetAt, *issuance.Record) (wallet.TargetDecision, error)
}

// effectGate runs before every external effect of an admitted Flow; nil on
// a Flow without an admission.
type effectGate func(context.Context) error

func (g effectGate) checkBeforeEffect(ctx context.Context) error {
	if g == nil {
		return nil
	}
	return g(ctx)
}

// admitted checks an admission of kind once and returns the gate every
// later effect of the Flow passes, and the admission's grant ID: an initial
// admission reserved it, and only it can become the Flow's shared grant.
func (c *Client) admitted(ctx context.Context, ref issuance.AdmissionRef, kind wallet.AdmissionKind) (*issuance.Admitted, effectGate, string, error) {
	operations, ok := c.issuances.(admissionOperations)
	if !ok {
		return nil, nil, "", fmt.Errorf("%w: oid4vci: the issuance operations do not decide admissions", wallet.ErrConfig)
	}
	result, err := operations.UpdateAdmissionStatus(ctx, ref)
	if err != nil {
		return nil, nil, "", err
	}
	if result.Admission.Kind != kind {
		return nil, nil, "", fmt.Errorf("%w: the admission is of another kind", ErrState)
	}
	admitted := &issuance.Admitted{Ref: ref, Deadline: result.Admission.Deadline}
	if err := admitted.Validate(); err != nil {
		return nil, nil, "", err
	}
	gate := func(ctx context.Context) error {
		_, err := operations.UpdateAdmissionStatus(ctx, ref)
		return err
	}
	return admitted, gate, result.Admission.GrantID, nil
}

// ReceiveOfferAdmitted is [Client.ReceiveOffer] under an initial admission the
// host allocated before any issuer work. The Flow checks the admission
// before each request, signature and key allocation, its credential
// Issuances begin under it, and it has no checkpoint until a successor
// checkpoint revision carries the admission.
func (c *Client) ReceiveOfferAdmitted(ctx context.Context, offerURL string, ref issuance.AdmissionRef) (*Flow, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	admitted, gate, grantID, err := c.admitted(ctx, ref, wallet.AdmissionInitial)
	if err != nil {
		return nil, err
	}
	f, err := c.receiveOfferURL(ctx, offerURL, gate)
	if err != nil {
		return nil, err
	}
	f.admission, f.gate, f.reservedGrant = admitted, gate, grantID
	return f, nil
}

// BeginIssuanceAdmitted is [Client.BeginIssuance] under an initial admission,
// with the checks of [Client.ReceiveOfferAdmitted].
func (c *Client) BeginIssuanceAdmitted(ctx context.Context, r IssuanceRequest, ref issuance.AdmissionRef) (*Flow, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	admitted, gate, grantID, err := c.admitted(ctx, ref, wallet.AdmissionInitial)
	if err != nil {
		return nil, err
	}
	f, err := c.receiveOffer(ctx, offer{CredentialIssuer: r.CredentialIssuer, ConfigurationIDs: r.ConfigurationIDs}, gate)
	if err != nil {
		return nil, err
	}
	f.admission, f.gate, f.reservedGrant = admitted, gate, grantID
	return f, nil
}

func (f *Flow) admissions() (admissionOperations, error) {
	operations, ok := f.client.issuances.(admissionOperations)
	if !ok {
		return nil, fmt.Errorf("%w: oid4vci: the issuance operations do not decide admissions", wallet.ErrConfig)
	}
	return operations, nil
}

// beginChild begins the Issuance for the current target. Under an
// admission the child begins under it and the Repository reserves it for
// the target's occurrence, pinning the Flow's plan on the first one.
func (f *Flow) beginChild(ctx context.Context, types []string) (*issuance.Issuance, error) {
	if f.admission == nil {
		return f.client.issuances.Begin(f.metadata.CredentialIssuer, types)
	}
	operations, err := f.admissions()
	if err != nil {
		return nil, err
	}
	is, err := operations.BeginAdmitted(ctx, f.admission.Ref, f.metadata.CredentialIssuer, types)
	if err != nil {
		return nil, err
	}
	if err := f.reserve(ctx, is); err != nil {
		return nil, err
	}
	return is, nil
}

// reserve has the Repository reserve is for the current occurrence, pinning
// the Flow's plan on the first one. A refresh reserves its one child before
// its token request.
func (f *Flow) reserve(ctx context.Context, is *issuance.Issuance) error {
	operations, err := f.admissions()
	if err != nil {
		return err
	}
	candidate := is.Record()
	digest, err := candidate.Policy.Digest()
	if err != nil {
		return err
	}
	resolution, err := operations.ReserveTarget(ctx, wallet.TargetRequest{
		Ref: f.admission.Ref, FlowID: f.id, Entry: wallet.EntryRequest, Plan: f.plan(digest, candidate.Types),
		Observed: wallet.TargetAt{Position: f.targetIndex}, Candidate: &candidate,
	})
	if err != nil {
		return err
	}
	if err := f.proceed(ctx, resolution); err != nil {
		return err
	}
	if resolution.Position != f.targetIndex || resolution.Slot.Child.ID != is.ID() || resolution.Action != wallet.ActionRequest {
		return fmt.Errorf("%w: the occurrence belongs to another child", wallet.ErrConflict)
	}
	f.targetAttempt, f.targetDispatch = resolution.Slot.Attempt, ""
	return nil
}

// plan is the Flow's verified request targets as the Repository pins them.
// A target states the types its child begins with: an offer's child begins
// with the configuration's, a refresh child with the stored credential's.
func (f *Flow) plan(digest string, refreshTypes []string) []wallet.Target {
	plan := make([]wallet.Target, len(f.targets))
	for n, t := range f.targets {
		config := f.metadata.Configurations[t.ConfigurationID]
		target := wallet.Target{Issuer: f.metadata.CredentialIssuer, Configuration: t.ConfigurationID, Kind: wallet.SelectorConfiguration, Selector: t.ConfigurationID, Format: config.Format, PolicyDigest: digest}
		if t.Identifier != "" {
			target.Kind, target.Selector = wallet.SelectorIdentifier, t.Identifier
		}
		if config.Format == "mso_mdoc" {
			target.Types = []string{config.DocType}
		}
		if f.refresh != nil {
			target.Types = slices.Clone(refreshTypes)
		}
		plan[n] = target
	}
	return plan
}

// proceed maps a resolution that does not permit the call to act.
func (f *Flow) proceed(ctx context.Context, resolution wallet.TargetDecision) error {
	switch {
	case resolution.Disposition == wallet.TargetContinue && resolution.Slot != nil:
		return nil
	case resolution.Reason == wallet.ReasonExpired:
		return f.expired(ctx)
	default:
		return fmt.Errorf("%w: the admission holds the target (reason %d)", ErrState, resolution.Reason)
	}
}

// expired returns the Wallet's own error for an admission whose expiry the
// Repository committed.
func (f *Flow) expired(ctx context.Context) error {
	if err := f.gate.checkBeforeEffect(ctx); err != nil {
		return err
	}
	return fmt.Errorf("%w: the admission expired", ErrState)
}

func (f *Flow) at() wallet.TargetAt {
	return wallet.TargetAt{Position: f.targetIndex, Child: f.issuance.ID()}
}

// claimSend fences the next credential request or deferred poll of the
// current child: only a fresh grant permits the send. The Repository refuses
// a claim while a granted send has no recorded answer, so a send whose
// answer is unknown is never repeated.
func (f *Flow) claimSend(ctx context.Context, operation wallet.TargetOperation) error {
	if f.admission == nil {
		return nil
	}
	operations, err := f.admissions()
	if err != nil {
		return err
	}
	dispatch := f.client.options.NewToken()
	outcome, slot, err := operations.ClaimTargetDispatch(ctx, f.admission.Ref, f.at(), f.targetAttempt, operation, dispatch)
	if err != nil {
		return err
	}
	switch outcome {
	case wallet.ClaimGranted:
		f.targetAttempt, f.targetDispatch = slot.Attempt, dispatch
		return nil
	case wallet.ClaimExpired:
		return f.expired(ctx)
	default:
		return fmt.Errorf("%w: the admission permits no send now (claim %d)", ErrState, outcome)
	}
}

// answer binds the issuer's answer to the attempt that sent it.
func (f *Flow) answer(ctx context.Context, outcome wallet.TargetOutcome) error {
	if f.admission == nil || f.targetDispatch == "" {
		return nil
	}
	operations, err := f.admissions()
	if err != nil {
		return err
	}
	if _, err := operations.RecordTargetOutcome(ctx, f.admission.Ref, f.at(), f.targetAttempt, f.targetDispatch, outcome); err != nil {
		return err
	}
	f.targetDispatch = ""
	return nil
}

// advanceTarget moves the admission past the current child once its End
// is durable; the next child is reserved when it begins.
func (f *Flow) advanceTarget(ctx context.Context, ended issuance.ID) error {
	if f.admission == nil {
		return nil
	}
	operations, err := f.admissions()
	if err != nil {
		return err
	}
	resolution, err := operations.AdvanceTarget(ctx, f.admission.Ref, wallet.TargetAt{Position: f.targetIndex, Child: ended}, nil)
	if err != nil {
		return err
	}
	if resolution.Position != f.targetIndex+1 {
		return fmt.Errorf("%w: the admission did not advance past the child (reason %d)", ErrState, resolution.Reason)
	}
	return nil
}

// BeginRefreshAdmitted is [Client.BeginRefresh] under a refresh admission the host
// allocated for the Dataset. The Flow checks the admission before each
// effect, settles the rotation through the admission's receipt at the
// version it captured, and keeps a refused grant until it is deleted
// explicitly.
func (c *Client) BeginRefreshAdmitted(ctx context.Context, ref issuance.AdmissionRef) (*Flow, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	admitted, gate, _, err := c.admitted(ctx, ref, wallet.AdmissionRefresh)
	if err != nil {
		return nil, err
	}
	// admitted already required the capability.
	operations, ok := c.issuances.(admissionOperations)
	if !ok {
		return nil, fmt.Errorf("%w: oid4vci: the issuance operations do not decide admissions", wallet.ErrConfig)
	}
	begin := func(ctx context.Context) (*issuance.Issuance, wallet.RefreshGrant, error) {
		return operations.BeginRefreshAdmitted(ctx, ref)
	}
	return c.refresh(ctx, begin, admitted, gate)
}

// Admission returns the admission the Flow runs under, if any.
func (f *Flow) Admission() (issuance.Admitted, bool) {
	if f == nil || f.admission == nil {
		return issuance.Admitted{}, false
	}
	return *f.admission, true
}
