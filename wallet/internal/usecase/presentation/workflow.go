package presentation

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage"
)

// Repository reads credentials and persists the time they were presented.
type Repository interface {
	storage.RecordUpdater
	List(context.Context) ([]credential.Record, error)
	ReserveKeyUse(context.Context, string) (func(), error)
}

// Format presents credentials in one registered format.
// RequiresHolderBinding reports whether every presentation needs a holder proof.
type Format interface {
	CreatePresentation(ctx context.Context, in presentation.TokenInput, sign format.HolderSigner) (presentation.Presentation, error)
	RequiresHolderBinding() bool
}

// Service coordinates presentations using the ports supplied by the Wallet.
type Service struct {
	Repository                Repository
	Signer                    key.Signer
	CredentialPolicy          credential.Policy
	PresentationPolicy        presentation.Policy
	Now                       func() time.Time
	NewID                     func() string
	TransactionDataAlgorithms map[string][]string
	// RestoreCredential returns the restored record and the format that parsed it.
	RestoreCredential func(context.Context, credential.Record) (credential.Credential, Format, error)
	ResolveHolderDID  func(context.Context, credential.ResolveRequest) (credential.ResolvedKeys, error)
}

// BeginSession begins a session with one usable matching instance per query and Dataset.
func (p Service) BeginSession(ctx context.Context, req presentation.Request) (*presentation.Session, error) {
	return p.begin(ctx, req, p.NewID())
}

// RestoreSession rebuilds a session with its saved ID and holder decisions.
// Saved selections are checked against current candidates. A saved decline
// is restored without reading credentials.
func (p Service) RestoreSession(ctx context.Context, req presentation.Request, in presentation.SessionInput) (*presentation.Session, error) {
	if in.ID == "" || (len(in.Selections) == 0) != (in.SnapshotVersion == 0) {
		return nil, fmt.Errorf("%w: incomplete saved session", presentation.ErrState)
	}
	var s *presentation.Session
	var err error
	if in.DeclineReason != 0 {
		if len(in.Selections) != 0 || in.ApprovedVersion != 0 {
			return nil, fmt.Errorf("%w: declined session carries a selection", presentation.ErrState)
		}
		s, err = presentation.NewSession(in.ID, req, p.PresentationPolicy, nil, p.transactionAlgorithms(req.Query))
	} else {
		if in.ApprovedVersion != 0 {
			if err := p.PresentationPolicy.CheckVerifierAllowed(req); err != nil {
				return nil, fmt.Errorf("%w: approved request: %w", presentation.ErrStale, err)
			}
			if len(in.Selections) == 0 {
				return nil, fmt.Errorf("%w: approved session lacks selections", presentation.ErrStale)
			}
		}
		s, err = p.begin(ctx, req, in.ID)
	}
	if err != nil {
		return nil, err
	}
	if len(in.Selections) > 0 {
		snapshot := presentation.Snapshot{Version: in.SnapshotVersion, Selections: in.Selections, Choices: in.Choices, ConsentDigest: in.ConsentDigest}
		if in.ApprovedVersion != 0 {
			s, err = presentation.RestoreApproval(s, snapshot, in.ApprovedVersion)
		} else {
			s, err = s.Restore(snapshot)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: saved selection: %w", presentation.ErrStale, err)
		}
	}
	if in.DeclineReason != 0 {
		if _, err := s.Decline(in.DeclineReason); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (p Service) begin(ctx context.Context, req presentation.Request, id string) (*presentation.Session, error) {
	algorithms := p.transactionAlgorithms(req.Query)
	if _, err := presentation.NewSession(id, req, p.PresentationPolicy, nil, algorithms); err != nil {
		return nil, err
	}
	records, err := p.Repository.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin presentation: list credentials: %w", err)
	}
	var candidates []presentation.Candidate
	for _, record := range records {
		c, f, err := p.RestoreCredential(ctx, record)
		if err != nil {
			return nil, fmt.Errorf("begin presentation: restore credential %s: %w", credential.IDFromRaw(record.Raw), err)
		}
		candidate := presentationCandidate(c, f)
		if !req.AllowsIssuerProof(c) || candidate.RequireKeyBinding && (p.Signer == nil || c.BoundKey() == "") {
			continue
		}
		candidates = append(candidates, candidate)
	}
	now := p.Now()
	candidates = slices.DeleteFunc(candidates, func(c presentation.Candidate) bool {
		return c.Credential.CheckUsable(now, p.CredentialPolicy) != nil
	})
	slices.SortStableFunc(candidates, func(a, b presentation.Candidate) int {
		return cmp.Compare(a.Credential.Dataset(), b.Credential.Dataset())
	})
	return presentation.NewSession(id, req, p.PresentationPolicy, candidates, algorithms)
}

func (p Service) transactionAlgorithms(query presentation.Query) map[string][]string {
	algorithms := map[string][]string{}
	for _, q := range query.Credentials {
		algorithms[q.ID] = p.TransactionDataAlgorithms[q.Format]
	}
	return algorithms
}

func presentationCandidate(c credential.Credential, f Format) presentation.Candidate {
	return presentation.Candidate{Credential: c, RequireKeyBinding: f.RequiresHolderBinding()}
}

type preparedCredential struct {
	value        credential.Credential
	format       Format
	addedVersion uint64
	queries      []string
}

// CreateTokens builds tokens in selection order from the approved snapshot of a
// session from BeginSession or RestoreSession. It reloads each selected credential
// and checks that it still matches its query and is usable before building tokens.
//
// Before returning tokens, it records the token preparation time and verifies that
// all selected credentials were still usable at the end of those writes.
// Updates are per credential:
// an error returns no tokens but can leave timestamps advanced. The session
// stays approved so the caller can deliver the tokens and call
// [presentation.Session.Complete] with the outcome.
func (p Service) CreateTokens(ctx context.Context, s *presentation.Session) ([]presentation.Presentation, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil session", presentation.ErrState)
	}
	if s.State() != presentation.StateApproved {
		return nil, fmt.Errorf("%w: prepare presentations in state %d", presentation.ErrState, s.State())
	}
	snapshot := s.Snapshot()
	if err := p.PresentationPolicy.CheckVerifierAllowed(snapshot.Request); err != nil {
		return nil, fmt.Errorf("%w: approved request: %w", presentation.ErrStale, err)
	}
	now := p.Now()
	prepared := make(map[credential.ID]preparedCredential, len(snapshot.Selections))
	ids := make([]credential.ID, 0, len(snapshot.Selections))
	for _, sel := range snapshot.Selections {
		input, exists := prepared[sel.CredentialID]
		if !exists {
			record, err := p.Repository.Get(ctx, sel.CredentialID)
			if err != nil {
				return nil, fmt.Errorf("present credential %s: %w", sel.CredentialID, err)
			}
			c, f, err := p.RestoreCredential(ctx, record)
			if err != nil {
				return nil, fmt.Errorf("present query %s: credential %s: %w", sel.QueryID, sel.CredentialID, err)
			}
			input = preparedCredential{value: c, format: f, addedVersion: record.AddedVersion}
			ids = append(ids, sel.CredentialID)
		}
		if input.value.ID() != sel.CredentialID {
			return nil, fmt.Errorf("present query %s: selected credential %s, restored credential %s: %w: restored credential does not match selection", sel.QueryID, sel.CredentialID, input.value.ID(), credential.ErrMalformed)
		}
		candidate := presentationCandidate(input.value, input.format)
		if !sel.KeyBinding && snapshot.Request.RequiresKeyBinding(sel.QueryID, candidate, p.PresentationPolicy.AlwaysKeyBinding) {
			return nil, fmt.Errorf("%w: query %q now requires a holder proof for credential %s", presentation.ErrStale, sel.QueryID, sel.CredentialID)
		}
		input.queries = append(input.queries, sel.QueryID)
		prepared[sel.CredentialID] = input
	}
	if p.Signer == nil && slices.ContainsFunc(snapshot.Selections, func(sel presentation.Selection) bool { return sel.KeyBinding }) {
		return nil, fmt.Errorf("%w: key-bound presentation without a key store", errconfig.ErrConfig)
	}
	for _, id := range ids {
		input := prepared[id]
		if err := p.checkEligibility(presentationCandidate(input.value, input.format), snapshot.Request, input.queries, now); err != nil {
			return nil, err
		}
	}
	var out []presentation.Presentation
	for _, sel := range snapshot.Selections {
		input := prepared[sel.CredentialID]
		c, f := input.value, input.format
		r := c.ParsedCredential()
		in := presentation.TokenInput{
			Now: now, Raw: r.Raw(), Disclose: sel.Disclosed,
			Audience: snapshot.Request.Audience(), Nonce: snapshot.Request.Nonce,
			SessionTranscript:        snapshot.Request.SessionTranscript,
			Algorithms:               snapshot.Request.Algorithms[r.Format],
			TransactionDataAlgorithm: sel.TransactionDataAlgorithm,
		}
		if sel.KeyBinding {
			var err error
			in.Holder, in.HolderMethod, err = p.resolveHolder(ctx, c, credential.VerificationTime{Now: now, ClockSkew: p.CredentialPolicy.ClockSkew})
			if err != nil {
				return nil, fmt.Errorf("present holder: %w", err)
			}
		}
		for _, index := range sel.TransactionData {
			in.TransactionData = append(in.TransactionData, snapshot.Request.TransactionData[index])
		}
		result, err := p.presentCredential(ctx, f, in)
		if err != nil {
			return nil, fmt.Errorf("present credential %s: %w", sel.CredentialID, err)
		}
		result.QueryID, result.CredentialID = sel.QueryID, sel.CredentialID
		out = append(out, result)
	}
	written := make([]uint64, len(ids))
	for i, id := range ids {
		input := prepared[id]
		record, err := storage.UpdateRecord(ctx, p.Repository, id, func(record *credential.Record) error {
			if err := p.checkPresentationRecord(*record, input, snapshot.Request, p.Now()); err != nil {
				return err
			}
			if now.After(record.LastPresentationPreparedAt) {
				record.LastPresentationPreparedAt = now
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		written[i] = record.Version
	}
	// Store versions never repeat. Unchanged versions establish a common state
	// at the end of the write loop, without a repository-wide read.
	checkedAt := p.Now()
	for i, id := range ids {
		record, err := p.Repository.Get(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("confirm presented credential %s: %w", id, err)
		}
		input := prepared[id]
		if err := p.checkPresentationRecord(record, input, snapshot.Request, checkedAt); err != nil {
			return nil, err
		}
		if record.Version != written[i] {
			return nil, fmt.Errorf("%w: credential %s changed during presentation", presentation.ErrStale, id)
		}
	}
	return out, nil
}

func (p Service) presentCredential(ctx context.Context, f Format, input presentation.TokenInput) (presentation.Presentation, error) {
	var sign format.HolderSigner
	if input.Holder != nil {
		holder := *input.Holder
		release, err := p.Repository.ReserveKeyUse(ctx, holder.ID)
		if err != nil {
			return presentation.Presentation{}, fmt.Errorf("reserve presentation key: %w", err)
		}
		defer release()
		sign = holder.Signer(p.Signer)
	}
	return f.CreatePresentation(ctx, input, sign)
}

func (p Service) checkPresentationRecord(record credential.Record, input preparedCredential, request presentation.Request, now time.Time) error {
	if record.AddedVersion != input.addedVersion {
		return fmt.Errorf("%w: credential %s was replaced during presentation", presentation.ErrStale, input.value.ID())
	}
	current, err := credential.Restore(record, input.value.ParsedCredential())
	if err != nil {
		return fmt.Errorf("restore presented credential %s: %w", input.value.ID(), err)
	}
	return p.checkEligibility(presentationCandidate(current, input.format), request, input.queries, now)
}

func (p Service) checkEligibility(candidate presentation.Candidate, request presentation.Request, queries []string, now time.Time) error {
	c := candidate.Credential
	matches := presentation.Match(request.Query, []presentation.Candidate{candidate})
	proofAllowed := request.AllowsIssuerProof(c)
	for _, query := range queries {
		if !proofAllowed || !slices.ContainsFunc(matches.Queries, func(m presentation.QueryMatch) bool {
			return m.QueryID == query && len(m.Answers) > 0
		}) {
			return fmt.Errorf("present query %s: selected credential %s: %w: restored credential does not match selection", query, c.ID(), credential.ErrMalformed)
		}
	}
	if err := c.CheckUsable(now, p.CredentialPolicy); err != nil {
		return fmt.Errorf("present credential %s: %w", c.ID(), err)
	}
	return nil
}
