package present

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/usecase/inventory"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage"
)

// Repository reads credentials and persists the time they were presented.
type Repository interface {
	storage.RecordUpdater
	List(context.Context) ([]credential.Record, error)
}

// Service coordinates presentations using the ports supplied by the Wallet.
type Service struct {
	Repository                Repository
	ValidateIdentifiers       func(presentation.Verifier) error
	ValidateQuery             func(presentation.Query) error
	Keys                      key.Store
	CredentialPolicy          credential.Policy
	PresentationPolicy        presentation.Policy
	Now                       func() time.Time
	NewID                     func() string
	TransactionDataAlgorithms map[string][]string
	FindFormat                func(string) format.Format
	ResolveHolderDID          func(context.Context, credential.ResolveRequest) (credential.IssuerKey, error)
}

// StartSession opens a session with one candidate per usable Dataset, chosen by [credential.Pick].
func (p Service) StartSession(ctx context.Context, req presentation.Request) (*presentation.Session, error) {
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
		if err == nil {
			err = p.validateRequest(req)
		}
	} else {
		s, err = p.begin(ctx, req, in.ID)
	}
	if err != nil {
		return nil, err
	}
	if len(in.Selections) > 0 {
		s, err = s.Restore(presentation.Snapshot{Version: in.SnapshotVersion, Selections: in.Selections, Choices: in.Choices})
		if err != nil {
			return nil, fmt.Errorf("%w: saved selection: %w", presentation.ErrStale, err)
		}
	}
	if in.ApprovedVersion != 0 {
		if in.ConsentDigest == "" || in.ConsentDigest != s.Snapshot().ConsentDigest {
			return nil, fmt.Errorf("%w: approved consent differs from the rebuilt session", presentation.ErrStale)
		}
		if err := s.Approve(in.ApprovedVersion); err != nil {
			return nil, err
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
	if err := p.validateRequest(req); err != nil {
		return nil, err
	}
	records, err := p.Repository.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin presentation: list credentials: %w", err)
	}
	groups := make(map[credential.DatasetID][]credential.Credential)
	for _, record := range records {
		c, _, err := p.restore(ctx, record)
		if err != nil {
			return nil, fmt.Errorf("begin presentation: restore credential %s: %w", credential.IDFromRaw(record.Raw), err)
		}
		groups[c.Dataset()] = append(groups[c.Dataset()], c)
	}
	now := p.Now()
	var candidates []presentation.Candidate
	for _, dataset := range slices.Sorted(maps.Keys(groups)) {
		if c, ok := credential.Pick(groups[dataset], dataset, now, p.CredentialPolicy); ok {
			candidates = append(candidates, presentation.Candidate{Credential: c})
		}
	}
	return presentation.NewSession(id, req, p.PresentationPolicy, candidates, algorithms)
}

func (p Service) transactionAlgorithms(query presentation.Query) map[string][]string {
	algorithms := map[string][]string{}
	for _, q := range query.Credentials {
		algorithms[q.ID] = p.TransactionDataAlgorithms[q.Format]
	}
	return algorithms
}

// BuildPresentations builds tokens in selection order from the approved snapshot of a
// session opened by Begin or BeginSession. It reloads each selected credential
// and checks that it still matches its query and is usable before building tokens.
//
// Before returning tokens, Present advances each selected credential's
// LastPresented if the wallet time is later. Updates are per credential:
// an error returns no tokens but can leave timestamps advanced. The session
// stays approved so the caller can deliver the tokens and call
// [presentation.Session.Complete] with the outcome.
func (p Service) BuildPresentations(ctx context.Context, s *presentation.Session) ([]presentation.Presentation, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil session", presentation.ErrState)
	}
	if _, err := s.Presentations(); err != nil {
		return nil, err
	}
	snapshot := s.Snapshot()
	now := p.Now()
	cs := make([]struct {
		credential.Credential
		format       format.Format
		addedVersion uint64
	}, len(snapshot.Selections))
	for i, sel := range snapshot.Selections {
		if sel.KeyBinding && p.Keys == nil {
			return nil, fmt.Errorf("%w: key-bound presentation without a key store", errconfig.ErrConfig)
		}
		record, err := p.Repository.Get(ctx, sel.CredentialID)
		if err != nil {
			return nil, fmt.Errorf("present credential %s: %w", sel.CredentialID, err)
		}
		c, f, err := p.restore(ctx, record)
		if err != nil {
			return nil, fmt.Errorf("present query %s: credential %s: %w", sel.QueryID, sel.CredentialID, err)
		}
		matches := presentation.Match(snapshot.Request.Query, []presentation.Candidate{{Credential: c}})
		if !slices.ContainsFunc(matches.Queries, func(m presentation.QueryMatch) bool {
			return m.QueryID == sel.QueryID && slices.ContainsFunc(m.Answers, func(a presentation.Answer) bool {
				return a.CredentialID == sel.CredentialID
			})
		}) {
			return nil, fmt.Errorf("present query %s: selected credential %s, restored credential %s: %w: restored credential does not match selection", sel.QueryID, sel.CredentialID, c.ID(), credential.ErrMalformed)
		}
		if err := c.CheckUsable(now, p.CredentialPolicy); err != nil {
			return nil, fmt.Errorf("present credential %s: %w", sel.CredentialID, err)
		}
		cs[i].Credential, cs[i].format, cs[i].addedVersion = c, f, record.AddedVersion
	}
	var out []presentation.Presentation
	for i, sel := range snapshot.Selections {
		c, f := cs[i].Credential, cs[i].format
		r := c.ParsedCredential()
		in := presentation.PresentInput{
			Raw: r.Raw(), Disclose: sel.Disclosed,
			Audience: snapshot.Request.Audience(), Nonce: snapshot.Request.Nonce,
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
		result, err := f.Present(ctx, in, p.Keys)
		if err != nil {
			return nil, fmt.Errorf("present credential %s: %w", sel.CredentialID, err)
		}
		result.QueryID, result.CredentialID = sel.QueryID, sel.CredentialID
		out = append(out, result)
	}
	for i, sel := range snapshot.Selections {
		if _, err := storage.UpdateRecord(ctx, p.Repository, sel.CredentialID, func(record *credential.Record) error {
			if record.AddedVersion != cs[i].addedVersion {
				return fmt.Errorf("%w: credential %s was replaced during presentation", presentation.ErrStale, sel.CredentialID)
			}
			if now.After(record.LastPresented) {
				record.LastPresented = now
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (p Service) restore(ctx context.Context, record credential.Record) (credential.Credential, format.Format, error) {
	f := p.FindFormat(record.Format)
	if f == nil {
		return credential.Credential{}, nil, fmt.Errorf("%w: no format for %q", errconfig.ErrConfig, record.Format)
	}
	c, err := inventory.RestoreWithFormat(ctx, record, f)
	return c, f, err
}

func (p Service) validateRequest(req presentation.Request) error {
	if p.ValidateIdentifiers != nil {
		if err := p.ValidateIdentifiers(req.Verifier); err != nil {
			return err
		}
	}
	if p.ValidateQuery != nil {
		return p.ValidateQuery(req.Query)
	}
	return nil
}

// ValidateVerifier validates the Verifier against the wallet's presentation policy without accessing credentials.
func (p Service) ValidateVerifier(req presentation.Request) error {
	if err := p.PresentationPolicy.ValidateVerifier(req); err != nil {
		return err
	}
	if p.ValidateIdentifiers != nil {
		return p.ValidateIdentifiers(req.Verifier)
	}
	return nil
}
