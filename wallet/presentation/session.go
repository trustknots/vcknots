package presentation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
)

// Expected refusals match these sentinels with errors.Is.
var (
	ErrRefused                  = errors.New("presentation: request refused")
	ErrMalformed          error = refusalError("presentation: malformed request")
	ErrInvalidTransaction error = refusalError("presentation: invalid transaction data")
	ErrUnauthenticated    error = refusalError("presentation: verifier authentication does not fit the channel")
	ErrPrefix             error = refusalError("presentation: client identifier prefix not allowed by policy")
	ErrState                    = errors.New("presentation: operation not allowed in this state")
	ErrStale                    = errors.New("presentation: approval of a snapshot that is not current")
	ErrNotDisclosable           = errors.New("presentation: path is not a disclosable item")
	ErrUnsatisfied              = errors.New("presentation: selection does not answer the query")
)

type refusalError string

func (e refusalError) Error() string        { return string(e) }
func (e refusalError) Is(target error) bool { return target == ErrRefused }

// State is where a Session is in its lifecycle; the zero value is no state, refused by every method.
type State int

const (
	StateOpen State = iota + 1
	StateSelected
	StateApproved
	StateClosed
	StateRefused
)

// Outcome is how a StateClosed Session ended.
type Outcome int

const (
	OutcomeDelivered Outcome = iota + 1
	OutcomeDeclined
	OutcomeUndelivered
	OutcomeUnknown // the response may have reached the Verifier
)

// SessionInput retains the holder's choices and the snapshot they approved across calls.
type SessionInput struct {
	ID              string
	Selections      []Selection
	Choices         []int
	SnapshotVersion uint64
	ApprovedVersion uint64
	ConsentDigest   string // Required with ApprovedVersion. Copy from the approved Snapshot.
	DeclineReason   DeclineReason
}

// Selection answers one Credential Query; Select sets Disclosed, KeyBinding and TransactionDataAlgorithm.
type Selection struct {
	QueryID                  string
	CredentialID             credential.ID
	Disclose                 []credential.ClaimPath // Disclosure Item paths the holder chose
	Disclosed                []credential.ClaimPath // what the presentation reveals (S3)
	TransactionData          []int                  // indexes into Request.TransactionData this credential authorizes
	TransactionDataAlgorithm string
	KeyBinding               bool
}

// Snapshot is the selection a host shows and the holder approves by Version.
type Snapshot struct {
	ConsentDigest string // Binds the request, selection and consent view to this session and version.
	Version       uint64
	Request       Request
	Selections    []Selection
	Choices       []int
}

// Presentation is the token prepared for one Credential Query.
type Presentation struct {
	QueryID      string
	CredentialID credential.ID
	Disclosed    []credential.ClaimPath
	KeyBound     bool
	Token        json.RawMessage
}

// TokenInput carries an approved selection and its signing context.
// TransactionDataAlgorithm is required with TransactionData and is chosen by Session.Select.
type TokenInput struct {
	Now                      time.Time // Wallet clock at the start of this presentation.
	Raw                      []byte
	Disclose                 []credential.ClaimPath // Selection.Disclosed (S3)
	Holder                   *key.Ref               // nil when not key-bound
	HolderMethod             string                 // DID URL for jwt_vc_json and ldp_vc holder proofs; "" for JWK binding
	Audience, Nonce          string
	SessionTranscript        []byte            // Device authentication transcript, when required by the format.
	TransactionData          []TransactionData // the entries Selection.TransactionData names
	TransactionDataAlgorithm string
	Algorithms               []string // Request.Algorithms for this format
}

// View is the read model a host renders between Select and Approve.
type View struct {
	Version         uint64
	Verifier        Verifier
	Origin          string
	Items           []ViewItem
	TransactionData []TransactionData
}

// ViewItem is one credential and the claims it will reveal.
type ViewItem struct {
	QueryID, CredentialID string
	Display               []credential.Display
	Disclosed             []credential.ClaimPath
	ClaimDisplay          []credential.ClaimDisplay // labels for the whole credential; a consent screen renders Disclosed with them
}

// Presented reports presentations the Verifier received.
type Presented struct {
	SessionID, VerifierID string
	CredentialIDs         []credential.ID
}

// DeclineReason is the closed reason a holder can record when declining a request.
type DeclineReason int

const (
	DeclineReasonDenied DeclineReason = iota + 1
	DeclineReasonInvalidRequest
	DeclineReasonUnknownQuery
	DeclineReasonUnsupportedResponse
	DeclineReasonInvalidTransaction
)

// Validate validates that r is one of the defined decline reasons.
func (r DeclineReason) Validate() error {
	switch r {
	case DeclineReasonDenied, DeclineReasonInvalidRequest, DeclineReasonUnknownQuery, DeclineReasonUnsupportedResponse, DeclineReasonInvalidTransaction:
		return nil
	default:
		return fmt.Errorf("presentation: unknown decline reason %d", r)
	}
}

// Declined reports a Session the holder declined.
type Declined struct {
	SessionID string
	Reason    DeclineReason
}

// Session is the holder's side of one presentation exchange.
type Session struct {
	id                    string
	request               Request
	candidates            []Candidate
	matches               Matches
	state                 State
	outcome               Outcome
	declined              Declined
	snapshot              Snapshot
	transactionAlgorithms map[string][]string
	alwaysKeyBinding      bool
}

// NewSession returns a StateOpen Session with the identifier id answering req from cs, or why req may not be answered (S5).
// transactionAlgorithms maps query IDs to their format's supported transaction hash algorithms.
func NewSession(id string, req Request, p Policy, cs []Candidate, transactionAlgorithms map[string][]string) (*Session, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if id == "" {
		return nil, fmt.Errorf("presentation: empty session id")
	}
	if err := req.validate(p); err != nil {
		return nil, err
	}
	// Bind the effective audience to the consent snapshot, including derived audiences.
	req.ProofAudience = req.Audience()
	s := &Session{id: id, request: req.clone(), state: StateOpen, declined: Declined{SessionID: id, Reason: DeclineReasonDenied}}
	s.transactionAlgorithms = cloneSets(transactionAlgorithms)
	s.alwaysKeyBinding = p.AlwaysKeyBinding
	for i, entry := range req.TransactionData {
		if !slices.ContainsFunc(entry.CredentialIDs, func(id string) bool {
			return slices.ContainsFunc(entry.HashAlgorithms, func(algorithm string) bool {
				return slices.Contains(s.transactionAlgorithms[id], algorithm)
			})
		}) {
			return nil, fmt.Errorf("%w: transaction_data[%d] has no supported hash algorithm", ErrInvalidTransaction, i)
		}
	}
	byID := make(map[credential.ID]credential.Credential, len(cs))
	for _, c := range cs {
		id := c.Credential.ID()
		_, duplicate := byID[id]
		switch {
		case len(c.Credential.ParsedCredential().Raw()) == 0:
			return nil, fmt.Errorf("presentation: zero Credential among candidates")
		case duplicate:
			return nil, fmt.Errorf("presentation: two candidates for credential %s", id)
		}
		byID[id] = c.Credential
		if !s.request.AllowsIssuerProof(c.Credential) {
			continue
		}
		c.Authorities = cloneSets(c.Authorities)
		s.candidates = append(s.candidates, c)
	}
	s.matches = Match(s.request.Query, s.candidates)
	for i := range s.matches.Queries {
		m := &s.matches.Queries[i]
		winners := map[credential.DatasetID]credential.Credential{}
		for _, a := range m.Answers {
			c := byID[a.CredentialID]
			if best, ok := winners[c.Dataset()]; !ok || c.PrecedesForPresentation(best) {
				winners[c.Dataset()] = c
			}
		}
		m.Answers = slices.DeleteFunc(m.Answers, func(a Answer) bool {
			return winners[byID[a.CredentialID].Dataset()].ID() != a.CredentialID
		})
	}
	return s, nil
}

// NewRefusedSession builds a decline-only Session for an authenticated request with invalid parameters.
func NewRefusedSession(id string, req Request, reason DeclineReason) (*Session, error) {
	if id == "" {
		return nil, fmt.Errorf("presentation: refused session requires an id")
	}
	if err := reason.Validate(); err != nil {
		return nil, err
	}
	return &Session{id: id, request: req.clone(), state: StateRefused, declined: Declined{SessionID: id, Reason: reason}}, nil
}

// ID returns the identifier NewSession was given; a Session rebuilt from a checkpoint keeps it.
func (s *Session) ID() string { return s.id }

// Request returns the request the Session answers.
func (s *Session) Request() Request { return s.request.clone() }

// Matches returns the answers offered when the Session opened.
func (s *Session) Matches() Matches { return s.matches.clone() }

// State returns the current state.
func (s *Session) State() State { return s.state }

// Outcome returns how a StateClosed Session ended; zero before then.
func (s *Session) Outcome() Outcome { return s.outcome }

// Snapshot returns the current selection; zero before the first Select. In StateApproved it is the approved one.
func (s *Session) Snapshot() Snapshot { return s.snapshot.clone() }

// Restore rebuilds a StateOpen Session's saved selection using its current request and candidates.
func (s *Session) Restore(snapshot Snapshot) (*Session, error) {
	return s.restore(snapshot, false)
}

// RestoreApproval restores and approves a saved selection if its consent still holds.
func RestoreApproval(s *Session, snapshot Snapshot, version uint64) (*Session, error) {
	restored, err := s.restore(snapshot, true)
	if err != nil {
		return nil, err
	}
	if snapshot.ConsentDigest != restored.snapshot.ConsentDigest && snapshot.ConsentDigest != "" && !s.alwaysKeyBinding &&
		!slices.ContainsFunc(snapshot.Selections, func(sel Selection) bool { return sel.KeyBinding }) {
		// Older clients omitted the proof bits. Try the other Wallet-wide rule.
		previous := *s
		previous.alwaysKeyBinding = true
		restored, err = previous.restore(snapshot, false)
		if err != nil {
			return nil, err
		}
		restored.alwaysKeyBinding = s.alwaysKeyBinding
	}
	if snapshot.ConsentDigest != restored.snapshot.ConsentDigest {
		return nil, fmt.Errorf("%w: approved consent differs from the rebuilt session", ErrStale)
	}
	if err := restored.Approve(version); err != nil {
		return nil, err
	}
	return restored, nil
}

func (s *Session) restore(snapshot Snapshot, keepApprovedProof bool) (*Session, error) {
	if s.state != StateOpen || snapshot.Version == 0 {
		return nil, fmt.Errorf("%w: restore requires an Open Session and a selected snapshot", ErrState)
	}
	restored := *s
	restored.snapshot.Version = snapshot.Version - 1
	if err := restored.selectCredentials(snapshot.Selections, snapshot.Choices, keepApprovedProof); err != nil {
		return nil, err
	}
	return &restored, nil
}

// Select selects sels in place of any earlier selection, refusing a set that discloses beyond
// Items (S3), leaves a query unanswered or over-answered (S4), or misassigns transaction data.
// choices picks one Options index per credential_sets entry, -1 leaving an optional entry unanswered.
func (s *Session) Select(sels []Selection, choices []int) error {
	return s.selectCredentials(sels, choices, false)
}

func (s *Session) selectCredentials(sels []Selection, choices []int, keepApprovedProof bool) error {
	if s.state != StateOpen && s.state != StateSelected {
		return fmt.Errorf("%w: Select in state %d", ErrState, s.state)
	}
	if s.snapshot.Version == math.MaxUint64 {
		return fmt.Errorf("%w: snapshot version exhausted", ErrState)
	}
	if len(sels) == 0 {
		return fmt.Errorf("%w: nothing selected", ErrUnsatisfied)
	}
	out := make([]Selection, len(sels))
	answered := map[string]int{}
	assigned := make([]int, len(s.request.TransactionData))
	for i, sel := range sels {
		q, ok := s.request.Query.credential(sel.QueryID)
		if !ok {
			return fmt.Errorf("%w: no credential query %q", ErrUnsatisfied, sel.QueryID)
		}
		c, ok := s.candidate(sel.CredentialID)
		if !ok || !slices.ContainsFunc(s.matches.Queries, func(m QueryMatch) bool {
			return m.QueryID == sel.QueryID && slices.ContainsFunc(m.Answers, func(a Answer) bool {
				return a.CredentialID == sel.CredentialID
			})
		}) {
			return fmt.Errorf("%w: credential %s was not offered for %q", ErrUnsatisfied, sel.CredentialID, sel.QueryID)
		}
		if slices.ContainsFunc(sels[:i], func(o Selection) bool { return o.QueryID == sel.QueryID && o.CredentialID == sel.CredentialID }) {
			return fmt.Errorf("%w: credential %s selected twice for %q", ErrUnsatisfied, sel.CredentialID, sel.QueryID)
		}
		answered[sel.QueryID]++
		if answered[sel.QueryID] > 1 && !q.Multiple {
			return fmt.Errorf("%w: credential query %q takes one credential", ErrUnsatisfied, sel.QueryID)
		}
		var algorithms []string
		for j, td := range sel.TransactionData {
			if td < 0 || td >= len(assigned) || !slices.Contains(s.request.TransactionData[td].CredentialIDs, sel.QueryID) {
				return fmt.Errorf("%w: transaction_data[%d] cannot be authorized by %q", ErrUnsatisfied, td, sel.QueryID)
			}
			assigned[td]++
			entry := s.request.TransactionData[td]
			if j == 0 {
				algorithms = slices.Clone(entry.HashAlgorithms)
			}
			algorithms = slices.DeleteFunc(algorithms, func(algorithm string) bool {
				return !slices.Contains(entry.HashAlgorithms, algorithm) || !slices.Contains(s.transactionAlgorithms[sel.QueryID], algorithm)
			})
		}
		algorithm := ""
		if len(sel.TransactionData) > 0 {
			if len(algorithms) == 0 {
				return fmt.Errorf("%w: transaction data for %q has no common supported hash algorithm", ErrUnsatisfied, sel.QueryID)
			}
			algorithm = algorithms[0]
		}
		disclosed, err := disclosed(c.Credential.ParsedCredential(), sel.Disclose)
		if err != nil {
			return err
		}
		if !s.isAnswer(q, c, disclosed) {
			return fmt.Errorf("%w: credential %s for %q", ErrUnsatisfied, sel.CredentialID, sel.QueryID)
		}
		bind := s.request.RequiresKeyBinding(sel.QueryID, c, s.alwaysKeyBinding)
		out[i] = Selection{
			QueryID:                  sel.QueryID,
			CredentialID:             sel.CredentialID,
			Disclose:                 clonePaths(sel.Disclose),
			Disclosed:                disclosed,
			TransactionData:          slices.Clone(sel.TransactionData),
			TransactionDataAlgorithm: algorithm,
			KeyBinding:               bind || keepApprovedProof && sel.KeyBinding,
		}
	}
	if i := slices.IndexFunc(assigned, func(n int) bool { return n != 1 }); i >= 0 {
		return fmt.Errorf("%w: transaction_data[%d] is authorized by %d selections, want 1", ErrUnsatisfied, i, assigned[i])
	}
	if err := s.request.Query.checkCombinationAnswered(answered, choices); err != nil {
		return err
	}
	next := *s
	next.snapshot = Snapshot{Version: s.snapshot.Version + 1, Request: s.request.clone(), Selections: out, Choices: slices.Clone(choices)}
	next.state = StateSelected
	raw, err := jsonv2.Marshal(struct {
		SessionID string
		Snapshot  Snapshot
		View      View
	}{s.id, next.snapshot, next.view()}, jsonv2.Deterministic(true))
	if err != nil {
		return fmt.Errorf("presentation: encode consent: %w", err)
	}
	digest := sha256.Sum256(raw)
	next.snapshot.ConsentDigest = hex.EncodeToString(digest[:])
	*s = next
	return nil
}

// disclosed returns closure(disclose over Requires) ∪ Mandatory, or every top-level claim
// when the format cannot select (S3); disclose may name only Items.
func disclosed(r credential.ParsedCredential, disclose []credential.ClaimPath) ([]credential.ClaimPath, error) {
	d := r.Disclosure
	for _, p := range disclose {
		if !slices.ContainsFunc(d.Items, func(i credential.DisclosableClaim) bool { return i.Path.Equal(p) }) {
			return nil, fmt.Errorf("%w: %v", ErrNotDisclosable, p)
		}
	}
	if !d.Selectable {
		names := slices.Sorted(maps.Keys(r.Claims))
		out := make([]credential.ClaimPath, len(names))
		for i, n := range names {
			out[i] = credential.ClaimPath{n}
		}
		return out, nil
	}
	out := clonePaths(disclose)
	for i := 0; i < len(out); i++ {
		j := slices.IndexFunc(d.Items, func(item credential.DisclosableClaim) bool { return item.Path.Equal(out[i]) })
		if j < 0 {
			continue
		}
		for _, req := range d.Items[j].Requires {
			if !slices.ContainsFunc(out, req.Equal) {
				out = append(out, slices.Clone(req))
			}
		}
	}
	for _, m := range d.Mandatory {
		if !slices.ContainsFunc(out, m.Equal) {
			out = append(out, slices.Clone(m))
		}
	}
	return out, nil
}

// isAnswer reports whether the actual disclosure answers q with c under one claim set (S4).
func (s *Session) isAnswer(q CredentialQuery, c Candidate, actual []credential.ClaimPath) bool {
	if !isEligible(q, c, s.request.Query.AuthorityTypes) {
		return false
	}
	r := c.Credential.ParsedCredential()
	for _, set := range q.claimSets() {
		elements, ok := resolve(set, r.Claims)
		if !ok {
			continue
		}
		expected, err := disclosed(r, related(r.Disclosure, elements))
		if err == nil && equalPaths(actual, expected) {
			return true
		}
	}
	return false
}

// checkCombinationAnswered checks that choices cover exactly the answered queries (OpenID4VP §6.4.2).
// The holder names the options because finding a covering choice for them is NP-complete.
func (q Query) checkCombinationAnswered(answered map[string]int, choices []int) error {
	if len(choices) != len(q.CredentialSets) {
		return fmt.Errorf("%w: %d option choices for %d credential_sets entries", ErrUnsatisfied, len(choices), len(q.CredentialSets))
	}
	var chosen [][]string
	if q.CredentialSets == nil {
		all := make([]string, len(q.Credentials))
		for i, c := range q.Credentials {
			all[i] = c.ID
		}
		chosen = [][]string{all}
	}
	for i, set := range q.CredentialSets {
		switch o := choices[i]; {
		case o == -1 && !set.Required:
		case o < 0 || o >= len(set.Options):
			return fmt.Errorf("%w: credential_sets[%d] has no option %d", ErrUnsatisfied, i, o)
		default:
			chosen = append(chosen, set.Options[o])
		}
	}
	inChosen := map[string]bool{}
	for _, option := range chosen {
		for _, id := range option {
			if answered[id] == 0 {
				return fmt.Errorf("%w: credential query %q of a chosen option is not answered", ErrUnsatisfied, id)
			}
			inChosen[id] = true
		}
	}
	for id := range answered {
		if !inChosen[id] {
			return fmt.Errorf("%w: credential query %q is answered outside every chosen option", ErrUnsatisfied, id)
		}
	}
	return nil
}

func (s *Session) candidate(id credential.ID) (Candidate, bool) {
	i := slices.IndexFunc(s.candidates, func(c Candidate) bool { return c.Credential.ID() == id })
	if i < 0 {
		return Candidate{}, false
	}
	return s.candidates[i], true
}

// View returns the read model of the current selection.
func (s *Session) View() (View, error) {
	if s.state != StateSelected && s.state != StateApproved {
		return View{}, fmt.Errorf("%w: View in state %d", ErrState, s.state)
	}
	return s.view(), nil
}

func (s *Session) view() View {
	v := View{
		Version:         s.snapshot.Version,
		Verifier:        s.request.clone().Verifier,
		Origin:          s.request.Origin,
		TransactionData: s.request.clone().TransactionData,
	}
	for _, sel := range s.snapshot.Selections {
		c, _ := s.candidate(sel.CredentialID) // Select stores only candidates
		labels := c.Credential.Verification().ClaimDisplay
		if len(labels) == 0 {
			labels = c.Credential.Issuance().ClaimDisplay
		}
		v.Items = append(v.Items, ViewItem{
			QueryID:      sel.QueryID,
			CredentialID: string(sel.CredentialID),
			Display:      c.Credential.Display(),
			Disclosed:    clonePaths(sel.Disclosed),
			ClaimDisplay: labels,
		})
	}
	return v
}

// Approve approves the snapshot of version, which must be the current one (S1).
func (s *Session) Approve(version uint64) error {
	if s.state != StateSelected {
		return fmt.Errorf("%w: Approve in state %d", ErrState, s.state)
	}
	if version != s.snapshot.Version {
		return fmt.Errorf("%w: version %d, current %d", ErrStale, version, s.snapshot.Version)
	}
	s.state = StateApproved
	return nil
}

// ApprovedSelections returns the approved selections in their chosen order.
func (s *Session) ApprovedSelections() ([]Selection, error) {
	if s.state != StateApproved {
		return nil, fmt.Errorf("%w: ApprovedSelections in state %d", ErrState, s.state)
	}
	return cloneSelections(s.snapshot.Selections), nil
}

// Decline declines the request with a reason, defaulting to DeclineReasonDenied or the refused request's suggested reason.
func (s *Session) Decline(reason DeclineReason) (Declined, error) {
	if s.state != StateOpen && s.state != StateSelected && s.state != StateApproved && s.state != StateRefused {
		return Declined{}, fmt.Errorf("%w: Decline in state %d", ErrState, s.state)
	}
	if reason == 0 {
		reason = s.declined.Reason
	}
	if err := reason.Validate(); err != nil {
		return Declined{}, err
	}
	s.declined.Reason = reason
	s.state, s.outcome = StateClosed, OutcomeDeclined
	return s.declined, nil
}

// Declined returns the decline decision recorded by Decline.
func (s *Session) Declined() (Declined, error) {
	if s.state != StateClosed || s.outcome != OutcomeDeclined {
		return Declined{}, fmt.Errorf("%w: no decline decision", ErrState)
	}
	return s.declined, nil
}

// Complete completes a StateApproved Session with the delivery outcome o; it reports Presented only for OutcomeDelivered.
func (s *Session) Complete(o Outcome) (*Presented, error) {
	if s.state != StateApproved {
		return nil, fmt.Errorf("%w: Complete in state %d", ErrState, s.state)
	}
	if o != OutcomeDelivered && o != OutcomeUndelivered && o != OutcomeUnknown {
		return nil, fmt.Errorf("presentation: outcome %d is not a delivery outcome", o)
	}
	s.state, s.outcome = StateClosed, o
	if o != OutcomeDelivered {
		return nil, nil
	}
	ev := &Presented{SessionID: s.id, VerifierID: s.request.VerifierID()}
	for _, sel := range s.snapshot.Selections {
		if !slices.Contains(ev.CredentialIDs, sel.CredentialID) {
			ev.CredentialIDs = append(ev.CredentialIDs, sel.CredentialID)
		}
	}
	return ev, nil
}

func (s Snapshot) clone() Snapshot {
	s.Request = s.Request.clone()
	s.Selections = cloneSelections(s.Selections)
	s.Choices = slices.Clone(s.Choices)
	return s
}

func cloneSelections(selections []Selection) []Selection {
	out := slices.Clone(selections)
	for i, sel := range out {
		sel.Disclose, sel.Disclosed = clonePaths(sel.Disclose), clonePaths(sel.Disclosed)
		sel.TransactionData = slices.Clone(sel.TransactionData)
		out[i] = sel
	}
	return out
}
