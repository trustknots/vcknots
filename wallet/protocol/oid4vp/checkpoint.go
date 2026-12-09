package oid4vp

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
)

const (
	checkpointVersion = "1.0.0"
	checkpointLimit   = 4 * requestObjectLimit
)

type requestInput struct {
	DCAPI         *DCAPIInvocation `json:"dcapi,omitempty"`
	Invocation    string           `json:"invocation"`
	RequestObject string           `json:"request_object,omitempty"`
	WalletNonce   string           `json:"wallet_nonce,omitempty"`
}

func (i requestInput) validate() error {
	if i.DCAPI == nil {
		return nil
	}
	if i.Invocation != "" || i.RequestObject != "" || i.WalletNonce != "" {
		return fmt.Errorf("%w: oid4vp: mixed invocation channels", presentation.ErrMalformed)
	}
	if strings.TrimSpace(i.DCAPI.Origin) == "" {
		return fmt.Errorf("%w: oid4vp: DC API origin is required", presentation.ErrMalformed)
	}
	return nil
}

type selectionInput struct {
	QueryID            string                 `json:"query_id"`
	CredentialID       credential.ID          `json:"credential_id"`
	Disclose           []credential.ClaimPath `json:"disclose"`
	TransactionIndexes []int                  `json:"transaction_data"`
	KeyBinding         *bool                  `json:"key_binding"`
}

type checkpoint struct {
	Version         string                     `json:"version"`
	Request         requestInput               `json:"request"`
	SessionID       string                     `json:"session_id"`
	Selections      []selectionInput           `json:"selections"`
	Choices         []int                      `json:"choices"`
	SnapshotVersion uint64                     `json:"snapshot_version"`
	ApprovedVersion uint64                     `json:"approved_version"`
	ConsentDigest   string                     `json:"consent_digest,omitempty"`
	ApprovedSigners []string                   `json:"approved_signers,omitempty"`
	DeclineReason   presentation.DeclineReason `json:"decline_reason"`
}

// Checkpoint returns the request inputs and holder choices for a later call; the host protects these bytes and enforces one-time use.
func (e *Exchange) Checkpoint() ([]byte, error) {
	s, err := e.Session()
	if err != nil {
		return nil, err
	}
	if e.sent || s.State() == presentation.StateClosed && s.Outcome() != presentation.OutcomeDeclined {
		return nil, fmt.Errorf("%w: oid4vp: completed exchange cannot be checkpointed", presentation.ErrState)
	}
	snapshot := s.Snapshot()
	record := checkpoint{Version: checkpointVersion, Request: e.request.input, SessionID: s.ID(), Choices: snapshot.Choices, SnapshotVersion: snapshot.Version}
	for _, sel := range snapshot.Selections {
		record.Selections = append(record.Selections, selectionInput{QueryID: sel.QueryID, CredentialID: sel.CredentialID, Disclose: sel.Disclose, TransactionIndexes: sel.TransactionData, KeyBinding: &sel.KeyBinding})
	}
	if s.State() == presentation.StateApproved {
		record.ApprovedVersion = snapshot.Version
		record.ConsentDigest = snapshot.ConsentDigest
		if record.Request.DCAPI != nil && record.Request.DCAPI.Protocol == dcapiMultisigned {
			for _, auth := range snapshot.Request.Verifier.Authentications {
				record.ApprovedSigners = append(record.ApprovedSigners, auth.ClientID)
			}
		}
	}
	if s.Outcome() == presentation.OutcomeDeclined {
		decision, err := s.Declined()
		if err != nil {
			return nil, err
		}
		record.DeclineReason = decision.Reason
		record.Selections, record.Choices = nil, nil
		record.SnapshotVersion, record.ApprovedVersion = 0, 0
	}

	raw, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("oid4vp: marshal checkpoint: %w", err)
	}
	if len(raw) > checkpointLimit {
		return nil, fmt.Errorf("%w: oid4vp: checkpoint exceeds %d bytes", presentation.ErrMalformed, checkpointLimit)
	}
	return raw, nil
}

// Restore decodes an Exchange checkpoint without I/O. Use [Exchange.Authenticate]
// to process the saved request under the current policy before accessing its session
// or sending a response. The host must supply an intact checkpoint and prevent replay.
func (c *Client) Restore(raw []byte) (*Exchange, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if len(raw) > checkpointLimit {
		return nil, fmt.Errorf("%w: oid4vp: checkpoint exceeds %d bytes", presentation.ErrMalformed, checkpointLimit)
	}
	var record checkpoint
	if err := json.Unmarshal(raw, &record, json.RejectUnknownMembers(true), json.WithUnmarshalers(json.UnmarshalFunc(unmarshalPathElement))); err != nil {
		return nil, fmt.Errorf("%w: oid4vp: checkpoint: %w", presentation.ErrMalformed, err)
	}
	if record.Version != checkpointVersion {
		return nil, fmt.Errorf("%w: oid4vp: checkpoint version %q", credential.ErrSchema, record.Version)
	}
	if record.SessionID == "" || (record.Request.Invocation == "" && record.Request.DCAPI == nil) {
		return nil, fmt.Errorf("%w: oid4vp: incomplete checkpoint", presentation.ErrMalformed)
	}
	if err := record.Request.validate(); err != nil {
		return nil, err
	}
	for _, sel := range record.Selections {
		if sel.KeyBinding == nil {
			return nil, fmt.Errorf("%w: oid4vp: missing checkpoint key_binding", presentation.ErrMalformed)
		}
	}
	if record.ApprovedVersion != 0 && record.Request.DCAPI != nil && record.Request.DCAPI.Protocol == dcapiMultisigned &&
		(len(record.ApprovedSigners) == 0 || slices.Contains(record.ApprovedSigners, "")) {
		return nil, fmt.Errorf("%w: oid4vp: missing checkpoint approved signers", presentation.ErrMalformed)
	}
	return &Exchange{client: c, restored: &record}, nil
}

// ClaimPath indexes use int rather than JSON's default float64.
func unmarshalPathElement(raw []byte, value *any) error {
	if len(raw) > 0 && (raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9') {
		index, err := strconv.Atoi(string(raw))
		if err != nil {
			return fmt.Errorf("claim path index: %w", err)
		}
		*value = index
		return nil
	}
	return json.Unmarshal(raw, value)
}

// Authenticate processes the retained request again under the current policy and
// revalidates saved holder choices. This can refetch a request by reference.
// An [AuthorizationError] can leave a decline-only session available through [Exchange.Session].
func (e *Exchange) Authenticate(ctx context.Context) (presentation.Verifier, error) {
	if err := e.validate(); err != nil {
		return presentation.Verifier{}, err
	}
	if e.sent {
		return presentation.Verifier{}, fmt.Errorf("%w: oid4vp: exchange cannot authenticate", presentation.ErrState)
	}
	if e.restored == nil {
		raw, err := e.Checkpoint()
		if err != nil {
			return presentation.Verifier{}, err
		}
		restored, err := e.client.Restore(raw)
		if err != nil {
			return presentation.Verifier{}, err
		}
		e.restored = restored.restored
	}
	e.session = nil
	record := e.restored
	r, receiveErr := e.client.receiveRequest(ctx, record.Request)
	saved := wallet.SessionInput{ID: record.SessionID, Choices: record.Choices, SnapshotVersion: record.SnapshotVersion, ApprovedVersion: record.ApprovedVersion, ConsentDigest: record.ConsentDigest, DeclineReason: record.DeclineReason}
	for _, sel := range record.Selections {
		selection := presentation.Selection{QueryID: sel.QueryID, CredentialID: sel.CredentialID, Disclose: sel.Disclose, TransactionData: sel.TransactionIndexes, KeyBinding: *sel.KeyBinding}
		saved.Selections = append(saved.Selections, selection)
	}
	rebuilt, err := e.client.exchange(ctx, r, receiveErr, &saved)
	if rebuilt == nil {
		if record.ApprovedVersion != 0 {
			err = record.classifyApprovalRefusal(err, receiveErr)
		}
		return presentation.Verifier{}, err
	}
	if err == nil && record.ApprovedVersion != 0 {
		if !slices.EqualFunc(record.Selections, rebuilt.session.Snapshot().Selections, func(saved selectionInput, sel presentation.Selection) bool {
			return *saved.KeyBinding == sel.KeyBinding
		}) {
			return presentation.Verifier{}, fmt.Errorf("%w: oid4vp: saved holder proof differs from approval", presentation.ErrStale)
		}
	}
	*e = *rebuilt
	return e.session.Request().Verifier, err
}

func (record checkpoint) classifyApprovalRefusal(err, receiveErr error) error {
	var multi multisignedPolicyRefusal
	if errors.As(receiveErr, &multi) {
		for _, filtered := range multi.filtered {
			if slices.Contains(record.ApprovedSigners, filtered.clientID) {
				return fmt.Errorf("%w: approved request: %w: %w", presentation.ErrStale, err, filtered)
			}
		}
		return err
	}
	var policy verifierPolicyRefusal
	refusedByPolicy := errors.As(receiveErr, &policy) && (errors.Is(policy, presentation.ErrPrefix) || errors.Is(policy, presentation.ErrUnauthenticated))
	if !errors.Is(err, presentation.ErrStale) &&
		(refusedByPolicy || receiveErr == nil && (errors.Is(err, presentation.ErrUnauthenticated) || errors.Is(err, presentation.ErrPrefix))) {
		return fmt.Errorf("%w: approved request: %w", presentation.ErrStale, err)
	}
	return err
}
