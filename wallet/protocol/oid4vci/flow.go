package oid4vci

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
)

// ErrState reports a step not allowed in the Flow's current stage.
var ErrState = errors.New("oid4vci: step not allowed in the Flow's stage")

type stage uint8

const (
	offered stage = iota + 1
	authorizing
	authorized
	outcomeUnknown
	ended
)

type step uint8

const (
	authorizationURL step = iota + 1
	authorizationResponse
	tokenRequest
	credentialRequestStep
	deferredCredentialRequest
)

type unusedDPoPKey struct{ ID string }

// Flow holds OAuth state and the Issuance whose lifecycle it drives.
type Flow struct {
	// id names the flow's grant key allocations; it exists before any key.
	id string
	// admission is the initial admission the Flow and its children run
	// under; gate checks it before each external effect. Both are nil on a
	// Flow without one.
	admission *issuance.Admitted
	gate      effectGate
	// targetAttempt is the current child's committed attempt the Flow last
	// observed; targetDispatch names the granted send whose answer is not
	// recorded yet, empty when none is.
	targetAttempt  uint64
	targetDispatch string
	// bound reports that this process saw the Repository bind the pending
	// batch to its attempt; a restored batch has only the checkpoint's word.
	bound bool
	// reservedGrant is the grant ID an initial admission reserved; the Flow's
	// shared grant takes it once a refresh token exists.
	reservedGrant string
	// sending is the target operation of the POST in progress, zero for a
	// POST that is not a credential request or poll.
	sending wallet.TargetOperation
	// requestedKeys are uses the flow allocated but holds no key for yet.
	requestedKeys []key.Use
	// legacyKeys are keys a version 1 to 6 checkpoint named; no allocation holds them.
	legacyKeys         []string
	registration       *registrationBinding
	grantID            string
	grantVersion       uint64
	pendingToken       *pendingTokenResponse
	requestContext     tokenRequestContext
	tokenExpiry        string
	refreshOriginal    *wallet.RefreshGrant
	refreshMapping     []targetDatasets
	refresh            *refreshGrant
	attestation        *walletAttestation
	authorizationState authorizationState

	unusedClientInstance bool

	terminalRecovery *terminalRecovery
	pendingBatch     *wallet.Batch
	transactionID    string
	notificationID   string
	notified         map[string]bool
	clientID         string
	tokenExpiresAt   time.Time
	token            tokenResponse
	dpop             *key.Ref
	unusedDPoP       *unusedDPoPKey
	nonces           map[string]string
	targets          []credentialTarget
	targetIndex      int
	client           *Client
	stage            stage
	issuance         *issuance.Issuance
	view             OfferView
	grants           map[string]offerGrant
	metadata         issuerMetadata
	authorization    authorizationMetadata
	snapshots        map[string]credential.IssuanceSnapshot
}

// Offer returns an independent snapshot for consent; a nil or zero Flow returns an empty view.
func (f *Flow) Offer() OfferView {
	if f == nil {
		return OfferView{}
	}
	v := f.view
	v.IssuerDisplay = slices.Clone(v.IssuerDisplay)
	v.Configurations = slices.Clone(v.Configurations)
	for i := range v.Configurations {
		v.Configurations[i].Display = slices.Clone(v.Configurations[i].Display)
	}
	if v.TxCode != nil {
		tx := *v.TxCode
		v.TxCode = &tx
	}
	return v
}

// NextAttemptAt returns the deferred Issuance's next attempt time, or zero otherwise.
func (f *Flow) NextAttemptAt() time.Time {
	if f == nil || f.issuance == nil {
		return time.Time{}
	}
	at, _ := f.issuance.NextAttemptAt()
	return at
}

func admitStep(s stage, is issuance.State, st step) error {
	if is == issuance.StateCompleted || is == issuance.StateFailed {
		return fmt.Errorf("%w: issuance is terminal", ErrState)
	}
	switch s {
	case offered:
		if st == authorizationURL || st == tokenRequest {
			return nil
		}
	case authorizing:
		if st == authorizationURL || st == authorizationResponse {
			return nil
		}
	case authorized:
		if st == credentialRequestStep && (is == 0 || is == issuance.StateStarted) || st == deferredCredentialRequest && is == issuance.StateDeferred {
			return nil
		}
	}
	return fmt.Errorf("%w: stage %d, issuance %d, step %d", ErrState, s, is, st)
}

func (f *Flow) requireStep(st step) error {
	if err := f.validate(); err != nil {
		return err
	}
	var is issuance.State
	if f.issuance != nil {
		is = f.issuance.State()
	}
	if err := admitStep(f.stage, is, st); err != nil {
		return err
	}
	if (st == authorizationURL || st == authorizationResponse) && f.view.Grant != authorizationCode || st == tokenRequest && f.view.Grant != preAuthorizedCode {
		return fmt.Errorf("%w: step does not match the chosen grant %q", ErrState, f.view.Grant)
	}
	if st == authorizationURL || st == authorizationResponse || st == tokenRequest {
		return f.client.checkOfferFormats(f.view.Configurations)
	}
	return nil
}

func verifyTxCode(isOffered bool, txCode string) error {
	if isOffered != (txCode != "") {
		return fmt.Errorf("%w: tx_code must be supplied exactly when offered", ErrMalformed)
	}
	return nil
}

func verifyTokenType(tokenType string, requireDPoP bool) error {
	if requireDPoP && !strings.EqualFold(tokenType, "DPoP") {
		return fmt.Errorf("%w: token_type must be DPoP", ErrMalformed)
	}
	return nil
}

type credentialRequest struct {
	Identifier string
	ProofCount int
}

type credentialGrant struct {
	Identifiers []string
	BatchSize   int
}

func verifyCredentialRequest(request credentialRequest, grant credentialGrant) error {
	if (len(grant.Identifiers) != 0 || request.Identifier != "") && !slices.Contains(grant.Identifiers, request.Identifier) {
		return fmt.Errorf("%w: credential_identifier is outside the token grant", ErrMalformed)
	}
	if request.ProofCount < 0 || request.ProofCount > max(1, grant.BatchSize) {
		return fmt.Errorf("%w: proof count exceeds batch_size", ErrMalformed)
	}
	return nil
}

func (f *Flow) validate() error {
	if f == nil || f.stage == 0 {
		return fmt.Errorf("%w: oid4vci: flow was not constructed", wallet.ErrConfig)
	}
	return f.validateRegistration()
}
