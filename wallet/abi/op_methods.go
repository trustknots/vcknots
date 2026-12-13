package abi

import (
	"context"
	"fmt"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

type opWalletReconcileKeyCleanupInput struct{}

type opCredentialsReceiveInput struct {
	Raw         []byte                 `json:"raw"`
	Format      string                 `json:"format"`
	Expectation credential.Expectation `json:"expectation"`
}
type opCredentialsImportInput struct {
	Raw       []byte    `json:"raw"`
	Format    string    `json:"format"`
	BoundKeys []key.Ref `json:"bound_keys,omitempty"`
}
type opCredentialsGetInput struct {
	ID credential.ID `json:"id"`
}
type (
	opCredentialsListInput   struct{}
	opCredentialsDeleteInput struct {
		ID credential.ID `json:"id"`
	}
)

type opIssuancesBeginInput struct {
	CredentialIssuer string   `json:"credential_issuer"`
	Types            []string `json:"types"`
}
type opIssuancesBindKeysInput struct {
	Issuance uint64   `json:"issuance"`
	Spec     key.Spec `json:"spec"`
}
type opIssuancesDeferInput struct {
	Issuance uint64 `json:"issuance"`
	Interval int64  `json:"interval_ns"`
}
type opIssuancesResumeInput struct {
	Issuance uint64 `json:"issuance"`
}
type opIssuancesNextAttemptAtInput struct {
	Issuance uint64 `json:"issuance"`
}
type opIssuancesCompleteInput struct {
	Issuance uint64 `json:"issuance"`
}
type opIssuancesFailInput struct {
	Issuance uint64 `json:"issuance"`
	Reason   *Error `json:"reason"`
}
type opIssuancesFailByUserInput struct {
	Issuance uint64 `json:"issuance"`
	Reason   *Error `json:"reason"`
}
type opIssuancesReceiveIssuedBatchInput struct {
	Issuance uint64       `json:"issuance"`
	Batch    wallet.Batch `json:"batch"`
}
type opIssuancesBeginRefreshInput struct {
	Dataset credential.DatasetID `json:"dataset"`
}
type opIssuancesDeleteRefreshGrantInput struct {
	Issuance uint64 `json:"issuance"`
}
type opPresentationsBeginSessionInput struct {
	Request presentation.Request `json:"request"`
}
type opPresentationsRestoreSessionInput struct {
	Request      presentation.Request `json:"request"`
	SessionInput wallet.SessionInput  `json:"session_input"`
}
type opPresentationsCreateTokensInput struct {
	Session uint64 `json:"session"`
}
type opPresentationsCheckVerifierAllowedInput struct {
	Request presentation.Request `json:"request"`
}
type (
	opCredentialsRefreshStatusInput   struct{}
	opCredentialsRegistryEntriesInput struct {
		Locales []string `json:"locales"`
	}
)

type opVCIClientBeginIssuanceInput struct {
	Request oid4vci.IssuanceRequest `json:"request"`
}
type (
	opFlowBeginAuthorizationInput           struct{}
	opFlowReceiveAuthorizationResponseInput struct {
		ResponseURL string `json:"response_url"`
	}
)

type (
	opFlowCheckpointInput   struct{}
	opVCIClientRestoreInput struct {
		Raw []byte `json:"raw"`
	}
)

type (
	opFlowRequestCredentialsInput        struct{}
	opFlowRequestDeferredCredentialInput struct{}
	opFlowOfferInput                     struct{}
	opFlowNextAttemptAtInput             struct{}
	opVCIClientReceiveOfferInput         struct {
		OfferURL string `json:"offer_url"`
	}
)

type opVCIClientBeginRefreshInput struct {
	Dataset credential.DatasetID `json:"dataset"`
}
type opFlowRequestTokenInput struct {
	TxCode string `json:"tx_code"`
}
type (
	opExchangeCheckpointInput struct{}
	opVPClientRestoreInput    struct {
		Raw []byte `json:"raw"`
	}
)

type (
	opExchangeAuthenticateInput   struct{}
	opExchangeSessionInput        struct{}
	opVPClientReceiveRequestInput struct {
		Invocation string `json:"invocation"`
	}
)

type opVPClientReceiveDCAPIRequestInput struct {
	Invocation oid4vp.DCAPIInvocation `json:"invocation"`
}
type (
	opExchangeSendInput    struct{}
	opSessionIDInput       struct{}
	opSessionRequestInput  struct{}
	opSessionMatchesInput  struct{}
	opSessionStateInput    struct{}
	opSessionOutcomeInput  struct{}
	opSessionSnapshotInput struct{}
	opSessionRestoreInput  struct {
		Snapshot presentation.Snapshot `json:"snapshot"`
	}
)

type opSessionSelectInput struct {
	Selections []presentation.Selection `json:"selections"`
	Choices    []int                    `json:"choices"`
}
type (
	opSessionViewInput    struct{}
	opSessionApproveInput struct {
		Version uint64 `json:"version"`
	}
)

type (
	opSessionApprovedSelectionsInput struct{}
	opSessionDeclineInput            struct {
		Reason presentation.DeclineReason `json:"reason"`
	}
)

type (
	opSessionDeclinedInput struct{}
	opSessionCompleteInput struct {
		Outcome presentation.Outcome `json:"outcome"`
	}
)

var opEntries = map[string]opEntry{
	"wallet.reconcile_key_cleanup": {receiver: "Wallet", method: "ReconcileKeyCleanup", input: opWalletReconcileKeyCleanupInput{}, outputs: []any{}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opWalletReconcileKeyCleanupInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		err = value.wallet.ReconcileKeyCleanup(ctx)
		return opResults(t, ctx, err)
	}},
	"credentials.receive": {receiver: "Credentials", method: "Receive", input: opCredentialsReceiveInput{}, outputs: []any{new(credential.StorageEvent)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opCredentialsReceiveInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.wallet.Credentials().Receive(ctx, in.Raw, in.Format, in.Expectation)
		return opResults(t, ctx, err, out0)
	}},
	"credentials.import": {receiver: "Credentials", method: "Import", input: opCredentialsImportInput{}, outputs: []any{new(credential.StorageEvent)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opCredentialsImportInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.wallet.Credentials().Import(ctx, in.Raw, in.Format, in.BoundKeys...)
		return opResults(t, ctx, err, out0)
	}},
	"credentials.get": {receiver: "Credentials", method: "Get", input: opCredentialsGetInput{}, outputs: []any{new(opCredential)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opCredentialsGetInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.wallet.Credentials().Get(ctx, in.ID)
		return opResults(t, ctx, err, out0)
	}},
	"credentials.list": {receiver: "Credentials", method: "List", input: opCredentialsListInput{}, outputs: []any{new([]opCredential)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opCredentialsListInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.wallet.Credentials().List(ctx)
		return opResults(t, ctx, err, out0)
	}},
	"credentials.delete": {receiver: "Credentials", method: "Delete", input: opCredentialsDeleteInput{}, outputs: []any{new(credential.DeletionEvent)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opCredentialsDeleteInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.wallet.Credentials().Delete(ctx, in.ID)
		return opResults(t, ctx, err, out0)
	}},
	"issuances.begin": {receiver: "Issuances", method: "Begin", input: opIssuancesBeginInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesBeginInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.wallet.Issuances().Begin(in.CredentialIssuer, in.Types)
		return opResults(t, ctx, err, out0)
	}},
	"issuances.bind_keys": {receiver: "Issuances", method: "BindKeys", input: opIssuancesBindKeysInput{}, outputs: []any{new([]key.Ref)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesBindKeysInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		arg1, err := opObject[*issuance.Issuance](t, ctx, in.Issuance)
		if err != nil {
			return nil, err
		}
		out0, err := value.wallet.Issuances().BindKeys(ctx, arg1, in.Spec)
		return opResults(t, ctx, err, out0)
	}},
	"issuances.defer": {receiver: "Issuances", method: "Defer", input: opIssuancesDeferInput{}, outputs: []any{}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesDeferInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		arg0, err := opObject[*issuance.Issuance](t, ctx, in.Issuance)
		if err != nil {
			return nil, err
		}
		err = value.wallet.Issuances().Defer(arg0, time.Duration(in.Interval))
		return opResults(t, ctx, err)
	}},
	"issuances.resume": {receiver: "Issuances", method: "Resume", input: opIssuancesResumeInput{}, outputs: []any{}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesResumeInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		arg0, err := opObject[*issuance.Issuance](t, ctx, in.Issuance)
		if err != nil {
			return nil, err
		}
		err = value.wallet.Issuances().Resume(arg0)
		return opResults(t, ctx, err)
	}},
	"issuances.next_attempt_at": {receiver: "Issuances", method: "NextAttemptAt", input: opIssuancesNextAttemptAtInput{}, outputs: []any{new(time.Time), new(bool)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesNextAttemptAtInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		arg0, err := opObject[*issuance.Issuance](t, ctx, in.Issuance)
		if err != nil {
			return nil, err
		}
		out0, out1, err := value.wallet.Issuances().NextAttemptAt(arg0)
		return opResults(t, ctx, err, out0, out1)
	}},
	"issuances.complete": {receiver: "Issuances", method: "Complete", input: opIssuancesCompleteInput{}, outputs: []any{new(issuance.Completed)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesCompleteInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		arg1, err := opObject[*issuance.Issuance](t, ctx, in.Issuance)
		if err != nil {
			return nil, err
		}
		out0, err := value.wallet.Issuances().Complete(ctx, arg1)
		return opResults(t, ctx, err, out0)
	}},
	"issuances.fail": {receiver: "Issuances", method: "Fail", input: opIssuancesFailInput{}, outputs: []any{new(issuance.Failed)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesFailInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		arg1, err := opObject[*issuance.Issuance](t, ctx, in.Issuance)
		if err != nil {
			return nil, err
		}
		out0, err := value.wallet.Issuances().Fail(ctx, arg1, opReason(in.Reason))
		return opResults(t, ctx, err, out0)
	}},
	"issuances.fail_by_user": {receiver: "Issuances", method: "FailByUser", input: opIssuancesFailByUserInput{}, outputs: []any{new(issuance.Failed)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesFailByUserInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		arg1, err := opObject[*issuance.Issuance](t, ctx, in.Issuance)
		if err != nil {
			return nil, err
		}
		out0, err := value.wallet.Issuances().FailByUser(ctx, arg1, opReason(in.Reason))
		return opResults(t, ctx, err, out0)
	}},
	"issuances.receive_issued_batch": {receiver: "Issuances", method: "ReceiveIssuedBatch", input: opIssuancesReceiveIssuedBatchInput{}, outputs: []any{new(wallet.BatchResult)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesReceiveIssuedBatchInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		arg1, err := opObject[*issuance.Issuance](t, ctx, in.Issuance)
		if err != nil {
			return nil, err
		}
		if _, admitted := arg1.Admission(); admitted {
			return nil, fmt.Errorf("%w: admitted issuance requires a batch with explicit admission", issuance.ErrMalformed)
		}
		out0, err := value.wallet.Issuances().ReceiveIssuedBatch(ctx, arg1, in.Batch)
		return opResults(t, ctx, err, out0)
	}},
	"issuances.begin_refresh": {receiver: "Issuances", method: "BeginRefresh", input: opIssuancesBeginRefreshInput{}, outputs: []any{new(uint64), new(wallet.RefreshGrant)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesBeginRefreshInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, out1, err := value.wallet.Issuances().BeginRefresh(ctx, in.Dataset)
		return opResults(t, ctx, err, out0, out1)
	}},
	"issuances.put_refresh_grant": {receiver: "Issuances", method: "PutRefreshGrant", input: opIssuancesPutRefreshGrantInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesPutRefreshGrantInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		is, err := opObject[*issuance.Issuance](t, ctx, in.Issuance)
		if err != nil {
			return nil, err
		}
		out, err := value.wallet.Issuances().PutRefreshGrant(ctx, is, in.Update)
		return opResults(t, ctx, err, out)
	}},
	"issuances.lookup_refresh_grant": {receiver: "Issuances", method: "LookupRefreshGrant", input: opIssuancesLookupRefreshGrantInput{}, outputs: []any{new(wallet.Grant), new(bool)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesLookupRefreshGrantInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out, ok, err := value.wallet.Issuances().LookupRefreshGrant(ctx, in.Dataset)
		return opResults(t, ctx, err, out, ok)
	}},
	"issuances.delete_refresh_grant": {receiver: "Issuances", method: "DeleteRefreshGrant", input: opIssuancesDeleteRefreshGrantInput{}, outputs: []any{}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opIssuancesDeleteRefreshGrantInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		arg1, err := opObject[*issuance.Issuance](t, ctx, in.Issuance)
		if err != nil {
			return nil, err
		}
		err = value.wallet.Issuances().DeleteRefreshGrant(ctx, arg1)
		return opResults(t, ctx, err)
	}},
	"presentations.begin_session": {receiver: "Presentations", method: "BeginSession", input: opPresentationsBeginSessionInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opPresentationsBeginSessionInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		if err := validatePresentationInput(in.Request); err != nil {
			return nil, err
		}
		out0, err := value.wallet.Presentations().BeginSession(ctx, in.Request)
		return opResults(t, ctx, err, out0)
	}},
	"presentations.restore_session": {receiver: "Presentations", method: "RestoreSession", input: opPresentationsRestoreSessionInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opPresentationsRestoreSessionInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		if err := validatePresentationInput(in.Request); err != nil {
			return nil, err
		}
		out0, err := value.wallet.Presentations().RestoreSession(ctx, in.Request, in.SessionInput)
		return opResults(t, ctx, err, out0)
	}},
	"presentations.create_tokens": {receiver: "Presentations", method: "CreateTokens", input: opPresentationsCreateTokensInput{}, outputs: []any{new([]presentation.Presentation)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opPresentationsCreateTokensInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		arg1, err := opObject[*presentation.Session](t, ctx, in.Session)
		if err != nil {
			return nil, err
		}
		out0, err := value.wallet.Presentations().CreateTokens(ctx, arg1)
		return opResults(t, ctx, err, out0)
	}},
	"presentations.check_verifier_allowed": {receiver: "Presentations", method: "CheckVerifierAllowed", input: opPresentationsCheckVerifierAllowedInput{}, outputs: []any{}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opPresentationsCheckVerifierAllowedInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		if err := value.wallet.Presentations().CheckVerifierAllowed(in.Request); err != nil {
			return nil, err
		}
		return opResults(t, ctx, validatePresentationClientIDs(in.Request.Verifier))
	}},
	"credentials.refresh_status": {receiver: "Credentials", method: "RefreshStatus", input: opCredentialsRefreshStatusInput{}, outputs: []any{new(time.Time), new([]credential.StatusChangeEvent)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opCredentialsRefreshStatusInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, out1, err := value.wallet.Credentials().RefreshStatus(ctx)
		return opResults(t, ctx, err, out0, out1)
	}},
	"credentials.registry_entries": {receiver: "Credentials", method: "RegistryEntries", input: opCredentialsRegistryEntriesInput{}, outputs: []any{new([]wallet.RegistryEntry)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opCredentialsRegistryEntriesInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.wallet.Credentials().RegistryEntries(ctx, in.Locales)
		return opResults(t, ctx, err, out0)
	}},
	"oid4vci.begin_issuance": {receiver: "VCIClient", method: "BeginIssuance", input: opVCIClientBeginIssuanceInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opVCIClientBeginIssuanceInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.vci.BeginIssuance(ctx, in.Request)
		return opResults(t, ctx, err, out0)
	}},
	"flow.begin_authorization": {receiver: "*Flow", method: "BeginAuthorization", input: opFlowBeginAuthorizationInput{}, outputs: []any{new(string)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opFlowBeginAuthorizationInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*oid4vci.Flow](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.BeginAuthorization(ctx)
		return opResults(t, ctx, err, out0)
	}},
	"flow.receive_authorization_response": {receiver: "*Flow", method: "ReceiveAuthorizationResponse", input: opFlowReceiveAuthorizationResponseInput{}, outputs: []any{}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opFlowReceiveAuthorizationResponseInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*oid4vci.Flow](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		err = value.ReceiveAuthorizationResponse(ctx, in.ResponseURL)
		return opResults(t, ctx, err)
	}},
	"flow.checkpoint": {receiver: "*Flow", method: "Checkpoint", input: opFlowCheckpointInput{}, outputs: []any{new([]byte)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opFlowCheckpointInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*oid4vci.Flow](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.Checkpoint()
		return opResults(t, ctx, err, out0)
	}},
	"oid4vci.restore": {receiver: "VCIClient", method: "Restore", input: opVCIClientRestoreInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opVCIClientRestoreInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.vci.Restore(in.Raw)
		if err == nil {
			if refusal := t.admitsFlow(out0); refusal != nil {
				out0, err = nil, refusal
			}
		}
		return opResults(t, ctx, err, out0)
	}},
	"flow.request_credentials": {receiver: "*Flow", method: "RequestCredentials", input: opFlowRequestCredentialsInput{}, outputs: []any{}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opFlowRequestCredentialsInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*oid4vci.Flow](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		err = value.RequestCredentials(ctx)
		return opResults(t, ctx, err)
	}},
	"flow.request_deferred_credential": {receiver: "*Flow", method: "RequestDeferredCredential", input: opFlowRequestDeferredCredentialInput{}, outputs: []any{}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opFlowRequestDeferredCredentialInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*oid4vci.Flow](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		err = value.RequestDeferredCredential(ctx)
		return opResults(t, ctx, err)
	}},
	"flow.offer": {receiver: "*Flow", method: "Offer", input: opFlowOfferInput{}, outputs: []any{new(oid4vci.OfferView)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opFlowOfferInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*oid4vci.Flow](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0 := value.Offer()
		return opResults(t, ctx, nil, out0)
	}},
	"flow.next_attempt_at": {receiver: "*Flow", method: "NextAttemptAt", input: opFlowNextAttemptAtInput{}, outputs: []any{new(time.Time)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opFlowNextAttemptAtInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*oid4vci.Flow](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0 := value.NextAttemptAt()
		return opResults(t, ctx, nil, out0)
	}},
	"oid4vci.receive_offer": {receiver: "VCIClient", method: "ReceiveOffer", input: opVCIClientReceiveOfferInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opVCIClientReceiveOfferInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.vci.ReceiveOffer(ctx, in.OfferURL)
		return opResults(t, ctx, err, out0)
	}},
	"oid4vci.begin_refresh": {receiver: "VCIClient", method: "BeginRefresh", input: opVCIClientBeginRefreshInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opVCIClientBeginRefreshInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.vci.BeginRefresh(ctx, in.Dataset)
		return opResults(t, ctx, err, out0)
	}},
	"flow.request_token": {receiver: "*Flow", method: "RequestToken", input: opFlowRequestTokenInput{}, outputs: []any{}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opFlowRequestTokenInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*oid4vci.Flow](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		err = value.RequestToken(ctx, in.TxCode)
		return opResults(t, ctx, err)
	}},
	"exchange.checkpoint": {receiver: "*Exchange", method: "Checkpoint", input: opExchangeCheckpointInput{}, outputs: []any{new([]byte)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opExchangeCheckpointInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*oid4vp.Exchange](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.Checkpoint()
		return opResults(t, ctx, err, out0)
	}},
	"oid4vp.restore": {receiver: "VPClient", method: "Restore", input: opVPClientRestoreInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opVPClientRestoreInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.vp.Restore(in.Raw)
		return opResults(t, ctx, err, out0)
	}},
	"exchange.authenticate": {receiver: "*Exchange", method: "Authenticate", input: opExchangeAuthenticateInput{}, outputs: []any{new(presentation.Verifier)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opExchangeAuthenticateInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*oid4vp.Exchange](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.Authenticate(ctx)
		return opResults(t, ctx, err, out0)
	}},
	"exchange.session": {receiver: "*Exchange", method: "Session", input: opExchangeSessionInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opExchangeSessionInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*oid4vp.Exchange](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.Session()
		return opResults(t, ctx, err, out0)
	}},
	"oid4vp.receive_request": {receiver: "VPClient", method: "ReceiveRequest", input: opVPClientReceiveRequestInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opVPClientReceiveRequestInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.vp.ReceiveRequest(ctx, in.Invocation)
		return opResults(t, ctx, err, out0)
	}},
	"oid4vp.receive_dcapi_request": {receiver: "VPClient", method: "ReceiveDCAPIRequest", input: opVPClientReceiveDCAPIRequestInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opVPClientReceiveDCAPIRequestInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*opWallet](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.vp.ReceiveDCAPIRequest(ctx, in.Invocation)
		return opResults(t, ctx, err, out0)
	}},
	"exchange.send": {receiver: "*Exchange", method: "Send", input: opExchangeSendInput{}, outputs: []any{new(oid4vp.Delivery)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opExchangeSendInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*oid4vp.Exchange](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.Send(ctx)
		return opResults(t, ctx, err, out0)
	}},
	"session.id": {receiver: "*Session", method: "ID", input: opSessionIDInput{}, outputs: []any{new(string)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opSessionIDInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0 := value.ID()
		return opResults(t, ctx, nil, out0)
	}},
	"session.request": {receiver: "*Session", method: "Request", input: opSessionRequestInput{}, outputs: []any{new(presentation.Request)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opSessionRequestInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0 := value.Request()
		return opResults(t, ctx, nil, out0)
	}},
	"session.matches": {receiver: "*Session", method: "Matches", input: opSessionMatchesInput{}, outputs: []any{new(presentation.Matches)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opSessionMatchesInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0 := value.Matches()
		return opResults(t, ctx, nil, out0)
	}},
	"session.state": {receiver: "*Session", method: "State", input: opSessionStateInput{}, outputs: []any{new(presentation.State)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opSessionStateInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0 := value.State()
		return opResults(t, ctx, nil, out0)
	}},
	"session.outcome": {receiver: "*Session", method: "Outcome", input: opSessionOutcomeInput{}, outputs: []any{new(presentation.Outcome)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opSessionOutcomeInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0 := value.Outcome()
		return opResults(t, ctx, nil, out0)
	}},
	"session.snapshot": {receiver: "*Session", method: "Snapshot", input: opSessionSnapshotInput{}, outputs: []any{new(presentation.Snapshot)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opSessionSnapshotInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0 := value.Snapshot()
		return opResults(t, ctx, nil, out0)
	}},
	"session.restore": {receiver: "*Session", method: "Restore", input: opSessionRestoreInput{}, outputs: []any{new(uint64)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opSessionRestoreInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.Restore(in.Snapshot)
		return opResults(t, ctx, err, out0)
	}},
	"session.select": {receiver: "*Session", method: "Select", input: opSessionSelectInput{}, outputs: []any{}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opSessionSelectInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		err = value.Select(in.Selections, in.Choices)
		return opResults(t, ctx, err)
	}},
	"session.view": {receiver: "*Session", method: "View", input: opSessionViewInput{}, outputs: []any{new(presentation.View)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opSessionViewInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.View()
		return opResults(t, ctx, err, out0)
	}},
	"session.approve": {receiver: "*Session", method: "Approve", input: opSessionApproveInput{}, outputs: []any{}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opSessionApproveInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		err = value.Approve(in.Version)
		return opResults(t, ctx, err)
	}},
	"session.approved_selections": {receiver: "*Session", method: "ApprovedSelections", input: opSessionApprovedSelectionsInput{}, outputs: []any{new([]presentation.Selection)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opSessionApprovedSelectionsInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.ApprovedSelections()
		return opResults(t, ctx, err, out0)
	}},
	"session.decline": {receiver: "*Session", method: "Decline", input: opSessionDeclineInput{}, outputs: []any{new(presentation.Declined)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opSessionDeclineInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.Decline(in.Reason)
		return opResults(t, ctx, err, out0)
	}},
	"session.declined": {receiver: "*Session", method: "Declined", input: opSessionDeclinedInput{}, outputs: []any{new(presentation.Declined)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		_, err := opInput[opSessionDeclinedInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.Declined()
		return opResults(t, ctx, err, out0)
	}},
	"session.complete": {receiver: "*Session", method: "Complete", input: opSessionCompleteInput{}, outputs: []any{new(*presentation.Presented)}, invoke: func(t *OpTable, ctx context.Context, ref uint64, data []byte) ([]any, error) {
		in, err := opInput[opSessionCompleteInput](data)
		if err != nil {
			return nil, err
		}
		value, err := opObject[*presentation.Session](t, ctx, ref)
		if err != nil {
			return nil, err
		}
		out0, err := value.Complete(in.Outcome)
		return opResults(t, ctx, err, out0)
	}},
}

type opIssuancesPutRefreshGrantInput struct {
	Issuance uint64             `json:"issuance"`
	Update   wallet.GrantUpdate `json:"update"`
}
type opIssuancesLookupRefreshGrantInput struct {
	Dataset credential.DatasetID `json:"dataset"`
}
