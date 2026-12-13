package oid4vci

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/encryption"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/wire"
)

func (f *Flow) validatePendingBatchGrant() error {
	batch := f.pendingBatch
	if batch == nil {
		return nil
	}
	if batch.Grant == nil {
		if f.refresh != nil || f.token.RefreshToken != "" || batch.GrantKeyID != "" || batch.GrantClientInstanceKeyID != "" {
			return fmt.Errorf("%w: pending batch lost its refresh grant", ErrMalformed)
		}
		return nil
	}
	grant, err := decodeRefreshGrant(batch.Grant)
	if err != nil {
		return fmt.Errorf("%w: pending refresh grant: %w", ErrMalformed, err)
	}
	if !grant.matchesRepositoryKeys(wallet.Grant{KeyID: batch.GrantKeyID, ClientInstanceKeyID: batch.GrantClientInstanceKeyID}) {
		return fmt.Errorf("%w: pending batch key references differ", ErrMalformed)
	}
	instance := grant.ClientInstance
	if instance == nil {
		if f.attestation != nil && f.attestation.WalletManaged {
			return fmt.Errorf("%w: pending batch lost its client instance key", ErrMalformed)
		}
		return nil
	}
	if f.attestation == nil || instance.WalletManaged != f.attestation.WalletManaged || !sameClientInstanceKey(instance.Key, f.attestation.Instance) ||
		grant.Client.ClientID != f.attestation.ClientID || grant.AuthorizationServer != f.attestation.AuthorizationServer {
		return fmt.Errorf("%w: pending batch client identity changed", ErrMalformed)
	}
	return nil
}

func (f *Flow) receiveCredentialResponse(ctx context.Context, resp *httpfetch.Response, target credentialTarget, config configuration, responseKey *encryption.ResponseKey, transactionID string) (recovered bool, err error) {
	var response wire.CredentialResponse
	if err := encryption.DecodeResponse(resp, responseKey, &response); err != nil {
		return false, f.refuse(ctx, err)
	}
	if response.TransactionID != nil {
		interval, err := f.deferredDelay(response, resp.StatusCode, transactionID)
		if err != nil {
			return false, f.refuse(ctx, err)
		}
		if err := f.client.issuances.Defer(f.issuance, interval); err != nil {
			return false, f.refuse(ctx, err)
		}
		notBefore, _ := f.issuance.NextAttemptAt()
		if err := f.answer(ctx, wallet.TargetOutcome{Kind: wallet.OutcomeDeferred, Transaction: *response.TransactionID, NotBefore: notBefore}); err != nil {
			return false, err
		}
		f.transactionID, f.stage = *response.TransactionID, authorized
		f.notificationID = ""
		return false, nil
	}
	if len(response.Credentials) == 0 || response.Interval != nil || resp.StatusCode != http.StatusOK {
		return false, f.refuse(ctx, fmt.Errorf("%w: invalid credential response", ErrMalformed))
	}
	grant, err := f.encodeRefreshGrant()
	if err != nil {
		return false, f.refuse(ctx, err)
	}
	batch := wallet.Batch{Format: config.Format, CredentialIdentifier: target.Identifier, Grant: grant, GrantID: f.grantID, ConfigurationID: target.ConfigurationID, GrantJoinVersion: f.grantVersion}
	if f.admission != nil {
		ref := f.admission.Ref
		batch.Admission = &ref
	}
	if grant != nil && f.dpop != nil {
		batch.GrantKeyID = f.dpop.ID
	}
	if grant != nil && f.attestation != nil && f.attestation.WalletManaged {
		batch.GrantClientInstanceKeyID = f.attestation.Instance.ID
	}
	for _, entry := range response.Credentials {
		var encoded string
		if len(entry.Credential) == 0 {
			return false, f.refuse(ctx, fmt.Errorf("%w: response has no credential", ErrMalformed))
		}
		if entry.Credential[0] == '"' {
			if err := json.Unmarshal(entry.Credential, &encoded); err != nil {
				return false, f.refuse(ctx, fmt.Errorf("%w: credential string: %w", ErrMalformed, err))
			}
			if encoded == "" {
				return false, f.refuse(ctx, fmt.Errorf("%w: empty credential", ErrMalformed))
			}
			batch.Credentials = append(batch.Credentials, []byte(encoded))
		} else if entry.Credential[0] == '{' {
			batch.Credentials = append(batch.Credentials, []byte(entry.Credential))
		} else {
			return false, f.refuse(ctx, fmt.Errorf("%w: credential must be a string or object", ErrMalformed))
		}
	}
	// The Flow keeps the normalized batch before the stored attempt binds it;
	// only that batch's Add may follow. The send's outcome is known.
	f.notificationID, f.transactionID = response.NotificationID, ""
	f.pendingBatch, f.stage, f.bound = &batch, authorized, false
	if f.admission != nil {
		if err := f.answer(ctx, wallet.TargetOutcome{Kind: wallet.OutcomeReceived, Response: f.receivedResponse(f.targetAttempt, f.targetDispatch).Digest()}); err != nil {
			return false, err
		}
		f.bound = true
	}
	return f.receiveBatch(ctx)
}

// receivedResponse is the identity of the pending batch's response to the
// current child's attempt and dispatch.
func (f *Flow) receivedResponse(attempt uint64, dispatch string) wallet.ReceivedResponse {
	response := wallet.ReceivedResponse{Admission: f.admission.Ref, Position: f.targetIndex, Child: f.issuance.ID(), Attempt: attempt, Dispatch: dispatch}
	for _, raw := range f.pendingBatch.Credentials {
		response.Credentials = append(response.Credentials, credential.IDFromRaw(raw))
	}
	return response
}

// confirmReceived checks a batch this process did not see bound against the
// Repository's own answer before its Add: the checkpoint alone does not
// prove what the issuer answered. The stored answer must be this batch's at
// the attempt the Flow saved, and the dispatch it saved while that answer
// was unconfirmed. A send still dispatched stays unknown.
func (f *Flow) confirmReceived(ctx context.Context) error {
	if f.admission == nil || f.bound || f.terminalRecovery != nil {
		return nil
	}
	operations, err := f.admissions()
	if err != nil {
		return err
	}
	resolution, err := operations.ReserveTarget(ctx, wallet.TargetRequest{Ref: f.admission.Ref, FlowID: f.id, Entry: wallet.EntryRequest, Observed: f.at()})
	if err != nil {
		return err
	}
	if resolution.Superseded {
		// The child ended; its End, not this batch, decides what follows.
		return nil
	}
	slot := resolution.Slot
	switch {
	case slot == nil || resolution.Position != f.targetIndex || slot.Child.ID != f.issuance.ID() || slot.Attempt != f.targetAttempt ||
		f.targetDispatch != "" && slot.Dispatch != f.targetDispatch:
		return fmt.Errorf("%w: the stored attempt is not the restored one", wallet.ErrConflict)
	case slot.Phase == wallet.TargetDispatched:
		return fmt.Errorf("%w: the answer to the restored send is unknown", ErrState)
	case slot.Phase != wallet.TargetReceived || slot.Response != f.receivedResponse(slot.Attempt, slot.Dispatch).Digest():
		return fmt.Errorf("%w: the stored answer is not the restored batch", wallet.ErrConflict)
	}
	f.targetDispatch, f.bound = "", true
	return nil
}

func (f *Flow) deferredDelay(response wire.CredentialResponse, status int, transactionID string) (time.Duration, error) {
	if *response.TransactionID == "" || transactionID != "" && *response.TransactionID != transactionID ||
		response.Credentials != nil || status != http.StatusAccepted || f.metadata.DeferredEndpoint == "" {
		return 0, fmt.Errorf("%w: invalid deferred response", ErrMalformed)
	}
	return deferredInterval(response.Interval)
}

func deferredInterval(raw jsontext.Value) (time.Duration, error) {
	invalid := fmt.Errorf("%w: deferred interval must be a positive number", ErrMalformed)
	number := strings.TrimSpace(string(raw))
	if raw.Kind() != '0' || !raw.IsValid() || strings.HasPrefix(number, "-") {
		return 0, invalid
	}
	var exponent int64
	if i := strings.IndexAny(number, "eE"); i >= 0 {
		// Saturation is enough to detect both overflow and sub-nanosecond intervals.
		var err error
		exponent, err = strconv.ParseInt(number[i+1:], 10, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			return 0, invalid
		}
		number = number[:i]
	}
	integer, fraction, _ := strings.Cut(number, ".")
	digits := integer + fraction
	significant := strings.TrimLeft(digits, "0")
	if significant == "" {
		return 0, invalid
	}
	// Move the decimal point from seconds to nanoseconds without floating-point rounding.
	point := int64(len(integer) - (len(digits) - len(significant)) + 9)
	if exponent <= -point {
		return time.Nanosecond, nil
	}
	overflow := fmt.Errorf("%w: deferred interval exceeds supported duration", ErrMalformed)
	if exponent > 19-point {
		return 0, overflow
	}
	places := int(point + exponent)
	significant = strings.TrimRight(significant, "0")
	nanoseconds := significant[:min(places, len(significant))] + strings.Repeat("0", max(0, places-len(significant)))
	whole, err := strconv.ParseInt(nanoseconds, 10, 64)
	if err != nil {
		return 0, overflow
	}
	if places < len(significant) {
		if whole == math.MaxInt64 {
			return 0, overflow
		}
		whole++
	}
	return time.Duration(whole), nil
}

func (f *Flow) receiveBatch(ctx context.Context) (recovered bool, err error) {
	if f.issuance == nil || f.pendingBatch == nil {
		return false, fmt.Errorf("%w: missing pending issuance", ErrMalformed)
	}
	if err := f.validatePendingBatchGrant(); err != nil {
		return false, err
	}
	if err := f.validateTerminalRecovery(); err != nil {
		return false, err
	}
	if err := f.confirmReceived(ctx); err != nil {
		return false, err
	}
	prior := f.issuance.Record()
	if f.terminalRecovery != nil {
		prior = f.terminalRecovery.Record
	}
	next, err := issuance.Restore(f.issuance.Record())
	if err != nil {
		return false, err
	}
	batch := *f.pendingBatch
	if batch.GrantKeyID != "" || batch.GrantClientInstanceKeyID != "" {
		// The grant keys in the batch are this flow's.
		batch.GrantKeyFlow = f.id
	}
	result, err := f.client.issuances.ReceiveIssuedBatch(ctx, next, batch)
	if result.GrantVersion != 0 {
		f.grantVersion = result.GrantVersion
	}
	unknownGrantVersion := f.refresh == nil && f.token.RefreshToken != "" && f.targetIndex+1 < len(f.targets) && f.grantVersion == 0
	// The original Add acknowledgment remains required after a new terminal decision.
	if result.Terminal != nil && (!result.Terminal.NewDecision || result.Terminal.State == issuance.StateCompleted && unknownGrantVersion) {
		end := *result.Terminal
		if end.Mode != issuance.EndModeReconcile || len(end.HolderKeys)+len(end.GrantKeys) != 0 {
			return false, errors.Join(err, issuance.ErrTransition)
		}
		if end.State == issuance.StateCompleted && len(prior.Issued) == 0 {
			return false, errors.Join(err, fmt.Errorf("%w: original verified issuance record is missing", wallet.ErrUnavailable))
		}
		if next.State() != end.State || next.ID() != end.ID || end.Dataset != next.Dataset(prior.CredentialIdentifier) {
			return false, errors.Join(err, wallet.ErrConflict)
		}
		if end.State == issuance.StateFailed {
			f.issuance = next
			f.pendingBatch, f.terminalRecovery, f.transactionID, f.notificationID = nil, nil, "", ""
			f.stage = ended
			return false, err
		}
		if match := f.validateTerminalBatch(prior); match != nil {
			return false, errors.Join(err, match)
		}
		if len(end.CredentialIDs) != len(prior.Issued) {
			return false, errors.Join(err, wallet.ErrConflict)
		}
		for n, id := range end.CredentialIDs {
			if id != prior.Issued[n].ID {
				return false, errors.Join(err, wallet.ErrConflict)
			}
		}
		f.issuance = next
		f.terminalRecovery = &terminalRecovery{TargetIndex: f.targetIndex, Record: prior}
		if unknownGrantVersion {
			return false, errors.Join(err, fmt.Errorf("%w: original Add grant version is unknown", wallet.ErrUnavailable))
		}
		return true, f.advanceTerminal(ctx, next)
	}
	if f.terminalRecovery != nil {
		return false, errors.Join(err, issuance.ErrTransition)
	}
	f.issuance = next
	if result.Failed != nil {
		// Add may have stored a grant before the failed reply. Only the repository can retire its keys.
		hadGrantCandidate := f.pendingBatch.Grant != nil
		f.pendingBatch, f.transactionID = nil, ""
		f.stage = ended
		f.notify(ctx, *result.Failed)
		if hadGrantCandidate {
			return false, err
		}
		return false, f.refuse(ctx, err)
	}
	if len(result.Events) > 0 {
		event := issuance.Completed{ID: f.issuance.ID()}
		f.notify(ctx, event)
		return false, f.advanceTerminal(ctx, next)
	}
	f.stage = authorized
	return false, err
}

func notificationEvent(event any) string {
	switch e := event.(type) {
	case issuance.Completed:
		return "credential_accepted"
	case issuance.Failed:
		if e.ByUser {
			return "credential_deleted"
		}
		return "credential_failure"
	default:
		return ""
	}
}

func (f *Flow) notify(ctx context.Context, event any) {
	if err := f.sendNotification(ctx, event); err != nil {
		// Notifications are optional (OpenID4VCI §11), so delivery failure cannot change issuance.
		f.client.options.Logger.WarnContext(ctx, "credential notification unavailable", "count", 1, "error", "unavailable")
	}
}

func (f *Flow) sendNotification(ctx context.Context, event any) error {
	name := notificationEvent(event)
	if name == "" || f.notificationID == "" || f.metadata.NotificationEndpoint == "" || f.notified[f.notificationID] {
		return nil
	}
	if err := f.validateRegistration(); err != nil {
		return err
	}
	raw, err := wire.Marshal(map[string]any{"notification_id": f.notificationID, "event": name})
	if err != nil {
		return err
	}
	if f.notified == nil {
		f.notified = map[string]bool{}
	}
	f.notified[f.notificationID] = true
	stage := f.stage
	defer func() { f.stage = stage }()
	_, err = f.post(ctx, f.metadata.NotificationEndpoint, "application/json", raw, resourceRequest)
	return err
}
