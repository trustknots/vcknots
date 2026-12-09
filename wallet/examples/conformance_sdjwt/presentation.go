package main

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

func (r *exampleWallet) presentAndReport(ctx context.Context, invocation string) error {
	delivery, err := r.present(ctx, invocation, true)
	if err != nil {
		if reason := presentationRefusalReason(err); reason != "" {
			r.logger.Warn("Presentation refused", "reason", reason)
		}
		return err
	}
	if delivery.RedirectURI != "" {
		r.logger.Info("Verifier requested redirect", "redirect_uri", delivery.RedirectURI)
	}
	return nil
}

func presentationRefusalReason(err error) string {
	switch {
	case errors.Is(err, oid4vp.ErrVerifierSignature):
		return "Verifier signature verification failed"
	case errors.Is(err, presentation.ErrPrefix):
		return "Verifier identification method is unsupported"
	case errors.Is(err, presentation.ErrUnauthenticated):
		return "Verifier authentication failed"
	case errors.Is(err, presentation.ErrMalformed):
		return "The presentation request is malformed"
	case errors.Is(err, presentation.ErrUnsatisfied):
		return "No credential satisfies the presentation request"
	case errors.Is(err, presentation.ErrRefused):
		return "The presentation request did not pass validation"
	default:
		return ""
	}
}

func (r *exampleWallet) present(ctx context.Context, invocation string, approve bool) (oid4vp.Delivery, error) {
	exchange, err := r.verifier.ReceiveRequest(ctx, invocation)
	if err != nil {
		if exchange != nil {
			return decline(ctx, exchange, err)
		}
		return oid4vp.Delivery{}, err
	}
	session, err := exchange.Session()
	if err != nil {
		return oid4vp.Delivery{}, err
	}
	if !approve {
		return decline(ctx, exchange, presentation.ErrUnsatisfied)
	}
	matches, request := session.Matches(), session.Request()
	wanted := map[string]bool{}
	var choices []int
	for i, set := range matches.Sets {
		if len(set.Options) == 0 {
			if request.Query.CredentialSets[i].Required {
				r.logStored(ctx)
				return decline(ctx, exchange, presentation.ErrUnsatisfied)
			}
			choices = append(choices, -1)
			continue
		}
		choice := set.Options[0]
		choices = append(choices, choice)
		for _, id := range request.Query.CredentialSets[i].Options[choice] {
			wanted[id] = true
		}
	}
	var selections []presentation.Selection
	for _, query := range matches.Queries {
		if len(matches.Sets) > 0 && !wanted[query.QueryID] {
			continue
		}
		if len(query.Answers) == 0 {
			r.logStored(ctx)
			return decline(ctx, exchange, fmt.Errorf("%w: no credential for %q", presentation.ErrUnsatisfied, query.QueryID))
		}
		answer := query.Answers[0]
		selections = append(selections, presentation.Selection{QueryID: query.QueryID, CredentialID: answer.CredentialID, Disclose: answer.Disclose})
	}
	for i, data := range request.TransactionData {
		selected := slices.IndexFunc(selections, func(s presentation.Selection) bool { return slices.Contains(data.CredentialIDs, s.QueryID) })
		if selected < 0 {
			return decline(ctx, exchange, presentation.ErrUnsatisfied)
		}
		selections[selected].TransactionData = append(selections[selected].TransactionData, i)
	}
	if err := session.Select(selections, choices); err != nil {
		return decline(ctx, exchange, err)
	}
	view, err := session.View()
	if err != nil {
		return oid4vp.Delivery{}, err
	}
	r.logger.Info("Approving example presentation", "verifier", view.Verifier.Identity(), "claims", view.Items, "transaction_data", view.TransactionData)
	if err := session.Approve(view.Version); err != nil {
		return oid4vp.Delivery{}, err
	}
	return exchange.Send(ctx)
}

func decline(ctx context.Context, exchange *oid4vp.Exchange, cause error) (oid4vp.Delivery, error) {
	session, err := exchange.Session()
	if err != nil {
		return oid4vp.Delivery{}, errors.Join(cause, err)
	}
	if _, err := session.Decline(0); err != nil {
		return oid4vp.Delivery{}, errors.Join(cause, err)
	}
	delivery, err := exchange.Send(ctx)
	return delivery, errors.Join(cause, err)
}

func (r *exampleWallet) logStored(ctx context.Context) {
	stored, err := r.wallet.Credentials().List(ctx)
	if err != nil {
		r.logger.Warn("Cannot list stored credentials", "error", "unavailable")
		return
	}
	if len(stored) == 0 {
		r.logger.Warn("No stored credential; receive or import one first")
	}
	r.logger.Info("Stored credential does not satisfy the request", "stored", len(stored))
}
