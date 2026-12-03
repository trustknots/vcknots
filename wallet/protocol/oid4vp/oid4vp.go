package oid4vp

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// Client receives Verifier requests for the wallet and sends the holder's responses.
type Client struct {
	presentations  PresentationOperations
	http           *http.Client
	options        Options
	authenticators map[presentation.Prefix]VerifierAuthenticator
}

// New validates the wallet, HTTP client and request authentication options.
func New(w *wallet.Wallet, c *http.Client, o Options) (*Client, error) {
	if w.Presentations() == (wallet.Presentations{}) {
		return nil, fmt.Errorf("%w: oid4vp: wallet is required", wallet.ErrConfig)
	}
	return NewWithPresentations(w.Presentations(), c, o)
}

// NewWithPresentations constructs a client with the presentation operations it calls.
func NewWithPresentations(presentations PresentationOperations, c *http.Client, o Options) (*Client, error) {
	if errconfig.IsNilPort(presentations) || presentations == (wallet.Presentations{}) {
		return nil, fmt.Errorf("%w: oid4vp: presentation operations are required", wallet.ErrConfig)
	}
	return newRequestClient(presentations, c, o)
}

func newRequestClient(presentations PresentationOperations, c *http.Client, o Options) (*Client, error) {
	authenticators, err := validateRequestOptions(c, o)
	if err != nil {
		return nil, err
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.NewID == nil {
		o.NewID = rand.Text
	}
	if o.NewToken == nil {
		o.NewToken = rand.Text
	}
	o.Authenticators = nil
	o.WalletAudience = slices.Clone(o.WalletAudience)
	o.SigningAlgorithms = slices.Clone(o.SigningAlgorithms)
	o.TransactionDataTypes = slices.Clone(o.TransactionDataTypes)
	o.ResponseModes = slices.Clone(o.ResponseModes)
	return &Client{presentations: presentations, http: c, options: o, authenticators: authenticators}, nil
}

// AuthorizationError carries a suggested OAuth error code without sending it to the Verifier.
type AuthorizationError struct {
	Reason presentation.DeclineReason
	Err    error
}

// Code returns the OID4VP error code for the suggested decline reason.
func (e *AuthorizationError) Code() string { return responseCode(e.Reason) }

func responseCode(reason presentation.DeclineReason) string {
	switch reason {
	case presentation.DeclineReasonDenied:
		return "access_denied"
	case presentation.DeclineReasonInvalidRequest:
		return "invalid_request"
	case presentation.DeclineReasonUnknownQuery:
		// A scope names a credential query the wallet cannot resolve (OpenID4VP Final §5.5).
		return "invalid_scope"
	case presentation.DeclineReasonUnsupportedResponse:
		return "unsupported_response_type"
	case presentation.DeclineReasonInvalidTransaction:
		return "invalid_transaction_data"
	}
	return ""
}

// Error returns the local diagnostic, which is never sent as error_description.
func (e *AuthorizationError) Error() string { return fmt.Sprintf("oid4vp: %s: %v", e.Code(), e.Err) }

// Unwrap returns the cause of the authorization refusal.
func (e *AuthorizationError) Unwrap() error { return e.Err }

// ReceiveRequest receives and authenticates a request, returning a decline-only Exchange for authenticated parameter errors.
func (c *Client) ReceiveRequest(ctx context.Context, invocation string) (*Exchange, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	r, err := c.receiveRequest(ctx, requestInput{Invocation: invocation})
	return c.exchange(ctx, r, err, nil)
}

// DCAPIInvocation carries a Digital Credentials API request from the host platform.
type DCAPIInvocation struct {
	// Protocol selects openid4vp-v1-unsigned, openid4vp-v1-signed or openid4vp-v1-multisigned.
	Protocol string
	// Data is the protocol's JSON request object.
	Data json.RawMessage
	// Origin must come from the host platform, independently of Data.
	Origin string
}

// ReceiveDCAPIRequest applies verifier policy to a platform invocation. Signed
// requests must bind to the platform origin in expected_origins. A non-nil
// Exchange returned with an [AuthorizationError] can only be used to decline.
func (c *Client) ReceiveDCAPIRequest(ctx context.Context, invocation DCAPIInvocation) (*Exchange, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	r, err := c.receiveRequest(ctx, requestInput{DCAPI: &DCAPIInvocation{Protocol: invocation.Protocol, Origin: invocation.Origin, Data: slices.Clone(invocation.Data)}})
	return c.exchange(ctx, r, err, nil)
}

func isDeclinable(err error) bool {
	return errors.Is(err, presentation.ErrMalformed) || errors.Is(err, presentation.ErrInvalidTransaction)
}

func (c *Client) exchange(ctx context.Context, r request, receiveErr error, saved *wallet.SessionInput) (*Exchange, error) {
	if receiveErr != nil && ((len(r.Request.Verifier.Authentications) == 0 && r.Request.Channel != presentation.ChannelDCAPI) || !isDeclinable(receiveErr)) {
		return nil, receiveErr
	}
	if err := c.presentations.ValidateVerifier(r.Request); err != nil {
		return nil, errors.Join(receiveErr, err)
	}
	if receiveErr == nil || r.Request.Channel != presentation.ChannelDCAPI {
		if _, err := r.responseEncrypter(c.options.AllowHTTP); err != nil {
			return nil, errors.Join(receiveErr, err)
		}
	}
	e := &Exchange{client: c, request: r}
	if receiveErr == nil {
		var err error
		if saved == nil {
			e.session, err = c.presentations.StartSession(ctx, r.Request)
		} else {
			e.session, err = c.presentations.RestoreSession(ctx, r.Request, *saved)
		}
		if err == nil {
			return e, nil
		}
		if !isDeclinable(err) {
			return nil, err
		}
		receiveErr = err
	}
	if receiveErr != nil {
		var err *AuthorizationError
		if !errors.As(receiveErr, &err) {
			reason := presentation.DeclineReasonInvalidRequest
			if errors.Is(receiveErr, presentation.ErrInvalidTransaction) {
				reason = presentation.DeclineReasonInvalidTransaction
			}
			err = &AuthorizationError{Reason: reason, Err: receiveErr}
		}
		id := c.options.NewID()
		if saved != nil {
			if len(saved.Selections) != 0 || saved.ApprovedVersion != 0 {
				return nil, fmt.Errorf("%w: oid4vp: malformed request has saved consent: %w", presentation.ErrStale, receiveErr)
			}
			id = saved.ID
		}
		var sessionErr error
		e.session, sessionErr = presentation.NewRefusedSession(id, r.Request, err.Reason)
		if sessionErr != nil {
			return nil, errors.Join(receiveErr, sessionErr)
		}
		if saved != nil && saved.DeclineReason != 0 {
			if _, declineErr := e.session.Decline(saved.DeclineReason); declineErr != nil {
				return nil, errors.Join(receiveErr, declineErr)
			}
		}
		return e, err
	}
	return e, nil
}

func (c *Client) validate() error {
	if c == nil || c.presentations == nil || c.http == nil {
		return fmt.Errorf("%w: oid4vp: use New to configure the client", wallet.ErrConfig)
	}
	return nil
}
