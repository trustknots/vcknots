package abi

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi/internal/handles"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

// ErrReference reports an unknown, stale or foreign object handle.
var ErrReference = handles.ErrReference

// ErrBusy reports an overlapping call on a held aggregate or an attempt to
// release a handle held by an in-flight operation.
var ErrBusy = errors.New("abi: aggregate busy")

// ErrorCode associates a frozen wire code with its public sentinel and error class.
type ErrorCode struct {
	Code     string
	Class    string
	Sentinel error
}

var errorCodes = []ErrorCode{
	{"config", "configuration", wallet.ErrConfig},
	{"not_found", "expected", wallet.ErrNotFound},
	{"conflict", "expected", wallet.ErrConflict},
	{"unavailable", "expected", wallet.ErrUnavailable},
	{"key_type", "expected", key.ErrKeyType},
	{"cancelled", "expected", key.ErrCancelled},
	{"invalidated", "expected", key.ErrInvalidated},
	{"unsupported", "expected", key.ErrUnsupported},
	{"credential_refused", "expected", credential.ErrRefused},
	{"credential_malformed", "expected", credential.ErrMalformed},
	{"list_refused", "expected", credential.ErrListRefused},
	{"no_rule", "expected", credential.ErrNoRule},
	{"format", "expected", credential.ErrFormat},
	{"algorithm", "expected", credential.ErrAlgorithm},
	{"key_resolution", "expected", credential.ErrKeyResolution},
	{"binding", "expected", credential.ErrBinding},
	{"types", "expected", credential.ErrTypes},
	{"not_yet_valid", "expected", credential.ErrNotYetValid},
	{"expired", "expected", credential.ErrExpired},
	{"key_binding", "expected", credential.ErrKeyBinding},
	{"revoked", "expected", credential.ErrRevoked},
	{"suspended", "expected", credential.ErrSuspended},
	{"unchecked", "expected", credential.ErrUnchecked},
	{"no_reference", "expected", credential.ErrNoReference},
	{"raw_digest", "expected", credential.ErrRawDigest},
	{"schema", "expected", credential.ErrSchema},
	{"presentation_refused", "expected", presentation.ErrRefused},
	{"presentation_malformed", "expected", presentation.ErrMalformed},
	{"unauthenticated", "expected", presentation.ErrUnauthenticated},
	{"prefix", "expected", presentation.ErrPrefix},
	{"state", "expected", presentation.ErrState},
	{"stale", "expected", presentation.ErrStale},
	{"not_disclosable", "expected", presentation.ErrNotDisclosable},
	{"unsatisfied", "expected", presentation.ErrUnsatisfied},
	{"issuance_malformed", "expected", issuance.ErrMalformed},
	{"transition", "expected", issuance.ErrTransition},
	{"too_early", "expected", issuance.ErrTooEarly},
	{"bound_key", "expected", issuance.ErrBoundKey},
	{"batch", "expected", issuance.ErrBatch},
	{"invalid_handle", "expected", ErrReference},
	{"internal", "internal", nil},
	{"oid4vci_state", "expected", oid4vci.ErrState},
	{"oid4vci_malformed", "expected", oid4vci.ErrMalformed},
	{"presentation_invalid_transaction_data", "expected", presentation.ErrInvalidTransaction},
	{"did_method", "expected", credential.ErrDIDMethod},
	{"oid4vci_refused", "expected", oid4vci.ErrRefused},
	{"busy", "expected", ErrBusy},
	{"call_cancelled", "expected", context.Canceled},
	{"deadline_exceeded", "expected", context.DeadlineExceeded},
	{"oid4vp_verifier_signature", "expected", oid4vp.ErrVerifierSignature},
}

// ErrorCodes returns the frozen code registry in assignment order.
func ErrorCodes() []ErrorCode { return slices.Clone(errorCodes) }

// Error preserves the ordered public causes of a port refusal across a binding.
type Error struct {
	Codes   []string `json:"codes"`
	Message string   `json:"message"`
}

func (e *Error) Error() string {
	message := e.Message
	for _, code := range e.Codes {
		if !slices.ContainsFunc(errorCodes, func(entry ErrorCode) bool { return entry.Code == code }) {
			message += fmt.Sprintf(" (unknown ABI code %q)", code)
		}
	}
	return message
}

func (e *Error) Unwrap() []error {
	return e.unwrap(errorCodes)
}

func (e *Error) unwrap(registries ...[]ErrorCode) []error {
	var causes []error
	for _, code := range e.Codes {
		for _, registry := range registries {
			if sentinel := errorSentinel(registry, code); sentinel != nil {
				causes = append(causes, sentinel)
				break
			}
		}
	}
	return causes
}

func errorSentinel(registry []ErrorCode, code string) error {
	for _, entry := range registry {
		if entry.Code == code {
			return entry.Sentinel
		}
	}
	return nil
}

// NewError returns err's public causes in unwrap order, or the internal code when none match.
func NewError(err error) *Error {
	return encodeRefusal(err, errorCodes)
}

func encodeRefusal(err error, registries ...[]ErrorCode) *Error {
	if err == nil {
		return nil
	}
	var fault *transportError
	if errors.As(err, &fault) {
		return &Error{Codes: []string{"internal"}, Message: err.Error()}
	}
	out := &Error{Message: err.Error()}
	var visit func(error)
	visit = func(err error) {
		if err == nil {
			return
		}
		matcher, hasMatcher := err.(interface{ Is(error) bool })
		// Match only this node so declaration order breaks ties without moving child codes.
		for _, registry := range registries {
			for _, entry := range registry {
				if entry.Sentinel != nil && (err == entry.Sentinel || hasMatcher && matcher.Is(entry.Sentinel)) && !slices.Contains(out.Codes, entry.Code) { //nolint:errorlint // Match only this node.
					out.Codes = append(out.Codes, entry.Code)
				}
			}
		}
		switch err := err.(type) { //nolint:errorlint // Visit only the immediate children of this node.
		case interface{ Unwrap() []error }:
			for _, cause := range err.Unwrap() {
				visit(cause)
			}
		case interface{ Unwrap() error }:
			visit(err.Unwrap())
		}
	}
	visit(err)
	if len(out.Codes) == 0 {
		out.Codes = []string{"internal"}
	}
	return out
}

type transportError struct {
	method string
	cause  error
}

func (e *transportError) Error() string { return "abi: binding " + e.method + ": " + e.cause.Error() }
func (e *transportError) Unwrap() error { return e.cause }

type cancellationError struct {
	method string
	cause  error
}

func (e *cancellationError) Error() string { return "abi: call " + e.method + ": " + e.cause.Error() }
func (e *cancellationError) Unwrap() error { return e.cause }
