package presentation

import "fmt"

var channelNames = map[Channel]string{Channel(0): "none", ChannelRedirect: "redirect", ChannelDCAPI: "dc_api"}

// MarshalText encodes the Channel as its wire name.
func (v Channel) MarshalText() ([]byte, error) { return marshalName(channelNames, v) }

// UnmarshalText decodes a defined Channel name.
func (v *Channel) UnmarshalText(b []byte) error { return unmarshalName(channelNames, v, b) }

var stateNames = map[State]string{State(0): "none", StateOpen: "open", StateSelected: "selected", StateApproved: "approved", StateClosed: "closed", StateRefused: "refused"}

// MarshalText encodes the State as its wire name.
func (v State) MarshalText() ([]byte, error) { return marshalName(stateNames, v) }

// UnmarshalText decodes a defined State name.
func (v *State) UnmarshalText(b []byte) error { return unmarshalName(stateNames, v, b) }

var outcomeNames = map[Outcome]string{Outcome(0): "none", OutcomeDelivered: "delivered", OutcomeDeclined: "declined", OutcomeUndelivered: "undelivered", OutcomeUnknown: "unknown"}

// MarshalText encodes the Outcome as its wire name.
func (v Outcome) MarshalText() ([]byte, error) { return marshalName(outcomeNames, v) }

// UnmarshalText decodes a defined Outcome name.
func (v *Outcome) UnmarshalText(b []byte) error { return unmarshalName(outcomeNames, v, b) }

var declineReasonNames = map[DeclineReason]string{DeclineReason(0): "none", DeclineReasonDenied: "denied", DeclineReasonInvalidRequest: "invalid_request", DeclineReasonUnknownQuery: "unknown_query", DeclineReasonUnsupportedResponse: "unsupported_response", DeclineReasonInvalidTransaction: "invalid_transaction"}

// MarshalText encodes the DeclineReason as its wire name.
func (r DeclineReason) MarshalText() ([]byte, error) { return marshalName(declineReasonNames, r) }

// UnmarshalText decodes a defined DeclineReason name.
func (r *DeclineReason) UnmarshalText(b []byte) error { return unmarshalName(declineReasonNames, r, b) }

func marshalName[T comparable](names map[T]string, value T) ([]byte, error) {
	name, ok := names[value]
	if !ok {
		return nil, fmt.Errorf("%w: unknown %T %v", ErrMalformed, value, value)
	}
	return []byte(name), nil
}

func unmarshalName[T comparable](names map[T]string, value *T, b []byte) error {
	for v, name := range names {
		if name == string(b) {
			*value = v
			return nil
		}
	}
	return fmt.Errorf("%w: unknown %T %q", ErrMalformed, *value, b)
}
