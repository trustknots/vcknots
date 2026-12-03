package presentation

import (
	"encoding"
	"errors"
	"reflect"
	"testing"
)

func TestEnumNames(t *testing.T) {
	for _, tt := range []struct {
		value encoding.TextMarshaler
		name  string
	}{
		{Channel(0), "none"},
		{ChannelRedirect, "redirect"},
		{ChannelDCAPI, "dc_api"},
		{State(0), "none"},
		{StateOpen, "open"},
		{StateSelected, "selected"},
		{StateApproved, "approved"},
		{StateClosed, "closed"},
		{StateRefused, "refused"},
		{Outcome(0), "none"},
		{OutcomeDelivered, "delivered"},
		{OutcomeDeclined, "declined"},
		{OutcomeUndelivered, "undelivered"},
		{OutcomeUnknown, "unknown"},
		{DeclineReason(0), "none"},
		{DeclineReasonDenied, "denied"},
		{DeclineReasonInvalidRequest, "invalid_request"},
		{DeclineReasonUnknownQuery, "unknown_query"},
		{DeclineReasonUnsupportedResponse, "unsupported_response"},
		{DeclineReasonInvalidTransaction, "invalid_transaction"},
	} {
		t.Run(reflect.TypeOf(tt.value).Name()+"/"+tt.name, func(t *testing.T) {
			text, err := tt.value.MarshalText()
			if err != nil || string(text) != tt.name {
				t.Fatalf("name = %q, %v", text, err)
			}
			decoded := reflect.New(reflect.TypeOf(tt.value))
			unmarshaler, ok := decoded.Interface().(encoding.TextUnmarshaler)
			if !ok {
				t.Fatalf("%T does not implement encoding.TextUnmarshaler", decoded.Interface())
			}
			if err := unmarshaler.UnmarshalText(text); err != nil || !reflect.DeepEqual(decoded.Elem().Interface(), tt.value) {
				t.Fatalf("decoded = %v, %v", decoded, err)
			}
		})
	}
	for _, value := range []encoding.TextUnmarshaler{new(Channel), new(State), new(Outcome), new(DeclineReason)} {
		if err := value.UnmarshalText([]byte("undefined")); !errors.Is(err, ErrMalformed) {
			t.Errorf("%T unknown name = %v", value, err)
		}
	}
	for _, value := range []encoding.TextMarshaler{Channel(-1), State(-1), Outcome(-1), DeclineReason(-1)} {
		if _, err := value.MarshalText(); !errors.Is(err, ErrMalformed) {
			t.Errorf("%T unknown value = %v", value, err)
		}
	}
}
