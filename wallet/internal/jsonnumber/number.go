// Package jsonnumber preserves numbers in open JSON data.
package jsonnumber

import (
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
)

var numbers = json.UnmarshalFromFunc(func(dec *jsontext.Decoder, value *any) error {
	if dec.PeekKind() != '0' {
		return errors.ErrUnsupported
	}
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	*value = jsonv1.Number(raw)
	return nil
})

// Unmarshalers decodes numbers in untyped JSON values without rounding.
func Unmarshalers() *json.Unmarshalers { return numbers }

// Unmarshal decodes JSON without rounding untyped numbers.
func Unmarshal(raw []byte, dst any) error {
	return json.Unmarshal(raw, dst, json.WithUnmarshalers(numbers))
}
