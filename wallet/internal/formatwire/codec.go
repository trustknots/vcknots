// Package formatwire owns the JSON representations shared by Format boundaries.
package formatwire

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"reflect"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/jsonnumber"
	"github.com/trustknots/vcknots/wallet/internal/strictjson"
	"github.com/trustknots/vcknots/wallet/key"
)

// Marshal marshals a Format value and any additional ABI-owned types.
func Marshal(v any, extra *json.Marshalers) ([]byte, error) {
	return json.Marshal(v, json.Deterministic(true), json.FormatNilSliceAsNull(true), json.FormatNilMapAsNull(true), json.WithMarshalers(json.JoinMarshalers(marshalers, extra)))
}

// Unmarshal unmarshals a strict Format document and any additional ABI-owned types.
func Unmarshal(data []byte, v any, extra *json.Unmarshalers) error {
	return strictjson.Unmarshal(data, &wireDocument{value: v, unmarshalers: json.JoinUnmarshalers(unmarshalers, extra, jsonnumber.Unmarshalers())})
}

type wireDocument struct {
	value        any
	unmarshalers *json.Unmarshalers
}

func (d *wireDocument) UnmarshalJSONFrom(in *jsontext.Decoder) error {
	return json.UnmarshalDecode(in, d.value, json.WithUnmarshalers(d.unmarshalers))
}

func marshalAs[T, W any](convert func(T) W) *json.Marshalers {
	return json.MarshalToFunc(func(out *jsontext.Encoder, v T) error { return json.MarshalEncode(out, convert(v)) })
}

func unmarshalAs[T, W any](convert func(W) T) *json.Unmarshalers {
	return json.UnmarshalFromFunc(func(in *jsontext.Decoder, v *T) error {
		var w W
		if err := json.UnmarshalDecode(in, &w); err != nil {
			return err
		}
		*v = convert(w)
		return nil
	})
}

func jsonMarshalers(values ...*json.Marshalers) *json.Marshalers {
	return json.JoinMarshalers(append(values, json.MarshalToFunc(func(out *jsontext.Encoder, v key.PublicKey) error { return out.WriteValue(v.JWK()) }))...)
}

// Enums have no runtime marker, so named scalars (including IDs) refuse null.
func rejectNullScalar(in *jsontext.Decoder, v any) error {
	if in.PeekKind() != 'n' {
		return errors.ErrUnsupported
	}
	typ := reflect.TypeOf(v).Elem()
	if typ.PkgPath() != "" {
		switch typ.Kind() {
		case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
			reflect.Float32, reflect.Float64, reflect.String:
			return fmt.Errorf("formatwire: JSON null for %v", typ)
		}
	}
	return errors.ErrUnsupported
}

func unmarshalClaimPath(in *jsontext.Decoder, path *credential.ClaimPath) error {
	var parts []jsontext.Value
	if err := json.UnmarshalDecode(in, &parts); err != nil {
		return err
	}
	if parts == nil {
		*path = nil
		return nil
	}
	out := make(credential.ClaimPath, len(parts))
	for i, part := range parts {
		switch part.Kind() {
		case 'n':
			out[i] = nil
		case '"':
			var name string
			if err := json.Unmarshal(part, &name); err != nil {
				return err
			}
			out[i] = name
		case '0':
			var index int
			if err := json.Unmarshal(part, &index); err != nil {
				return fmt.Errorf("abi: claim path index: %w", err)
			}
			if index < 0 {
				return fmt.Errorf("abi: negative claim path index %d", index)
			}
			out[i] = index
		default:
			return fmt.Errorf("abi: claim path element %d has JSON kind %s", i, part.Kind())
		}
	}
	*path = out
	return nil
}

func jsonUnmarshalers(values ...*json.Unmarshalers) *json.Unmarshalers {
	return json.JoinUnmarshalers(json.UnmarshalFromFunc(rejectNullScalar), json.JoinUnmarshalers(values...), json.UnmarshalFromFunc(unmarshalClaimPath), json.UnmarshalFromFunc(func(in *jsontext.Decoder, v *key.PublicKey) error {
		// JWK members belong to RFC 7517 and its extensions, rather than the enclosing port schema.
		raw, err := in.ReadValue()
		if err != nil {
			return err
		}
		public, err := key.ParsePublicKey(raw)
		if err != nil {
			return err
		}
		*v = public
		return nil
	}))
}
