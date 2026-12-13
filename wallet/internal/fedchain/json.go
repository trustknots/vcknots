package fedchain

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"math/big"
)

// decodeObject decodes a JSON object with numbers kept as json.Number, refusing duplicate member names.
func decodeObject(data []byte) (map[string]any, error) {
	if !jsontext.Value(data).IsValid() {
		return nil, errors.New("invalid JSON or duplicate member name")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil {
		return nil, err
	}
	if object == nil {
		return nil, errors.New("JSON value is not an object")
	}
	return object, nil
}

// asStrings reports value as an array whose every item is a string.
func asStrings(value any) ([]string, bool) {
	items, ok := value.([]any)
	if !ok {
		return nil, false
	}
	values := make([]string, len(items))
	for i, item := range items {
		if values[i], ok = item.(string); !ok {
			return nil, false
		}
	}
	return values, true
}

// asNonEmptyStrings is asStrings refusing an empty string item; the array itself may be empty.
func asNonEmptyStrings(value any) ([]string, bool) {
	values, ok := asStrings(value)
	for _, v := range values {
		if v == "" {
			return nil, false
		}
	}
	return values, ok
}

func toJSONArray(values []string) []any {
	items := make([]any, len(values))
	for i, v := range values {
		items[i] = v
	}
	return items
}

func cloneObject(object map[string]any) map[string]any {
	clone := make(map[string]any, len(object))
	for k, v := range object {
		clone[k] = cloneJSON(v)
	}
	return clone
}

// cloneJSON deep-copies a value decoded by decodeObject.
func cloneJSON(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneObject(typed)
	case []any:
		clone := make([]any, len(typed))
		for i, v := range typed {
			clone[i] = cloneJSON(v)
		}
		return clone
	default:
		return typed
	}
}

// equalJSON compares decoded JSON structurally: object member order and number spelling ("1" and "1.0") do not matter.
func equalJSON(left, right any) bool {
	switch l := left.(type) {
	case json.Number:
		r, ok := right.(json.Number)
		if !ok {
			return false
		}
		a, okA := new(big.Rat).SetString(l.String())
		b, okB := new(big.Rat).SetString(r.String())
		return okA && okB && a.Cmp(b) == 0
	case map[string]any:
		r, ok := right.(map[string]any)
		if !ok || len(l) != len(r) {
			return false
		}
		for k, v := range l {
			if w, ok := r[k]; !ok || !equalJSON(v, w) {
				return false
			}
		}
		return true
	case []any:
		r, ok := right.([]any)
		if !ok || len(l) != len(r) {
			return false
		}
		for i := range l {
			if !equalJSON(l[i], r[i]) {
				return false
			}
		}
		return true
	default:
		return left == right
	}
}

// jsonInteger reads an integral json.Number; "5" and "5.0" both are.
func jsonInteger(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	rat, ok := new(big.Rat).SetString(number.String())
	if !ok || !rat.IsInt() || !rat.Num().IsInt64() {
		return 0, false
	}
	return rat.Num().Int64(), true
}
