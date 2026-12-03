// Package strictjson decodes JSON, refusing what its Go type does not declare.
package strictjson

import json "encoding/json/v2"

// Unmarshal decodes one JSON value into a non-nil pointer. It rejects unknown
// and duplicate members and trailing data. Member matching is case-sensitive
// by default; case:ignore tags and custom unmarshalers can change it.
func Unmarshal(data []byte, v any) error {
	return json.Unmarshal(data, v, json.RejectUnknownMembers(true))
}
