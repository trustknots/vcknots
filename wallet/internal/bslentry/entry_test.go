package bslentry_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/bslentry"
)

func TestMessages(t *testing.T) {
	for _, row := range []struct {
		name    string
		fields  string
		want    []credential.StatusMessage
		refused bool
	}{
		{name: "absent"},
		{name: "explicit empty", fields: `,"statusMessage":[]`, refused: true},
		{name: "one bit", fields: `,"statusMessage":[{"status":"0x1","message":"set"},{"status":"0x0","message":"unset"}]`, want: []credential.StatusMessage{{Value: 0, Message: "unset"}, {Value: 1, Message: "set"}}},
		{name: "ordered by value", fields: `,"statusSize":2,"statusMessage":[{"status":"0x3","message":"three"},{"status":"0x0","message":"zero"},{"status":"0x2","message":"two"},{"status":"0x1","message":"one"}]`, want: []credential.StatusMessage{{Value: 0, Message: "zero"}, {Value: 1, Message: "one"}, {Value: 2, Message: "two"}, {Value: 3, Message: "three"}}},
		{name: "missing multibit mapping", fields: `,"statusSize":2`, refused: true},
		{name: "oversized width", fields: `,"statusSize":64,"statusMessage":[]`, refused: true},
		{name: "partial mapping", fields: `,"statusMessage":[{"status":"0x0","message":"zero"}]`, refused: true},
		{name: "duplicate value", fields: `,"statusMessage":[{"status":"0x0","message":"zero"},{"status":"0x0","message":"again"}]`, refused: true},
		{name: "out of range", fields: `,"statusMessage":[{"status":"0x0","message":"zero"},{"status":"0x2","message":"two"}]`, refused: true},
		{name: "missing prefix", fields: `,"statusMessage":[{"status":"0","message":"zero"},{"status":"0x1","message":"one"}]`, refused: true},
		{name: "invalid hex", fields: `,"statusMessage":[{"status":"0xg","message":"zero"},{"status":"0x1","message":"one"}]`, refused: true},
		{name: "nonstring message", fields: `,"statusMessage":[{"status":"0x0","message":0},{"status":"0x1","message":"one"}]`, refused: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			var entry any
			raw := `{"type":"BitstringStatusListEntry","statusPurpose":"message","statusListIndex":"1","statusListCredential":"https://issuer.example/status"` + row.fields + `}`
			if err := json.Unmarshal([]byte(raw), &entry); err != nil {
				t.Fatal(err)
			}
			got, err := bslentry.Decode(entry)
			if row.refused {
				if err == nil {
					t.Fatal("accepted invalid mapping")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || !reflect.DeepEqual(got[0].Messages, row.want) {
				t.Fatalf("references = %+v; want messages %+v", got, row.want)
			}
		})
	}
}

func TestStatusSizeRepresentations(t *testing.T) {
	for _, row := range []struct {
		name    string
		value   any
		size    int
		refused bool
	}{
		{"float", float64(2), 2, false},
		{"integer JSON", json.Number("2"), 2, false},
		{"decimal JSON", json.Number("2.0"), 2, false},
		{"exponent JSON", json.Number("1e0"), 1, false},
		{"fractional JSON", json.Number("2.000000000000000000000000000001"), 0, true},
		{"fractional float", float64(1.5), 0, true},
		{"zero", json.Number("0"), 0, true},
		{"overflow", json.Number("1e100"), 0, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			entry := map[string]any{"type": "BitstringStatusListEntry", "statusPurpose": "message", "statusListIndex": "1", "statusListCredential": "https://issuer.example/status", "statusSize": row.value}
			width := row.size
			if row.refused {
				width = 2
			}
			messages := make([]any, 1<<width)
			for i := range messages {
				messages[i] = map[string]any{"status": fmt.Sprintf("0x%x", i), "message": "status"}
			}
			entry["statusMessage"] = messages
			got, err := bslentry.Decode(entry)
			if row.refused {
				if err == nil {
					t.Fatalf("accepted statusSize %v", row.value)
				}
				return
			}
			if err != nil || len(got) != 1 || got[0].Size != row.size {
				t.Fatalf("statusSize %v = %+v, %v", row.value, got, err)
			}
		})
	}
}
