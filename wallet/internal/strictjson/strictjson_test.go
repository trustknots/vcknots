package strictjson_test

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/strictjson"
)

type entry struct {
	Type          string   `json:"type"`
	CredentialIDs []string `json:"credential_ids"`
}

func TestStrictUnmarshal(t *testing.T) {
	refused := []struct{ name, doc string }{
		{"unknown member", `{"type":"a","credential_ids":["q"],"amount":1}`},
		{"duplicate member", `{"type":"a","type":"b"}`},
		{"case-variant member", `{"TYPE":"a"}`},
		{"trailing data", `{"type":"a"} {}`},
		{"trailing bracket", `{"type":"a"}]`},
	}
	for _, tt := range refused {
		var got entry
		if err := strictjson.Unmarshal([]byte(tt.doc), &got); err == nil {
			t.Errorf("%s: Unmarshal(%s) = %+v, nil; want an error", tt.name, tt.doc, got)
		}
	}

	var got entry
	if err := strictjson.Unmarshal([]byte(`{"type":"a","credential_ids":["q1","q2"]}`), &got); err != nil {
		t.Fatalf("valid document: %v", err)
	}
	if got.Type != "a" || len(got.CredentialIDs) != 2 || got.CredentialIDs[1] != "q2" {
		t.Errorf("valid document decoded as %+v", got)
	}
}
