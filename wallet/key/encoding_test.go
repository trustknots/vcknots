package key_test

import (
	"encoding/json"
	"testing"

	"github.com/trustknots/vcknots/wallet/key"
)

func TestUseEncoding(t *testing.T) {
	for _, row := range []struct {
		value key.Use
		name  string
	}{
		{key.UseCredentialBinding, "credential_binding"},
		{key.UseDPoP, "dpop"},
		{key.UseClientInstance, "client_instance"},
	} {
		t.Run(row.name, func(t *testing.T) {
			data, err := json.Marshal(row.value)
			if err != nil || string(data) != `"`+row.name+`"` {
				t.Fatalf("Marshal = %s, %v; want %q", data, err, row.name)
			}
			var got key.Use
			if err := json.Unmarshal(data, &got); err != nil || got != row.value {
				t.Fatalf("Unmarshal = %v, %v; want %v", got, err, row.value)
			}
		})
	}
	for _, input := range []string{`"bogus"`, `""`, `"DPoP"`, `1`} {
		got := key.UseClientInstance
		if err := json.Unmarshal([]byte(input), &got); err == nil || got != key.UseClientInstance {
			t.Errorf("Unmarshal(%s) = %v, %v; want refusal without changing the value", input, got, err)
		}
	}
	for _, value := range []key.Use{0, 99} {
		if data, err := json.Marshal(value); err == nil {
			t.Errorf("Marshal(%v) = %s; want refusal", value, data)
		}
	}
}
