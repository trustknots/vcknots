package issuance_test

import (
	"encoding/hex"
	"errors"
	"testing"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
)

const namespace = "0123456789abcdef0123456789abcdef"

func TestAdmissionRefSpelling(t *testing.T) {
	for _, row := range []struct {
		name string
		ref  issuance.AdmissionRef
		ok   bool
	}{
		{"canonical", issuance.AdmissionRef{Namespace: namespace, ID: "a/1"}, true},
		{"largest sequence", issuance.AdmissionRef{Namespace: namespace, ID: "a/18446744073709551615"}, true},
		{"zero", issuance.AdmissionRef{}, false},
		{"uppercase namespace", issuance.AdmissionRef{Namespace: "0123456789ABCDEF0123456789abcdef", ID: "a/1"}, false},
		{"short namespace", issuance.AdmissionRef{Namespace: namespace[:31], ID: "a/1"}, false},
		{"long namespace", issuance.AdmissionRef{Namespace: namespace + "0", ID: "a/1"}, false},
		{"padded namespace", issuance.AdmissionRef{Namespace: " " + namespace[1:], ID: "a/1"}, false},
		{"base64url namespace", issuance.AdmissionRef{Namespace: "0123456789abcdef0123456789abcde_", ID: "a/1"}, false},
		{"fullwidth digit", issuance.AdmissionRef{Namespace: "０123456789abcdef0123456789abcd", ID: "a/1"}, false},
		{"sequence zero", issuance.AdmissionRef{Namespace: namespace, ID: "a/0"}, false},
		{"leading zero", issuance.AdmissionRef{Namespace: namespace, ID: "a/01"}, false},
		{"signed", issuance.AdmissionRef{Namespace: namespace, ID: "a/+1"}, false},
		{"overflow", issuance.AdmissionRef{Namespace: namespace, ID: "a/18446744073709551616"}, false},
		{"grant prefix", issuance.AdmissionRef{Namespace: namespace, ID: "g/1"}, false},
		{"trailing space", issuance.AdmissionRef{Namespace: namespace, ID: "a/1 "}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			err := row.ref.Validate()
			if row.ok != (err == nil) || err != nil && !errors.Is(err, credential.ErrMalformed) {
				t.Fatalf("Validate(%+v) = %v, want ok=%t or credential.ErrMalformed", row.ref, err, row.ok)
			}
		})
	}
}

// Any 16 bytes the bbolt store generates, written as it writes them, are a
// namespace; every other spelling of the same bytes is not.
func TestNamespaceMatchesStoreSerializationProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		raw := rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(t, "namespace bytes")
		canonical := hex.EncodeToString(raw)
		if err := issuance.ValidateNamespace(canonical); err != nil {
			t.Fatalf("ValidateNamespace(%q) = %v", canonical, err)
		}
		upper := []byte(canonical)
		for i, c := range upper {
			if c >= 'a' && c <= 'f' {
				upper[i] = c - 'a' + 'A'
				if issuance.ValidateNamespace(string(upper)) == nil {
					t.Fatalf("ValidateNamespace accepted %q", upper)
				}
				break
			}
		}
	})
}

func TestAdmissionIDRoundTripProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.Uint64Min(1).Draw(t, "sequence")
		got, err := issuance.AdmissionSequence(issuance.AdmissionID(n))
		if err != nil || got != n {
			t.Fatalf("AdmissionSequence(AdmissionID(%d)) = %d, %v", n, got, err)
		}
	})
}
