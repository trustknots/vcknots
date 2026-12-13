package bitstring

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/vcdm"
	"github.com/trustknots/vcknots/wallet/status/internal/statuslist"
)

// fuzzEncodedList returns a list with the minimum 131072 entries of up to 8 bits, whose first byte is first.
func fuzzEncodedList(f *testing.F, first byte) string {
	f.Helper()
	list := make([]byte, 131072)
	list[0] = first
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write(list); err != nil {
		f.Fatal(err)
	}
	if err := w.Close(); err != nil {
		f.Fatal(err)
	}
	return "u" + base64.RawURLEncoding.EncodeToString(compressed.Bytes())
}

func FuzzBitstringDecode(f *testing.F) {
	encoded := fuzzEncodedList(f, 0b1011_0000)
	for _, size := range []uint8{1, 2, 3, 8} {
		f.Add(encoded, size, uint32(0))
		f.Add(encoded, size, uint32(1))
	}
	f.Add(encoded[1:], uint8(1), uint32(0))
	f.Add("u", uint8(1), uint32(0))
	f.Fuzz(func(t *testing.T, encoded string, size uint8, index uint32) {
		value, err := decode(encoded, int(size), int(index))
		if err != nil {
			return
		}
		compressed, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(encoded, "u"))
		if !strings.HasPrefix(encoded, "u") || err != nil {
			t.Fatalf("accepted list without multibase base64url: %v", err)
		}
		r, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close() //nolint:errcheck // Closing the in-memory inflater after reading is cleanup only.
		list, err := io.ReadAll(io.LimitReader(r, maxInflatedBytes+1))
		entries := len(list) * 8 / int(size)
		if err != nil || len(list) > maxInflatedBytes || entries < 131072 || int(index) >= entries {
			t.Fatalf("accepted invalid status list: %v", err)
		}
		want := 0
		for bit := int(index) * int(size); bit < (int(index)+1)*int(size); bit++ {
			want = want<<1 | int(list[bit/8]>>(7-bit%8)&1)
		}
		if value != want {
			t.Fatalf("MSB status value = %d, want %d", value, want)
		}
	})
}

type fuzzListTrust struct{ parsed credential.ParsedCredential }

func (fuzzListTrust) ResolveKey(context.Context, credential.KeyLocator, string, credential.VerificationTime) (credential.ResolvedKeys, error) {
	return credential.ResolvedKeys{}, errors.ErrUnsupported
}

func (f fuzzListTrust) VerifyCredential(context.Context, []byte, string, credential.VerificationTime) (credential.ParsedCredential, credential.Verification, error) {
	return f.parsed, credential.Verification{}, nil
}

func FuzzBitstringStatusList(f *testing.F) {
	const uri = "https://issuer.example/status/1"
	messages := []credential.StatusMessage{{Value: 0, Message: "zero"}, {Value: 1, Message: "one"}, {Value: 2, Message: "two"}, {Value: 3, Message: "three"}}
	refs := []credential.StatusReference{
		{Purpose: "revocation", Size: 1},
		{Purpose: "suspension", Size: 1},
		{Purpose: "refresh", Size: 1},
		{Purpose: "message", Size: 2, Messages: messages},
		{Purpose: "custom", Size: 1},
	}
	for i := range refs {
		refs[i].Mechanism, refs[i].URI = credential.StatusMechanismBitstringStatusList, uri
		if err := refs[i].Validate(); err != nil {
			f.Fatal(err)
		}
	}
	encoded := fuzzEncodedList(f, 0b1101_0000)
	for i, ref := range refs {
		claims, err := json.Marshal(map[string]any{
			"type":              []string{"VerifiableCredential", "BitstringStatusListCredential"},
			"credentialSubject": map[string]any{"type": "BitstringStatusList", "statusPurpose": ref.Purpose, "encodedList": encoded},
		})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(claims, uint8(i), uint32(0))
		f.Add(claims, uint8(i), uint32(1))
	}
	f.Add([]byte(`{"type":"BitstringStatusListCredential","credentialSubject":[]}`), uint8(0), uint32(0))
	f.Fuzz(func(t *testing.T, raw []byte, choice uint8, index uint32) {
		var claims credential.Claims
		if err := json.Unmarshal(raw, &claims); err != nil {
			return
		}
		types, _ := vcdm.Strings(claims["type"]) //nolint:errcheck // Invalid types intentionally reach the resolver as a missing type list.
		ref := refs[int(choice)%len(refs)]
		ref.Index = int(index)
		query := wallet.StatusQuery{Reference: ref, Trust: fuzzListTrust{credential.ParsedCredential{Types: types, Claims: claims}}}
		result, err := resolveQuery(t.Context(), query, uri, statuslist.List{Raw: raw, MediaType: "application/vc", Fetched: fixture.Now}, credential.VerificationTime{Now: fixture.Now})
		if err != nil {
			t.Fatalf("list refusal escaped outcome: %v", err)
		}
		if !reflect.DeepEqual(result.Reference, ref) || !result.CheckedAt.Equal(fixture.Now) {
			t.Fatal("status result lost its reference or verification time")
		}
		if result.Meaning == credential.MeaningListRefused {
			return
		}
		if result.Value < 0 || result.Value >= 1<<ref.Size {
			t.Fatalf("status value %d exceeds %d bits", result.Value, ref.Size)
		}
		switch {
		case ref.Purpose == "message":
			if result.Meaning != credential.MeaningMessage || result.Message != messages[result.Value].Message {
				t.Fatal("status message differs from the reference mapping")
			}
		case result.Value == 0:
			if result.Meaning != credential.MeaningValid {
				t.Fatal("unset status is not valid")
			}
		case ref.Purpose == "revocation" && (result.Meaning != credential.MeaningRevoked || !result.Final):
			t.Fatal("set revocation status is not final revocation")
		}
	})
}
