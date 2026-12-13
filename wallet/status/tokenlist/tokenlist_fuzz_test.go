package tokenlist

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"reflect"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/status/internal/statuslist"
)

type fuzzTrust struct{ public key.PublicKey }

func (f fuzzTrust) ResolveKey(context.Context, credential.KeyLocator, string, credential.VerificationTime) (credential.ResolvedKeys, error) {
	return credential.ResolvedKeys{Candidates: []key.PublicKey{f.public}}, nil
}

func (fuzzTrust) VerifyCredential(context.Context, []byte, string, credential.VerificationTime) (credential.ParsedCredential, credential.Verification, error) {
	return credential.ParsedCredential{}, credential.Verification{}, errors.ErrUnsupported
}

func FuzzStatusListToken(f *testing.F) {
	f.Add([]byte(`{"iss":"https://issuer.example","sub":"https://issuer.example/status","iat":1767323045,"status_list":{"bits":2,"lst":"eJybAwAAnQCd"}}`), uint16(0))
	f.Add([]byte(`{"sub":"https://other.example","iat":0}`), uint16(1))
	f.Add([]byte(`null`), uint16(0))
	private, ok := fixture.Key(f, jose.EdDSA).(ed25519.PrivateKey)
	if !ok {
		f.Fatal("EdDSA fixture did not supply an ed25519.PrivateKey")
	}
	rawKey, err := (jose.JSONWebKey{Key: private.Public()}).MarshalJSON()
	if err != nil {
		f.Fatal(err)
	}
	public, err := key.ParsePublicKey(rawKey)
	if err != nil {
		f.Fatal(err)
	}
	trust := fuzzTrust{public}
	f.Fuzz(func(t *testing.T, raw []byte, index uint16) {
		compact, err := jws.Sign(jose.EdDSA, map[string]any{"typ": "statuslist+jwt"}, raw, func(input []byte) ([]byte, error) { return ed25519.Sign(private, input), nil })
		if err != nil {
			t.Fatal(err)
		}
		for _, input := range []string{string(raw), compact} {
			ref := credential.StatusReference{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://issuer.example/status", Index: int(index)}
			result, err := resolveQuery(t.Context(), wallet.StatusQuery{Reference: ref, Trust: trust}, ref.URI, statuslist.List{Raw: []byte(input), Fetched: fixture.Now}, credential.VerificationTime{Now: fixture.Now})
			if err != nil {
				if !errors.Is(err, credential.ErrRefused) {
					t.Fatalf("unclassified list token error: %v", err)
				}
				continue
			}
			if !reflect.DeepEqual(result.Reference, ref) || !result.CheckedAt.Equal(fixture.Now) {
				t.Fatal("status result lost its reference or verification time")
			}
			if result.Meaning != credential.MeaningListRefused && (!result.RecheckAfter.IsZero() && !result.RecheckAfter.After(fixture.Now) || !result.ValidUntil.IsZero() && !result.ValidUntil.After(fixture.Now)) {
				t.Fatal("accepted status has expired freshness")
			}
		}
	})
}

func FuzzStatusListBits(f *testing.F) {
	var compressed bytes.Buffer
	w := zlib.NewWriter(&compressed)
	if _, err := w.Write([]byte{0x9c, 0x03}); err != nil {
		f.Fatal(err)
	}
	if err := w.Close(); err != nil {
		f.Fatal(err)
	}
	for _, bits := range []uint8{1, 2, 4, 8, 3} {
		f.Add(base64.RawURLEncoding.EncodeToString(compressed.Bytes()), bits, uint16(1))
	}
	f.Add("", uint8(1), uint16(0))
	f.Fuzz(func(t *testing.T, encoded string, bits uint8, index uint16) {
		value, err := readValue(int(bits), encoded, int(index))
		if err != nil {
			return
		}
		if bits != 1 && bits != 2 && bits != 4 && bits != 8 {
			t.Fatal("invalid status width accepted")
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		r, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close() //nolint:errcheck // Closing the in-memory inflater after reading is cleanup only.
		list, err := io.ReadAll(io.LimitReader(r, maxInflatedBytes+1))
		bit := int(index) * int(bits)
		if err != nil || len(list) > maxInflatedBytes || bit/8 >= len(list) {
			t.Fatalf("accepted invalid status stream: %v", err)
		}
		want := uint8(0)
		for offset := 0; offset < int(bits); offset++ {
			if list[(bit+offset)/8]&(1<<((bit+offset)%8)) != 0 {
				want |= 1 << offset
			}
		}
		if value != want {
			t.Fatalf("LSB status value = %d, want %d", value, want)
		}
	})
}
