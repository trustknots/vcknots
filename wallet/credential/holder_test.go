package credential_test

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
)

func holderECDSAKey(t *testing.T, public *key.PublicKey) *ecdsa.PublicKey {
	t.Helper()
	if public == nil {
		t.Fatal("holder key is missing")
	}
	cryptoKey, err := public.CryptoKey()
	if err != nil {
		t.Fatal(err)
	}
	ec, ok := cryptoKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("holder key = %T, want ECDSA", cryptoKey)
	}
	return ec
}

func TestHistoricalHolderPublic(t *testing.T) {
	f := newFixture()
	public, err := key.ParsePublicKey(keyA.JWK())
	if err != nil {
		t.Fatal(err)
	}
	f.fields.KeyBinding = &credential.KeyBinding{Method: credential.KeyBindingMethodDID, ID: "did:web:holder.example"}
	f.e.BoundKeys = []key.Ref{{ID: "wrong", Public: keyB}, {ID: "matched", Public: public}}
	parsed := f.received(t)
	v := f.v
	v.RawDigest = parsed.Digest()
	c, err := credential.Accept(parsed, v, f.checks, f.p, f.e, now, public)
	if err != nil {
		t.Fatal(err)
	}
	if c.BoundKey() != "matched" || c.HolderPublic() == nil || !bytes.Equal(c.HolderPublic().JWK(), canonicalJWK(t, public.JWK())) {
		t.Fatal("admission lost the matched public key")
	}
	before, err := json.Marshal(c.Record())
	if err != nil {
		t.Fatal(err)
	}
	original := holderECDSAKey(t, &public)
	//lint:ignore SA1019 Raw coordinate access proves defensive copying against caller mutation.
	original.X.SetInt64(0)
	record := c.Record()
	out := holderECDSAKey(t, record.HolderPublic)
	//lint:ignore SA1019 Raw coordinate access proves defensive copying against caller mutation.
	out.X.SetInt64(1)
	getter := holderECDSAKey(t, c.HolderPublic())
	//lint:ignore SA1019 Raw coordinate access proves defensive copying against caller mutation.
	getter.X.SetInt64(2)
	independent := holderECDSAKey(t, c.HolderPublic())
	expected := holderECDSAKey(t, &keyA)
	//lint:ignore SA1019 Raw coordinate access proves defensive copying against caller mutation.
	if independent.X.Cmp(expected.X) != 0 {
		t.Fatal("caller changed historical key")
	}
	var persisted credential.Record
	if err := json.Unmarshal(before, &persisted); err != nil {
		t.Fatal(err)
	}
	if err := persisted.Validate(); err != nil {
		t.Fatal(err)
	}
	restored, err := credential.Restore(persisted, parsed)
	if err != nil {
		t.Fatal(err)
	}
	restoredKey := holderECDSAKey(t, persisted.HolderPublic)
	//lint:ignore SA1019 Raw coordinate access proves defensive copying against caller mutation.
	restoredKey.X.SetInt64(3)
	historical := holderECDSAKey(t, restored.HolderPublic())
	//lint:ignore SA1019 Raw coordinate access proves defensive copying against caller mutation.
	if historical.X.Cmp(expected.X) != 0 {
		t.Fatal("Restore shared caller's historical key")
	}
	for _, change := range []func(*credential.Record){
		func(r *credential.Record) { r.HolderPublic = nil },
		func(r *credential.Record) { r.BoundKey = "" },
	} {
		var malformed credential.Record
		if err := json.Unmarshal(before, &malformed); err != nil {
			t.Fatal(err)
		}
		change(&malformed)
		if _, err := credential.Restore(malformed, parsed); err == nil {
			t.Fatal("Restore accepted incomplete DID binding")
		}
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(before, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "HolderPublic")
	missing, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(missing, &persisted); err == nil {
		t.Fatal("missing HolderPublic accepted")
	}
	// Explicit null remains valid for genuine JWK-bound records.
	jwk := newFixture().mustAccept(t).Record()
	raw, err := json.Marshal(jwk)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"HolderPublic":null`)) {
		t.Fatal("nullable member omitted")
	}
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	persisted.HolderPublic = &keyB
	if _, err := credential.Restore(persisted, newFixture().received(t)); err == nil {
		t.Fatal("JWK accepted a DID historical key")
	}
}

func canonicalJWK(t *testing.T, raw []byte) []byte {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var fields map[string]any
	if err := decoder.Decode(&fields); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestHolderPublicNormalization(t *testing.T) {
	raw := append(bytes.TrimSuffix(keyA.JWK(), []byte("}")), []byte(",\n \"unknown\": {\"z\": [9007199254740993, 1.234567890123456789, 1e+999], \"html\": \"<>&\\u2028\\u65e5\"}}")...)
	public, err := key.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture()
	f.fields.KeyBinding = &credential.KeyBinding{Method: credential.KeyBindingMethodDID, ID: "did:web:holder.example"}
	f.e.BoundKeys = []key.Ref{{ID: "admitted", Public: public}}
	parsed := f.received(t)
	v := f.v
	v.RawDigest = parsed.Digest()
	c, err := credential.Accept(parsed, v, f.checks, f.p, f.e, now, public)
	if err != nil {
		t.Fatal(err)
	}
	want := canonicalJWK(t, raw)
	if !bytes.Equal(c.HolderPublic().JWK(), want) {
		t.Fatalf("metadata lost: %s", c.HolderPublic().JWK())
	}
	record := c.Record()
	record.HolderPublic = &public
	if err := record.Validate(); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	var decoded credential.Record
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.HolderPublic.JWK(), want) {
		t.Fatal("roundtrip changed metadata")
	}
	for _, wrapper := range []string{`{"jwk":` + string(want) + `}`, `{"JWK":` + string(want) + `,"jwk":` + string(want) + `}`, `{"JWK":` + string(want) + `,"extra":0}`, `{"JWK":` + string(want) + `,"JWK":` + string(want) + `}`} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(encoded, &fields); err != nil {
			t.Fatal(err)
		}
		fields["HolderPublic"] = json.RawMessage(wrapper)
		malformed, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(malformed, &decoded); err == nil {
			t.Fatal("ambiguous holder wrapper accepted", wrapper)
		}
	}
	aliased := bytes.Replace(encoded, []byte(`"HolderPublic":`), []byte(`"holderpublic":null,"HolderPublic":`), 1)
	if err := json.Unmarshal(aliased, &decoded); err == nil {
		t.Fatal("case-variant holder member accepted")
	}
	duplicateKeyType := append(bytes.TrimSuffix(keyA.JWK(), []byte("}")), []byte(`,"kty":"EC"}`)...)
	if _, err := key.ParsePublicKey(duplicateKeyType); err == nil {
		t.Fatal("key parser accepted duplicate key type")
	}
	if normalized, err := credential.NormalizeHolderPublic(nil); err != nil || normalized != nil {
		t.Fatal("nil normalization", normalized, err)
	}
	normalized, err := credential.NormalizeHolderPublic(&public)
	if err != nil || normalized == &public || !bytes.Equal(normalized.JWK(), want) {
		t.Fatal("public normalization", normalized, err)
	}
	for _, duplicate := range []string{`"meta":{"x":1,"x":2}`, `"meta":{"x":1,"\u0078":2}`} {
		bad := append(bytes.TrimSuffix(keyA.JWK(), []byte("}")), []byte(","+duplicate+"}")...)
		key, err := key.ParsePublicKey(bad)
		if err != nil {
			t.Fatal("duplicate fixture rejected before credential oracle", err)
		}
		f.e.BoundKeys[0].Public = key
		if _, err := credential.Accept(parsed, v, f.checks, f.p, f.e, now, key); !errors.Is(err, credential.ErrRefused) || !errors.Is(err, credential.ErrKeyBinding) {
			t.Fatal("admission normalization classification", err)
		}
		record.HolderPublic = &key
		if err := record.Validate(); err == nil {
			t.Fatal("duplicate metadata accepted", duplicate)
		}
	}
}
