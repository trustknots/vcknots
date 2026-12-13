package recordcodec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
)

func fixtureRecord() credential.Record {
	return credential.Record{Schema: credential.RecordSchema, Raw: []byte("a"), Dataset: "d", BoundKey: "a", Version: 1, AddedVersion: 1, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
}

func encodedFixture(t *testing.T) (credential.Record, EncodedRecord) {
	t.Helper()
	r := fixtureRecord()
	r.Raw = []byte{0, 255, '<', '>'}
	r.Format, r.PolicyDigest = "opaque", "policy"
	r.LastPresentationPreparedAt = time.Unix(20, 0).UTC()
	r.Verification.At = time.Unix(10, 0).UTC()
	r.Verification.Meta = map[string][][]string{"key": {{"value"}}}
	r.StatusChecks = []credential.StatusCheck{{Meaning: credential.MeaningSuspended, Value: 1, CheckedAt: time.Unix(15, 0).UTC()}}
	r.Issuance.CredentialIssuer = "https://issuer.example"
	encoded, err := EncodeRecord(credential.IDFromRaw(r.Raw), r)
	if err != nil {
		t.Fatal(err)
	}
	return r, encoded
}

func TestRecordCodec(t *testing.T) {
	want, encoded := encodedFixture(t)
	before, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRecord(credential.IDFromRaw(want.Raw), encoded.Envelope, encoded.Payload)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	after, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("encoding mutated input")
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(encoded.Payload, &members); err != nil {
		t.Fatal(err)
	}
	if len(members) != 8 {
		t.Fatal("metadata leaked into payload", members)
	}
	// Whitespace changes exact bytes without changing any decoded field.
	spaced := append([]byte(" \n"), encoded.Payload...)
	if _, err := DecodeRecord(credential.IDFromRaw(want.Raw), encoded.Envelope, spaced); !errors.Is(err, credential.ErrSchema) {
		t.Fatal("normalized digest accepted", err)
	}
	var e Envelope
	if err := json.Unmarshal(encoded.Envelope, &e); err != nil {
		t.Fatal(err)
	}
	e.PayloadSHA256 = fmtDigest(spaced)
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeRecord(credential.IDFromRaw(want.Raw), raw, spaced); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("exact bytes refused", err)
	}
}

func fmtDigest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func TestRecordRequiredMembers(t *testing.T) {
	r, encoded := encodedFixture(t)
	for _, envelope := range []bool{true, false} {
		original := encoded.Payload
		if envelope {
			original = encoded.Envelope
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(original, &fields); err != nil {
			t.Fatal(err)
		}
		for name := range fields {
			for _, fault := range []string{"missing", "null", "case", "duplicate"} {
				if !envelope && fault == "null" && (name == "Raw" || name == "Status" || name == "HolderPublic") {
					continue
				}
				t.Run(name+"/"+fault, func(t *testing.T) {
					var changed map[string]json.RawMessage
					if err := json.Unmarshal(original, &changed); err != nil {
						t.Fatal(err)
					}
					switch fault {
					case "missing":
						delete(changed, name)
					case "null":
						changed[name] = json.RawMessage("null")
					case "case":
						delete(changed, name)
						changed[strings.ToUpper(name)] = fields[name]
					}
					raw, err := json.Marshal(changed)
					if err != nil {
						t.Fatal(err)
					}
					if fault == "duplicate" {
						raw = append(append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"`+name+`":`)...), append(fields[name], '}')...)
					}
					e, p := encoded.Envelope, raw
					if envelope {
						e, p = raw, encoded.Payload
					} else {
						var header Envelope
						if err := json.Unmarshal(e, &header); err != nil {
							t.Fatal(err)
						}
						header.PayloadSHA256 = fmtDigest(p)
						e, err = json.Marshal(header)
						if err != nil {
							t.Fatal(err)
						}
					}
					if _, err := DecodeRecord(credential.IDFromRaw(r.Raw), e, p); !errors.Is(err, credential.ErrSchema) {
						t.Fatalf("accepted %s: %v", raw, err)
					}
				})
			}
		}
		unknown := append(append([]byte{}, original[:len(original)-1]...), []byte(`,"unknown":0}`)...)
		e, p := encoded.Envelope, unknown
		if envelope {
			e, p = unknown, encoded.Payload
		}
		if _, err := DecodeRecord(credential.IDFromRaw(r.Raw), e, p); !errors.Is(err, credential.ErrSchema) {
			t.Fatal("unknown member accepted", err)
		}
	}
}

func TestRecordRefusalsRetainCauses(t *testing.T) {
	r, encoded := encodedFixture(t)
	_, err := DecodeRecord(credential.IDFromRaw(r.Raw), encoded.Envelope, []byte("{"))
	var syntax *json.SyntaxError
	var strict *jsontext.SyntacticError
	if !errors.Is(err, credential.ErrSchema) || !errors.As(err, &syntax) || !errors.As(err, &strict) || !strings.Contains(err.Error(), "digest") {
		t.Fatal("lost schema/decoder/checksum cause", err)
	}
	for _, mutate := range []func(*Envelope){
		func(e *Envelope) { e.ID = "other" }, func(e *Envelope) { e.RecordSchema = "3.0.0" }, func(e *Envelope) { e.AddedVersion = 0 }, func(e *Envelope) { e.AddedVersion = e.Version + 1 }, func(e *Envelope) { e.PayloadCodec = "record-payload-json-2" }, func(e *Envelope) { e.PayloadSHA256 = strings.ToUpper(e.PayloadSHA256) }, func(e *Envelope) { e.Dataset = "" },
	} {
		var e Envelope
		if err := json.Unmarshal(encoded.Envelope, &e); err != nil {
			t.Fatal(err)
		}
		mutate(&e)
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeRecord(credential.IDFromRaw(r.Raw), raw, encoded.Payload); !errors.Is(err, credential.ErrSchema) {
			t.Fatal("invalid envelope admitted", err)
		}
	}
	badEnum := bytes.Replace(encoded.Payload, []byte(`"url"`), []byte(`"future"`), 1)
	_, err = DecodeRecord(credential.IDFromRaw(r.Raw), encoded.Envelope, badEnum)
	if !errors.Is(err, credential.ErrSchema) || !errors.Is(err, credential.ErrMalformed) {
		t.Fatal("enum cause lost", err)
	}
	var e Envelope
	if err := json.Unmarshal(encoded.Envelope, &e); err != nil {
		t.Fatal(err)
	}
	e.ID = credential.IDFromRaw([]byte("different"))
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeRecord(e.ID, raw, encoded.Payload); !errors.Is(err, credential.ErrSchema) {
		t.Fatal("Raw mismatch admitted", err)
	}
	r.Verification.Issuer.Kind = 999
	if _, err := EncodeRecord(credential.IDFromRaw(r.Raw), r); err == nil || errors.Is(err, credential.ErrSchema) {
		t.Fatal("invalid input classification", err)
	}
}

func TestNullablePayloadMembers(t *testing.T) {
	r := fixtureRecord()
	r.Raw = nil
	r.StatusChecks = nil
	encoded, err := EncodeRecord(credential.IDFromRaw(nil), r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRecord(credential.IDFromRaw(nil), encoded.Envelope, encoded.Payload)
	if err != nil || got.Raw != nil || got.StatusChecks != nil {
		t.Fatal("nullable byte/slice semantics changed", err)
	}
}

func TestEnvelopeRetainsHexCause(t *testing.T) {
	r, encoded := encodedFixture(t)
	var envelope Envelope
	if err := json.Unmarshal(encoded.Envelope, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.PayloadSHA256 = "zz"
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = DecodeEnvelope(credential.IDFromRaw(r.Raw), raw)
	var invalid hex.InvalidByteError
	if !errors.Is(err, credential.ErrSchema) || !errors.As(err, &invalid) {
		t.Fatal("lost hexadecimal decoder cause", err)
	}
}

func TestHolderWrapper(t *testing.T) {
	r, _ := encodedFixture(t)
	public, err := key.ParsePublicKey([]byte(`{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}`))
	if err != nil {
		t.Fatal(err)
	}
	r.HolderPublic, r.BoundKey = &public, "holder"
	encoded, err := EncodeRecord(credential.IDFromRaw(r.Raw), r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeRecord(credential.IDFromRaw(r.Raw), encoded.Envelope, encoded.Payload); err != nil {
		t.Fatal("valid wrapper refused", err)
	}
	jwk := string(public.JWK())
	for _, wrapper := range []string{`{"jwk":` + jwk + `}`, `{"JWK":` + jwk + `,"jwk":` + jwk + `}`, `{"JWK":` + jwk + `,"extra":0}`, `{"JWK":` + jwk + `,"JWK":` + jwk + `}`} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(encoded.Payload, &fields); err != nil {
			t.Fatal(err)
		}
		fields["HolderPublic"] = json.RawMessage(wrapper)
		payload, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		var header Envelope
		if err := json.Unmarshal(encoded.Envelope, &header); err != nil {
			t.Fatal(err)
		}
		header.PayloadSHA256 = fmtDigest(payload)
		envelope, err := json.Marshal(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeRecord(credential.IDFromRaw(r.Raw), envelope, payload); !errors.Is(err, credential.ErrSchema) {
			t.Fatal("ambiguous digest-valid wrapper accepted", wrapper, err)
		}
	}
}

// Replica decoding must answer exactly as decoding each copy and comparing bytes.
func TestDecodeReplicasMatchesBothCopies(t *testing.T) {
	r, encoded := encodedFixture(t)
	id, env := credential.IDFromRaw(r.Raw), encoded.Envelope
	other := encoded.Payload
	other = append(append([]byte{}, other[:len(other)-1]...), ' ', '}')
	malformed := []byte("{")
	variants := [][]byte{nil, {}, encoded.Payload, append([]byte{}, encoded.Payload...), other, malformed, append([]byte{}, malformed...)}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 64 {
		v := append([]byte{}, encoded.Payload...)
		v[rng.IntN(len(v))] ^= byte(1 + rng.IntN(255))
		variants = append(variants, v, append([]byte{}, v...))
	}
	for _, a := range variants {
		for _, b := range variants {
			want, errA := DecodeRecord(id, env, a)
			_, errB := DecodeRecord(id, env, b)
			wantErr := errors.Join(errA, errB)
			envelope, got, differ, err := ReadReplicas(id, env, func(digest string) ([]byte, []byte) {
				if digest != encoded.Digest {
					t.Fatalf("payload lookup digest: got %q, want %q", digest, encoded.Digest)
				}
				return a, b
			})
			if envelope.PayloadSHA256 != encoded.Digest || differ == bytes.Equal(a, b) || (err == nil) != (wantErr == nil) || err != nil && (err.Error() != wantErr.Error() || !errors.Is(err, credential.ErrSchema)) || err == nil && !reflect.DeepEqual(got, want) {
				t.Fatalf("replicas %q/%q: differ=%v, got error %v, want %v", a, b, differ, err, wantErr)
			}
		}
	}
}

func TestReadReplicasRejectsEnvelopeBeforeFetchingCopies(t *testing.T) {
	r, encoded := encodedFixture(t)
	id, raw := credential.IDFromRaw(r.Raw), []byte("{")
	_, want := DecodeEnvelope(id, raw)
	_, _, differ, err := ReadReplicas(id, raw, func(string) ([]byte, []byte) {
		t.Fatal("fetched copies for a malformed envelope")
		return encoded.Payload, encoded.Payload
	})
	if differ || !errors.Is(err, credential.ErrSchema) || err.Error() != want.Error() {
		t.Fatalf("got mismatch %t and error %v, want %v", differ, err, want)
	}
}
