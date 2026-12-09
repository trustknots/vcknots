package credential_test

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
)

func TestClaimPathNativeIndexRange(t *testing.T) {
	limit := math.Ldexp(1, strconv.IntSize-1)
	maxFloat := math.Trunc(math.Nextafter(limit, 0))
	wideIndex := uint64(1) << 32
	for _, row := range []struct {
		name  string
		value any
		want  int
		valid bool
	}{
		{"float zero", float64(0), 0, true},
		{"JSON zero", json.Number("0"), 0, true},
		{"float maximum", maxFloat, int(maxFloat), true},
		{"JSON maximum", json.Number(strconv.Itoa(math.MaxInt)), math.MaxInt, true},
		{"float overflow", limit, 0, false},
		{"JSON overflow", json.Number(strconv.FormatUint(uint64(math.MaxInt)+1, 10)), 0, false},
		{"JSON wraparound", json.Number("4294967296"), int(wideIndex), strconv.IntSize == 64},
		{"float negative", float64(-1), 0, false},
		{"JSON negative", json.Number("-1"), 0, false},
		{"float fraction", 0.5, 0, false},
		{"JSON fraction", json.Number("0.5"), 0, false},
		{"float NaN", math.NaN(), 0, false},
		{"float infinity", math.Inf(1), 0, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newFixture()
			f.fields.Disclosure.Mandatory = []credential.ClaimPath{{row.value}}
			parsed, err := credential.NewParsedCredential(f.raw, f.fields)
			if row.valid {
				if err != nil {
					t.Fatal(err)
				}
				if got, ok := parsed.Disclosure.Mandatory[0][0].(int); !ok || got < 0 || got != row.want {
					t.Fatalf("normalized index = %v; want nonnegative int %d", parsed.Disclosure.Mandatory[0][0], row.want)
				}
				return
			}
			if !errors.Is(err, credential.ErrRefused) || !errors.Is(err, credential.ErrMalformed) {
				t.Fatalf("NewParsedCredential = %v; want refused malformed index", err)
			}
			if n, ok := row.value.(json.Number); ok {
				if _, cause := n.Int64(); cause != nil {
					var numErr, wantCause *strconv.NumError
					if !errors.As(cause, &wantCause) || !errors.As(err, &numErr) || !errors.Is(err, wantCause.Err) {
						t.Fatalf("NewParsedCredential = %v; missing numeric cause %v", err, cause)
					}
				}
			}
			for _, field := range []string{"verification", "issuance"} {
				r := credential.Record{Schema: credential.RecordSchema, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
				display := []credential.ClaimDisplay{{Path: credential.ClaimPath{row.value}}}
				if field == "verification" {
					r.Verification.ClaimDisplay = display
				} else {
					r.Issuance.ClaimDisplay = display
				}
				if err := r.Validate(); err == nil || errors.Unwrap(err) != nil {
					t.Errorf("Record.Validate %s = %v; want plain argument error", field, err)
				}
			}
		})
	}
}

func TestRecordValidate(t *testing.T) {
	cyclic := make(credential.ClaimPath, 1)
	cyclic[0] = cyclic
	for _, field := range []string{"verification", "issuance"} {
		for _, row := range []struct {
			name  string
			value any
			valid bool
		}{
			{"string", "name", true},
			{"null", nil, true},
			{"integer", 1, true},
			{"decoded index", float64(1), true},
			{"JSON index", json.Number("1"), true},
			{"overflow", json.Number("1e1000"), false},
			{"negative", -1, false},
			{"fraction", 1.5, false},
			{"boolean", true, false},
			{"object", map[string]any{"a": 1}, false},
			{"cyclic path", cyclic, false},
			{"raw JSON", json.RawMessage(`1e1000`), false},
			{"NaN", math.NaN(), false},
			{"infinity", math.Inf(1), false},
			{"rounded maximum", json.Number("9223372036854775807"), false},
		} {
			t.Run(field+"/"+row.name, func(t *testing.T) {
				path := credential.ClaimPath{row.value}
				before := slices.Clone(path)
				r := credential.Record{Schema: credential.RecordSchema, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
				display := []credential.ClaimDisplay{{Path: path}}
				if field == "verification" {
					r.Verification.ClaimDisplay = display
				} else {
					r.Issuance.ClaimDisplay = display
				}
				err := r.Validate()
				if row.valid {
					if err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(path, before) {
						t.Fatal("Validate changed the caller's path")
					}
					raw, err := json.Marshal(r)
					if err != nil {
						t.Fatal(err)
					}
					var decoded credential.Record
					if err := json.Unmarshal(raw, &decoded); err != nil {
						t.Fatal(err)
					}
					if err := decoded.Validate(); err != nil {
						t.Fatalf("read-back record refused: %v", err)
					}
				} else if err == nil || errors.Is(err, credential.ErrMalformed) || errors.Unwrap(err) != nil {
					t.Fatalf("Validate = %v; want plain argument error", err)
				}
			})
		}
	}
	for _, alter := range []struct {
		name   string
		change func(*credential.Record)
	}{
		{"schema", func(r *credential.Record) { r.Schema = "3.0.0" }},
		{"issuer kind", func(r *credential.Record) { r.Verification.Issuer.Kind = 0 }},
		{"status meaning", func(r *credential.Record) {
			r.StatusChecks = []credential.StatusCheck{{Meaning: credential.Meaning(999)}}
		}},
		{"time", func(r *credential.Record) {
			r.LastPresentationPreparedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		}},
		{"lossy timezone seconds", func(r *credential.Record) {
			r.LastPresentationPreparedAt = time.Unix(10, 0).In(time.FixedZone("seconds", 17))
		}},
		{"lossy string", func(r *credential.Record) { r.Verification.Display = []credential.Display{{Name: "bad\xff"}} }},
		{"lossy map key", func(r *credential.Record) { r.Verification.Authorities = map[string][]string{"bad\xff": {"authority"}} }},
	} {
		t.Run(alter.name, func(t *testing.T) {
			r := credential.Record{Schema: credential.RecordSchema, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
			alter.change(&r)
			if err := r.Validate(); err == nil || errors.Unwrap(err) != nil {
				t.Fatalf("Validate = %v; want plain argument error", err)
			}
		})
	}
	t.Run("time instants", func(t *testing.T) {
		at := time.Now()
		r := credential.Record{
			Schema: credential.RecordSchema, LastPresentationPreparedAt: at,
			Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}, At: at.In(time.FixedZone("display", 9*60*60))},
			StatusChecks: []credential.StatusCheck{{CheckedAt: at, ValidUntil: at.Add(time.Hour), RecheckAfter: at.Add(time.Minute)}},
		}
		before := r
		before.StatusChecks = slices.Clone(r.StatusChecks)
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(r, before) {
			t.Fatal("Validate changed the caller's times")
		}
	})
}

func TestStatusValueRecordRoundTrip(t *testing.T) {
	r := credential.Record{
		Schema: credential.RecordSchema, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}},
		StatusChecks: []credential.StatusCheck{{Value: 257, Meaning: credential.MeaningMessage, Reference: credential.StatusReference{Size: 9}}},
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var restored credential.Record
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	if restored.StatusChecks[0].Value != 257 {
		t.Fatalf("stored value = %d; want 257", restored.StatusChecks[0].Value)
	}
}
