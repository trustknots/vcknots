package credential_test

import (
	"crypto/sha256"
	"encoding"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/testkit"
)

func TestIDIsContentDigest(t *testing.T) {
	f := newFixture()
	f.raw = []byte("{ \"vct\": \"urn:eu:pid:1\" }\n")
	a, b := f.mustAccept(t), f.mustAccept(t)
	sum := sha256.Sum256(f.raw)
	if want := credential.ID(base64.RawURLEncoding.EncodeToString(sum[:])); a.ID() != want || b.ID() != want {
		t.Fatalf("IDs = %q, %q; want %q", a.ID(), b.ID(), want)
	}
	if got := a.Record().Raw; string(got) != string(f.raw) {
		t.Fatalf("Record.Raw = %q, want the bytes as received", got)
	}
	f.raw = []byte(`{"vct":"urn:eu:pid:1"}`)
	if c := f.mustAccept(t); c.ID() == a.ID() {
		t.Fatalf("different raw, same ID %q", c.ID())
	}
}

func TestStatusCheckMonotonic(t *testing.T) {
	c := newFixture().mustAccept(t)
	older := credential.StatusCheck{Reference: ref, Meaning: credential.MeaningRevoked, CheckedAt: now.Add(-time.Minute)}
	c = mustWithStatusCheck(t, c, older)
	if got := c.StatusChecks()[0].Meaning; got != credential.MeaningValid {
		t.Fatalf("older check replaced the current one: Meaning = %v", got)
	}
	same := credential.StatusCheck{Reference: ref, Meaning: credential.MeaningSuspended, CheckedAt: now}
	c = mustWithStatusCheck(t, c, same)
	if got := c.StatusChecks()[0].Meaning; got != credential.MeaningSuspended {
		t.Fatalf("check at the same instant not applied: Meaning = %v", got)
	}
	newer := credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: now.Add(time.Minute)}
	c = mustWithStatusCheck(t, c, newer)
	if got := c.StatusChecks(); len(got) != 1 || got[0].Meaning != credential.MeaningValid {
		t.Fatalf("newer check not applied: %+v", got)
	}
	_, err := c.WithStatusCheck(credential.StatusCheck{Reference: credential.StatusReference{URI: "https://elsewhere"}})
	assertError(t, err, errArgument)
	_, err = c.WithStatusCheck(credential.StatusCheck{Reference: ref, Meaning: credential.Meaning(99), CheckedAt: now.Add(time.Hour)})
	assertError(t, err, errArgument)
}

func TestFinalStatusKept(t *testing.T) {
	c := newFixture().mustAccept(t)
	c = mustWithStatusCheck(t, c, credential.StatusCheck{Reference: ref, Meaning: credential.MeaningRevoked, Final: true, CheckedAt: now.Add(time.Minute)})
	c = mustWithStatusCheck(t, c, credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: now.Add(time.Hour)})
	if got := c.StatusChecks()[0]; got.Meaning != credential.MeaningRevoked || !got.Final {
		t.Fatalf("Final check replaced: %+v", got)
	}
}

func mustWithStatusCheck(t *testing.T, c credential.Credential, s credential.StatusCheck) credential.Credential {
	t.Helper()
	c, err := c.WithStatusCheck(s)
	if err != nil {
		t.Fatalf("WithStatusCheck: %v", err)
	}
	return c
}

func TestCheckUsableDerived(t *testing.T) {
	strict := newFixture().p
	strict.Status.RefuseUnchecked = true
	lenient := newFixture().p
	later := now.Add(10 * time.Minute)

	withCheck := func(s credential.StatusCheck) credential.Credential {
		f := newFixture()
		f.checks = nil
		return mustWithStatusCheck(t, f.mustAccept(t), s)
	}
	unchecked := func() credential.Credential {
		f := newFixture()
		f.checks = nil
		return f.mustAccept(t)
	}
	expiredRevoked := func() credential.Credential {
		f := newFixture()
		f.fields.Validity.NotAfter = now.Add(5 * time.Minute)
		f.checks = nil
		return mustWithStatusCheck(t, f.mustAccept(t), credential.StatusCheck{Reference: ref, Meaning: credential.MeaningRevoked, CheckedAt: now})
	}

	tests := []struct {
		name string
		c    credential.Credential
		at   time.Time
		p    credential.Policy
		want error
	}{
		{"not yet valid at presentation time", unchecked(), now.Add(-2 * time.Hour), lenient, credential.ErrNotYetValid},
		{"valid and fresh", withCheck(credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, ValidUntil: later, CheckedAt: now}), now, strict, nil},
		{"validity judged before status", expiredRevoked(), later, lenient, credential.ErrExpired},
		{"expiry is derived from the clock", withCheck(credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: now}), now.Add(2 * time.Hour), lenient, credential.ErrExpired},
		{"check past ValidUntil no longer counts", withCheck(credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, ValidUntil: now, CheckedAt: now}), later, strict, credential.ErrUnchecked},
		{"check remains fresh just before ValidUntil", withCheck(credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, ValidUntil: later, CheckedAt: now}), later.Add(-time.Nanosecond), strict, nil},
		{"check expires at ValidUntil", withCheck(credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, ValidUntil: later, CheckedAt: now}), later, strict, credential.ErrUnchecked},
		{"stale check allowed unless RefuseUnchecked", withCheck(credential.StatusCheck{Reference: ref, Meaning: credential.MeaningValid, ValidUntil: now, CheckedAt: now}), later, lenient, nil},
		{"stale Revoked keeps blocking", withCheck(credential.StatusCheck{Reference: ref, Meaning: credential.MeaningRevoked, ValidUntil: now, CheckedAt: now}), later, lenient, credential.ErrRevoked},
		{"Suspended blocks", withCheck(credential.StatusCheck{Reference: ref, Meaning: credential.MeaningSuspended, CheckedAt: now}), now, lenient, credential.ErrSuspended},
		{"unchecked allowed by default", unchecked(), now, lenient, nil},
		{"unchecked refused under RefuseUnchecked", unchecked(), now, strict, credential.ErrUnchecked},
		{"zero Credential", credential.Credential{}, now, lenient, errArgument},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.c.CheckUsable(tt.at, tt.p)
			assertError(t, err, tt.want)
			if errors.Is(err, credential.ErrRefused) {
				t.Fatalf("Usable clause must stand alone: %v", err)
			}
		})
	}
}

func TestStatusRefusalOrder(t *testing.T) {
	tests := []struct {
		name     string
		meanings []credential.Meaning
		want     error
	}{
		{"list refused", []credential.Meaning{credential.MeaningRevoked, credential.MeaningSuspended, credential.MeaningListRefused, credential.MeaningValid}, credential.ErrListRefused},
		{"revoked", []credential.Meaning{credential.MeaningRevoked, credential.MeaningSuspended, credential.MeaningUnknown, credential.MeaningValid}, credential.ErrRevoked},
		{"suspended", []credential.Meaning{credential.MeaningSuspended, credential.MeaningUnknown, credential.MeaningValid}, credential.ErrSuspended},
		{"unchecked", []credential.Meaning{credential.MeaningUnknown, credential.MeaningValid}, credential.ErrUnchecked},
		{"valid", []credential.Meaning{credential.MeaningValid}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var permute func(int)
			permute = func(i int) {
				if i < len(tt.meanings) {
					for j := i; j < len(tt.meanings); j++ {
						tt.meanings[i], tt.meanings[j] = tt.meanings[j], tt.meanings[i]
						permute(i + 1)
						tt.meanings[i], tt.meanings[j] = tt.meanings[j], tt.meanings[i]
					}
					return
				}
				t.Run(fmt.Sprint(tt.meanings), func(t *testing.T) {
					f := newFixture()
					f.fields.StatusReferences, f.checks = nil, nil
					for _, meaning := range tt.meanings {
						r := ref
						r.Index = int(meaning)
						f.fields.StatusReferences = append(f.fields.StatusReferences, r)
						if meaning != credential.MeaningUnknown {
							f.checks = append(f.checks, credential.StatusCheck{Reference: r, Meaning: meaning, CheckedAt: now})
						}
					}
					f.p.Status.RefuseUnchecked = true
					t.Run("Accept", func(t *testing.T) {
						_, err := f.accept(t)
						assertError(t, err, tt.want)
						if tt.want != nil && !errors.Is(err, credential.ErrRefused) {
							t.Errorf("Accept = %v, want ErrRefused", err)
						}
					})
					if errors.Is(tt.want, credential.ErrListRefused) {
						return
					}
					t.Run("CheckUsable", func(t *testing.T) {
						checks := f.checks
						f.checks = nil
						f.p.Status.RefuseUnchecked = false
						rec := f.mustAccept(t).Record()
						rec.StatusChecks = checks
						c, err := credential.Restore(rec, f.received(t))
						if err != nil {
							t.Fatal(err)
						}
						f.p.Status.RefuseUnchecked = true
						assertError(t, c.CheckUsable(now, f.p), tt.want)
						if !reflect.DeepEqual(c.StatusChecks(), checks) {
							t.Fatal("status record order changed")
						}
					})
				})
			}
			permute(0)
		})
	}
}

func TestRecordRestore(t *testing.T) {
	f := newFixture()
	f.e.Issuance.Display = []credential.Display{{Locale: "en", Name: "PID"}}
	c := f.mustAccept(t)
	c = mustWithStatusCheck(t, c, credential.StatusCheck{Reference: ref, Meaning: credential.MeaningSuspended, CheckedAt: now.Add(time.Minute)})
	rec := c.Record()
	rec.Version, rec.AddedVersion, rec.LastPresentationPreparedAt = 3, 2, now

	got, err := credential.Restore(rec, f.received(t))
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !reflect.DeepEqual(got.Record(), rec) {
		t.Fatalf("round trip changed the record:\n got %+v\nwant %+v", got.Record(), rec)
	}
	if got.ID() != c.ID() || got.Version() != 3 || got.BoundKey() != "k1" || got.PolicyDigest() != mustDigest(t, f.p) {
		t.Fatalf("restored ID %q version %d key %q digest %q", got.ID(), got.Version(), got.BoundKey(), got.PolicyDigest())
	}

	refusals := []struct {
		name   string
		change func(*credential.Record, *fixture)
		want   error
	}{
		{"schema 1 without AddedVersion", func(r *credential.Record, _ *fixture) { r.Schema, r.AddedVersion = 1, 0 }, credential.ErrSchema},
		{"unknown schema", func(r *credential.Record, _ *fixture) { r.Schema = credential.RecordSchema + 1 }, credential.ErrSchema},
		{"raw digest mismatch", func(r *credential.Record, _ *fixture) { r.Verification.RawDigest = "x" }, credential.ErrRawDigest},
		{"ParsedCredential parsed from other bytes", func(_ *credential.Record, f *fixture) { f.raw = []byte(`{}`) }, errArgument},
		{"no Dataset", func(r *credential.Record, _ *fixture) { r.Dataset = "" }, credential.ErrMalformed},
		{"BoundKey without parsed key binding", func(_ *credential.Record, f *fixture) { f.fields.KeyBinding = nil }, credential.ErrMalformed},
		{"stored unknown issuer kind", func(r *credential.Record, _ *fixture) { r.Verification.Issuer.Kind = 0 }, credential.ErrMalformed},
		{"stored foreign status reference", func(r *credential.Record, _ *fixture) { r.StatusChecks[0].Reference.Index++ }, credential.ErrMalformed},
		{"stored unknown status meaning", func(r *credential.Record, _ *fixture) { r.StatusChecks[0].Meaning = credential.Meaning(99) }, credential.ErrMalformed},
		{"ParsedCredential changed after NewParsedCredential: no key locator", func(_ *credential.Record, f *fixture) {
			f.tamper = func(r *credential.ParsedCredential) { r.KeyLocators = nil }
		}, errArgument},
		{"ParsedCredential changed after NewParsedCredential: Requires an undisclosable path", func(_ *credential.Record, f *fixture) {
			f.tamper = func(r *credential.ParsedCredential) {
				r.Disclosure.Items = append(r.Disclosure.Items, credential.DisclosableClaim{Path: credential.ClaimPath{"a", "b"}, Requires: []credential.ClaimPath{{"a"}}})
			}
		}, errArgument},
		{"stored claim display path not a DCQL path", func(r *credential.Record, _ *fixture) {
			r.Issuance.ClaimDisplay = []credential.ClaimDisplay{{Path: credential.ClaimPath{"a", -1.0}}}
		}, credential.ErrMalformed},
	}
	for _, tt := range refusals {
		t.Run(tt.name, func(t *testing.T) {
			r, f := c.Record(), newFixture()
			tt.change(&r, f)
			_, err := credential.Restore(r, f.received(t))
			assertError(t, err, tt.want)
		})
	}
}

func TestRestoreOptionalKeyBinding(t *testing.T) {
	for _, bound := range []bool{false, true} {
		f := newFixture()
		f.p.RequireKeyBinding = false
		if !bound {
			f.e.BoundKeys = nil
			f.fields.KeyBinding = nil
		}
		c := f.mustAccept(t)
		got, err := credential.Restore(c.Record(), f.received(t))
		if err != nil || !reflect.DeepEqual(got.Record(), c.Record()) {
			t.Fatalf("Restore with parsed key binding %t = %+v, %v", bound, got.Record(), err)
		}
	}
}

func TestNewReceivedRefusals(t *testing.T) {
	path := func(p ...any) credential.ClaimPath { return p }
	tests := []struct {
		name   string
		raw    []byte
		change func(*credential.ParsedCredential)
		want   error
	}{
		{"empty ClaimedIssuer accepted", nil, func(r *credential.ParsedCredential) { r.ClaimedIssuer = "" }, nil},
		{"empty raw", []byte{}, func(*credential.ParsedCredential) {}, credential.ErrMalformed},
		{"zero KeyLocators", nil, func(r *credential.ParsedCredential) { r.KeyLocators = nil }, credential.ErrMalformed},
		{"inverted Validity", nil, func(r *credential.ParsedCredential) {
			r.Validity = credential.Validity{NotBefore: now, NotAfter: now.Add(-time.Second)}
		}, credential.ErrMalformed},
		{"Requires an undisclosable path", nil, func(r *credential.ParsedCredential) {
			r.Disclosure = credential.Disclosure{Selectable: true, Items: []credential.DisclosableClaim{
				{Path: path("address", "street"), Requires: []credential.ClaimPath{path("address")}},
			}}
		}, credential.ErrMalformed},
		{"Requires a disclosable path", nil, func(r *credential.ParsedCredential) {
			r.Disclosure = credential.Disclosure{Selectable: true, Items: []credential.DisclosableClaim{
				{Path: path("address")},
				{Path: path("address", "street"), Requires: []credential.ClaimPath{path("address")}},
			}}
		}, nil},
		{"path element a non-integer number", nil, func(r *credential.ParsedCredential) {
			r.Disclosure = credential.Disclosure{Selectable: true, Mandatory: []credential.ClaimPath{path("a", 1.5)}}
		}, credential.ErrMalformed},
		{"path element a negative number", nil, func(r *credential.ParsedCredential) {
			r.Disclosure = credential.Disclosure{Selectable: true, Mandatory: []credential.ClaimPath{path("a", -1)}}
		}, credential.ErrMalformed},
		{"path element neither string, number nor null", nil, func(r *credential.ParsedCredential) {
			r.Disclosure = credential.Disclosure{Selectable: true, Mandatory: []credential.ClaimPath{path("a", true)}}
		}, credential.ErrMalformed},
		{"Requires a mandatory path", nil, func(r *credential.ParsedCredential) {
			r.Disclosure = credential.Disclosure{
				Selectable: true, Mandatory: []credential.ClaimPath{path("nationalities")},
				Items: []credential.DisclosableClaim{{Path: path("nationalities", 0), Requires: []credential.ClaimPath{path("nationalities")}}},
			}
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture()
			if tt.raw != nil {
				f.raw = tt.raw
			}
			tt.change(&f.fields)
			_, err := credential.NewParsedCredential(f.raw, f.fields)
			if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
				t.Fatalf("NewParsedCredential error = %v, want %v", err, tt.want)
			}
			if tt.want != nil && !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("missing ErrRefused: %v", err)
			}
		})
	}
}

func TestReceivedKeepsItsOwnRaw(t *testing.T) {
	raw := []byte(`{"a":1}`)
	r, err := credential.NewParsedCredential(raw, newFixture().fields)
	if err != nil {
		t.Fatal(err)
	}
	before := r.Digest()
	raw[0] = 'X'
	if r.Digest() != before || string(r.Raw()) != `{"a":1}` {
		t.Fatalf("ParsedCredential shares the caller's buffer")
	}
}

func TestPolicyValidate(t *testing.T) {
	x5c := credential.KeyResolutionX5C
	tests := []struct {
		name  string
		rules []credential.IssuerRule
		dids  []string
		want  error
	}{
		{"valid", []credential.IssuerRule{{CredentialIssuer: issuer, KeyResolution: x5c, Binding: credential.BindingSAN}, {KeyResolution: x5c}}, nil, nil},
		{"two rules for one Credential Issuer", []credential.IssuerRule{{CredentialIssuer: issuer, KeyResolution: x5c}, {CredentialIssuer: issuer, KeyResolution: credential.KeyResolutionJWTVCIssuer}}, nil, wallet.ErrConfig},
		{"two default rules", []credential.IssuerRule{{KeyResolution: x5c}, {KeyResolution: x5c}}, nil, wallet.ErrConfig},
		{"no key resolution", []credential.IssuerRule{{CredentialIssuer: issuer}}, nil, wallet.ErrConfig},
		{"SAN without x5c", []credential.IssuerRule{{CredentialIssuer: issuer, KeyResolution: credential.KeyResolutionJWTVCIssuer, Binding: credential.BindingSAN}}, nil, wallet.ErrConfig},
		{"Mapping with empty Mapped", []credential.IssuerRule{{CredentialIssuer: issuer, KeyResolution: x5c, Binding: credential.BindingMapping}}, nil, wallet.ErrConfig},
		{"did without DIDMethods", []credential.IssuerRule{{CredentialIssuer: issuer, KeyResolution: credential.KeyResolutionDID}}, nil, wallet.ErrConfig},
		{"did with DIDMethods", []credential.IssuerRule{{CredentialIssuer: issuer, KeyResolution: credential.KeyResolutionDID}}, []string{"web"}, nil},
		{"unknown Binding", []credential.IssuerRule{{CredentialIssuer: issuer, KeyResolution: x5c, Binding: credential.Binding(9)}}, nil, wallet.ErrConfig},
		{"unknown key resolution", []credential.IssuerRule{{CredentialIssuer: issuer, KeyResolution: "x5"}}, nil, wallet.ErrConfig},
		{"host resolver without a name", []credential.IssuerRule{{CredentialIssuer: issuer, KeyResolution: "host:"}}, nil, wallet.ErrConfig},
		{"host resolver", []credential.IssuerRule{{CredentialIssuer: issuer, KeyResolution: "host:wallet"}}, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := credential.Policy{Issuers: tt.rules, DIDMethods: tt.dids}.Validate()
			assertError(t, err, tt.want)
		})
	}
}

func TestRuleFor(t *testing.T) {
	exact := credential.IssuerRule{CredentialIssuer: issuer, KeyResolution: credential.KeyResolutionX5C}
	fallback := credential.IssuerRule{KeyResolution: credential.KeyResolutionJWTVCIssuer}
	p := credential.Policy{Issuers: []credential.IssuerRule{fallback, exact}}
	if got, err := p.RuleFor(issuer); err != nil || got.KeyResolution != exact.KeyResolution {
		t.Errorf("RuleFor(issuer) = %+v, %v; want the exact rule", got, err)
	}
	if got, err := p.RuleFor("https://other.example"); err != nil || got.KeyResolution != fallback.KeyResolution {
		t.Errorf("RuleFor(other) = %+v, %v; want the default rule", got, err)
	}
	if _, err := (credential.Policy{Issuers: []credential.IssuerRule{exact}}).RuleFor("https://other.example"); !errors.Is(err, credential.ErrNoRule) {
		t.Errorf("RuleFor without a default rule: error = %v, want ErrNoRule", err)
	}
}

// TestPolicyDigestCoversEveryField fails when a Policy field is added without a row here (C6).
func TestPolicyDigestCoversEveryField(t *testing.T) {
	changes := map[string]func(*credential.Policy){
		"Formats":                  func(p *credential.Policy) { p.Formats = append(p.Formats, "x") },
		"Issuers":                  func(p *credential.Policy) { p.Issuers = p.Issuers[:1] },
		"Issuers.CredentialIssuer": func(p *credential.Policy) { p.Issuers[0].CredentialIssuer = "https://x" },
		"Issuers.KeyResolution":    func(p *credential.Policy) { p.Issuers[0].KeyResolution = "host:x" },
		"Issuers.Binding":          func(p *credential.Policy) { p.Issuers[0].Binding = credential.BindingNone },
		"Issuers.Mapped":           func(p *credential.Policy) { p.Issuers[0].Mapped = []string{"CN=x"} },
		"DIDMethods":               func(p *credential.Policy) { p.DIDMethods = []string{"web"} },
		"SigningAlgorithms":        func(p *credential.Policy) { p.SigningAlgorithms = []string{"ES384"} },
		"RequireKeyBinding":        func(p *credential.Policy) { p.RequireKeyBinding = false },
		"Status": func(p *credential.Policy) {
			p.Status = credential.StatusRule{RequireReference: true, RefuseUnchecked: true}
		},
		"Status.RequireReference": func(p *credential.Policy) { p.Status.RequireReference = true },
		"Status.RefuseUnchecked":  func(p *credential.Policy) { p.Status.RefuseUnchecked = true },
		"ClockSkew":               func(p *credential.Policy) { p.ClockSkew = time.Second },
	}
	var fields []string
	var walk func(prefix string, t reflect.Type)
	walk = func(prefix string, t reflect.Type) {
		for i := range t.NumField() {
			f := t.Field(i)
			fields = append(fields, prefix+f.Name)
			switch ft := f.Type; {
			case ft.Kind() == reflect.Struct && ft.PkgPath() == t.PkgPath():
				walk(prefix+f.Name+".", ft)
			case ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Struct:
				walk(prefix+f.Name+".", ft.Elem())
			}
		}
	}
	walk("", reflect.TypeFor[credential.Policy]())
	for _, name := range fields {
		if changes[name] == nil {
			t.Errorf("no row changes Policy field %s", name)
		}
	}
	if len(changes) != len(fields) {
		t.Errorf("%d rows for %d fields %v", len(changes), len(fields), fields)
	}
	base := mustDigest(t, newFixture().p)
	for name, change := range changes {
		p := newFixture().p
		change(&p)
		if mustDigest(t, p) == base {
			t.Errorf("changing %s left the digest unchanged", name)
		}
	}
}

// TestPolicyClone fills every Policy field by reflection, so a slice, map or pointer field
// that Clone shares with its receiver, or whose nil or empty value it changes, fails here.
func TestPolicyClone(t *testing.T) {
	filled := func(ns ...int) credential.Policy {
		var p credential.Policy
		testkit.SetMissing(t, reflect.ValueOf(&p).Elem(), ns...)
		return p
	}
	for _, ns := range [][]int{{-1}, {0}, {1, -1}, {1, 0}, {1}} {
		p := filled(ns...)
		if c := p.Clone(); !reflect.DeepEqual(c, p) {
			t.Errorf("fill %v: Clone = %#v, want %#v", ns, c, p)
		}
	}
	p, want := filled(1), filled(1)
	c := p.Clone()
	testkit.SetChanged(t, reflect.ValueOf(&c).Elem())
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("writes through the clone reached the original:\n got %#v\nwant %#v", p, want)
	}
}

func TestPickPrefersUnusedThenLeastRecent(t *testing.T) {
	instance := func(raw string, lastPresented time.Time, notAfter time.Time) credential.Credential {
		f := newFixture()
		f.raw = []byte(raw)
		f.fields.Validity.NotAfter = notAfter
		f.checks = nil
		c := f.mustAccept(t)
		rec := c.Record()
		rec.LastPresentationPreparedAt = lastPresented
		c, err := credential.Restore(rec, f.received(t))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	valid := now.Add(time.Hour)
	recent := instance("a", now.Add(-time.Minute), valid)
	old := instance("b", now.Add(-time.Hour), valid)
	unused := instance("c", time.Time{}, valid)
	expiredUnused := instance("d", time.Time{}, now.Add(time.Second))
	unusedTwin := instance("e", time.Time{}, valid)
	oldTwin := instance("f", now.Add(-time.Hour), valid)
	later := now.Add(time.Hour / 2)

	lowest := func(a, b credential.Credential) credential.ID { return min(a.ID(), b.ID()) }
	tests := []struct {
		name string
		cs   []credential.Credential
		want credential.ID
	}{
		{"unused first", []credential.Credential{recent, old, unused}, unused.ID()},
		{"least recently presented when none unused", []credential.Credential{recent, old}, old.ID()},
		{"unusable skipped", []credential.Credential{recent, expiredUnused}, recent.ID()},
		{"unused tie by lowest ID", []credential.Credential{unusedTwin, unused}, lowest(unused, unusedTwin)},
		{"presented tie by lowest ID", []credential.Credential{oldTwin, old, recent}, lowest(old, oldTwin)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := credential.Pick(tt.cs, "dataset-1", later, newFixture().p)
			if !ok || got.ID() != tt.want {
				t.Fatalf("Pick = %q, %v; want %q", got.ID(), ok, tt.want)
			}
			reversed := slices.Clone(tt.cs)
			slices.Reverse(reversed)
			if got, _ := credential.Pick(reversed, "dataset-1", later, newFixture().p); got.ID() != tt.want {
				t.Fatalf("Pick depends on input order: got %q", got.ID())
			}
		})
	}
	if _, ok := credential.Pick([]credential.Credential{expiredUnused}, "dataset-1", later, newFixture().p); ok {
		t.Fatal("Pick returned an unusable instance")
	}
}

func TestDisplayPrefersFormatMetadata(t *testing.T) {
	issuance := []credential.Display{{Locale: "en", Name: "from issuance"}}
	format := []credential.Display{{Locale: "en", Name: "from type metadata"}}
	f := newFixture()
	f.e.Issuance.Display = issuance
	if got := f.mustAccept(t).Display(); !reflect.DeepEqual(got, issuance) {
		t.Errorf("without format metadata: Display = %+v, want the issuance display", got)
	}
	f.v.Display = format
	if got := f.mustAccept(t).Display(); !reflect.DeepEqual(got, format) {
		t.Errorf("with format metadata: Display = %+v, want the format metadata display", got)
	}
}

func TestMetaIsPerKeyUnion(t *testing.T) {
	f := newFixture()
	f.fields.Meta = map[string][][]string{"vct_values": {{"urn:eu:pid:1"}}}
	f.v.Meta = map[string][][]string{"vct_values": {{"urn:eu:pid:base"}, {"urn:eu:pid:1"}}, "doctype_value": {{"x"}}}
	want := map[string][][]string{"vct_values": {{"urn:eu:pid:1"}, {"urn:eu:pid:base"}}, "doctype_value": {{"x"}}}
	if got := f.mustAccept(t).Meta(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Meta = %v, want %v", got, want)
	}
}

func TestCredentialSharesNoValues(t *testing.T) {
	f := newFixture()
	f.v.Display = []credential.Display{{Name: "PID"}}
	r := f.received(t)
	v := f.v
	v.RawDigest = r.Digest()
	c, err := credential.Accept(r, v, f.checks, f.p, f.e, now)
	if err != nil {
		t.Fatal(err)
	}
	strict := f.p
	strict.Status.RefuseUnchecked = true
	before := c.Record()

	r.StatusReferences[0].Index = 99
	r.Types[0] = "changed"
	v.Issuer.DNSNames[0] = "changed"
	c.ParsedCredential().StatusReferences[0].Index = 99
	c.Verification().Issuer.DNSNames[0] = "changed"
	c.Display()[0].Name = "changed"
	c.Record().Verification.Display[0].Name = "changed"

	if err := c.CheckUsable(now, strict); err != nil {
		t.Fatalf("Usable after outside writes = %v, want nil", err)
	}
	if !reflect.DeepEqual(c.Record(), before) || c.ParsedCredential().Types[0] != "urn:eu:pid:1" {
		t.Fatalf("outside writes reached the credential:\n got %+v\nwant %+v", c.Record(), before)
	}
}

func TestPickSkipsOtherDatasets(t *testing.T) {
	instance := func(raw string, dataset credential.DatasetID, lastPresented time.Time) credential.Credential {
		f := newFixture()
		f.raw, f.e.Dataset, f.checks = []byte(raw), dataset, nil
		rec := f.mustAccept(t).Record()
		rec.LastPresentationPreparedAt = lastPresented
		c, err := credential.Restore(rec, f.received(t))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	presented := instance("a", "dataset-1", now.Add(-time.Minute))
	otherUnused := instance("b", "dataset-2", time.Time{})
	for _, cs := range [][]credential.Credential{{presented, otherUnused}, {otherUnused, presented}} {
		if got, ok := credential.Pick(cs, "dataset-1", now, newFixture().p); !ok || got.ID() != presented.ID() {
			t.Fatalf("Pick = %q, %v; want %q, the only instance of dataset-1", got.ID(), ok, presented.ID())
		}
	}
}

func TestClaimPathNormalizedOnEntry(t *testing.T) {
	f := newFixture()
	f.fields.Disclosure = credential.Disclosure{Selectable: true, Mandatory: []credential.ClaimPath{{"a", float64(1), nil, json.Number("2")}}}
	r := f.received(t)
	if got, want := r.Disclosure.Mandatory[0], (credential.ClaimPath{"a", 1, nil, 2}); !reflect.DeepEqual(got, want) {
		t.Fatalf("Mandatory[0] = %#v, want %#v", got, want)
	}
	if got := f.fields.Disclosure.Mandatory[0][1]; got != float64(1) {
		t.Fatalf("NewParsedCredential changed the caller's path: %#v", got)
	}
}

// TestRecordJSONRoundTrip stores a Record as JSON and restores it unchanged.
func TestRecordJSONRoundTrip(t *testing.T) {
	f := newFixture()
	f.v.ClaimDisplay = []credential.ClaimDisplay{{Path: credential.ClaimPath{"nationalities", 0}, Locale: "en", Label: "Nationality"}}
	c := mustWithStatusCheck(t, f.mustAccept(t), credential.StatusCheck{Reference: ref, Meaning: credential.MeaningSuspended, CheckedAt: now.Add(time.Minute)})
	b, err := json.Marshal(c.Record())
	if err != nil {
		t.Fatal(err)
	}
	var rec credential.Record
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	got, err := credential.Restore(rec, f.received(t))
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !reflect.DeepEqual(got.Record(), c.Record()) {
		t.Fatalf("JSON round trip changed the record:\n got %#v\nwant %#v", got.Record(), c.Record())
	}
}

// TestRecordEncoding pins the stored bytes of one Record; enums are names, not ordinals.
func TestRecordEncoding(t *testing.T) {
	f := newFixture()
	f.v.ClaimDisplay = []credential.ClaimDisplay{{Path: credential.ClaimPath{"nationalities", 0}, Locale: "en", Label: "Nationality"}}
	c := mustWithStatusCheck(t, f.mustAccept(t), credential.StatusCheck{Reference: ref, Meaning: credential.MeaningSuspended, CheckedAt: now.Add(time.Minute)})
	record := c.Record()
	record.Version, record.AddedVersion = 9, 7
	got, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/record.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(got)+"\n" != string(want) {
		t.Fatalf("Record encoding changed:\n%s", got)
	}
}

// TestEnumNames pins every stored enum name; Record and Policy.Digest encode them.
func TestEnumNames(t *testing.T) {
	tests := []struct {
		v    encoding.TextMarshaler
		want string
	}{
		{credential.MeaningUnknown, "unknown"},
		{credential.MeaningValid, "valid"},
		{credential.MeaningRevoked, "revoked"},
		{credential.MeaningSuspended, "suspended"},
		{credential.MeaningRefresh, "refresh"},
		{credential.MeaningMessage, "message"},
		{credential.MeaningApplicationSpecific, "application-specific"},
		{credential.MeaningListRefused, "list-refused"},
		{credential.KeyIdentityKindURL, "url"},
		{credential.KeyIdentityKindDID, "did"},
		{credential.KeyIdentityKindX509Subject, "x509-subject"},
		{credential.BindingNone, "none"},
		{credential.BindingSAN, "san"},
		{credential.BindingMapping, "mapping"},
		{credential.KeyBindingMethodJWK, "jwk"},
		{credential.KeyBindingMethodDID, "did"},
		{credential.KeySubjectCredentialIssuer, "credential_issuer"},
		{credential.KeySubjectStatusIssuer, "status_issuer"},
		{credential.KeySubjectHolder, "holder"},
	}
	for _, tt := range tests {
		got, err := tt.v.MarshalText()
		if err != nil || string(got) != tt.want {
			t.Errorf("%T(%v) encodes as %q, %v; want %q", tt.v, tt.v, got, err, tt.want)
		}
		decoded := reflect.New(reflect.TypeOf(tt.v))
		if err := json.Unmarshal([]byte(`"`+tt.want+`"`), decoded.Interface()); err != nil || decoded.Elem().Interface() != tt.v {
			t.Errorf("Unmarshal(%q) = %v, %v; want %v", tt.want, decoded.Elem().Interface(), err, tt.v)
		}
	}
}

func TestEnumTextRefusesUnknown(t *testing.T) {
	targets := map[string]any{
		"Meaning":          new(credential.Meaning),
		"KeyIdentityKind":  new(credential.KeyIdentityKind),
		"Binding":          new(credential.Binding),
		"KeyBindingMethod": new(credential.KeyBindingMethod),
		"KeySubject":       new(credential.KeySubject),
	}
	for name, v := range targets {
		if err := json.Unmarshal([]byte(`"bogus"`), v); !errors.Is(err, credential.ErrMalformed) {
			t.Errorf("%s accepted an unknown name", name)
		}
		if err := json.Unmarshal([]byte(`1`), v); err == nil {
			t.Errorf("%s accepted an ordinal", name)
		}
	}
	_, err := json.Marshal(credential.Meaning(99))
	assertError(t, err, errArgument)
}

func mustDigest(t *testing.T, p credential.Policy) string {
	t.Helper()
	d, err := p.Digest()
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	return d
}

func TestPolicyDigestRefusesUnknownBinding(t *testing.T) {
	p := newFixture().p
	p.Issuers[0].Binding = credential.Binding(9)
	_, err := p.Digest()
	assertError(t, err, wallet.ErrConfig)
}
