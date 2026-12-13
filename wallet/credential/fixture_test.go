package credential_test

import (
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
)

var now = time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)

const issuer = "https://issuer.example"

// RFC 7517 Appendix A.1 and the key package's test key: two distinct P-256 public JWKs.
var (
	keyA = mustParsePublicKey(`{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}`)
	keyB = mustParsePublicKey(`{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`)
)

// mustParsePublicKey builds a fixture key; a fixture JWK that ParsePublicKey refuses is a broken test.
func mustParsePublicKey(jwk string) key.PublicKey {
	p, err := key.ParsePublicKey([]byte(jwk))
	if err != nil {
		panic(err)
	}
	return p
}

var ref = credential.StatusReference{Mechanism: credential.StatusMechanismTokenStatusList, URI: "https://status.example/1", Index: 7, Size: 2}

// fixture is one accepted credential; rows change one input each.
type fixture struct {
	raw    []byte
	fields credential.ParsedCredential
	v      credential.Verification
	checks []credential.StatusCheck
	p      credential.Policy
	e      credential.Expectation
	digest *string                            // overrides v.RawDigest when set
	tamper func(*credential.ParsedCredential) // changes the ParsedCredential after NewParsedCredential built it
}

func newFixture() *fixture {
	return &fixture{
		raw: []byte(`{"vct":"urn:eu:pid:1"}`),
		fields: credential.ParsedCredential{
			Format:           "dc+sd-jwt",
			ClaimedIssuer:    "https://claimed.example",
			Types:            []string{"urn:eu:pid:1", "urn:eu:pid"},
			Validity:         credential.Validity{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)},
			KeyBinding:       &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: keyA},
			StatusReferences: []credential.StatusReference{ref},
			KeyLocators:      []credential.KeyLocator{{X5C: [][]byte{{0x30}}}},
		},
		v: credential.Verification{
			KeyResolution: credential.KeyResolutionX5C,
			Issuer:        credential.KeyIdentity{Kind: credential.KeyIdentityKindX509Subject, Value: "CN=Issuer", DNSNames: []string{"issuer.example"}},
			Algorithm:     "ES256",
			At:            now,
		},
		checks: []credential.StatusCheck{{Reference: ref, Meaning: credential.MeaningValid, CheckedAt: now}},
		p: credential.Policy{
			Formats:           []string{"dc+sd-jwt"},
			SigningAlgorithms: []string{"ES256"},
			Issuers: []credential.IssuerRule{
				{CredentialIssuer: issuer, KeyResolution: credential.KeyResolutionX5C, Binding: credential.BindingSAN},
				{KeyResolution: credential.KeyResolutionX5C},
			},
			RequireKeyBinding: true,
			ClockSkew:         time.Minute,
		},
		e: credential.Expectation{
			Issuance:  credential.IssuanceSnapshot{CredentialIssuer: issuer},
			Types:     []string{"urn:eu:pid:1"},
			BoundKeys: []key.Ref{{ID: "k1", Public: keyA, Algorithm: key.AlgorithmES256}},
			Dataset:   "dataset-1",
		},
	}
}

func (f *fixture) received(t *testing.T) credential.ParsedCredential {
	t.Helper()
	r, err := credential.NewParsedCredential(f.raw, f.fields)
	if err != nil {
		t.Fatalf("NewParsedCredential: %v", err)
	}
	if f.tamper != nil {
		f.tamper(&r)
	}
	return r
}

func (f *fixture) accept(t *testing.T) (credential.Credential, error) {
	t.Helper()
	r := f.received(t)
	v := f.v
	v.RawDigest = r.Digest()
	if f.digest != nil {
		v.RawDigest = *f.digest
	}
	return credential.Accept(r, v, f.checks, f.p, f.e, now)
}

func (f *fixture) mustAccept(t *testing.T) credential.Credential {
	t.Helper()
	c, err := f.accept(t)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	return c
}

// rule returns the rule for credentialIssuer so a row can change it in place.
func (f *fixture) rule(credentialIssuer string) *credential.IssuerRule {
	for i := range f.p.Issuers {
		if f.p.Issuers[i].CredentialIssuer == credentialIssuer {
			return &f.p.Issuers[i]
		}
	}
	panic("no rule for " + credentialIssuer)
}
