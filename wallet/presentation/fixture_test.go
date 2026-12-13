package presentation_test

import (
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
)

var now = time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)

// RFC 7517 Appendix A.1.
var holderKey = mustParsePublicKey(`{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}`)

// mustParsePublicKey builds a fixture key; a fixture JWK that ParsePublicKey refuses is a broken test.
func mustParsePublicKey(jwk string) key.PublicKey {
	p, err := key.ParsePublicKey([]byte(jwk))
	if err != nil {
		panic(err)
	}
	return p
}

type path = credential.ClaimPath

const (
	sdjwt = "dc+sd-jwt"
	jwtvc = "jwt_vc_json"
	mdoc  = "mso_mdoc"
	mdlNS = "org.iso.18013.5.1"
)

// spec is one credential a Format could have parsed; bound means the wallet holds its key.
type spec struct {
	dataset      credential.DatasetID
	format       string
	claims       credential.Claims
	disclosure   credential.Disclosure
	meta         map[string][][]string
	bound        bool
	claimDisplay []credential.ClaimDisplay
	authorities  map[string][]string
}

func accept(t *testing.T, s spec) credential.Credential {
	t.Helper()
	fields := credential.ParsedCredential{
		Format:      s.format,
		Meta:        s.meta,
		Claims:      s.claims,
		Disclosure:  s.disclosure,
		KeyLocators: []credential.KeyLocator{{X5C: [][]byte{{0x30}}}},
	}
	e := credential.Expectation{Dataset: s.dataset}
	if s.bound {
		fields.KeyBinding = &credential.KeyBinding{Method: credential.KeyBindingMethodJWK, Public: holderKey}
		e.BoundKeys = []key.Ref{{ID: "key-" + string(s.dataset), Public: holderKey, Algorithm: key.AlgorithmES256}}
	}
	r, err := credential.NewParsedCredential([]byte("raw "+s.dataset), fields)
	if err != nil {
		t.Fatalf("NewParsedCredential %s: %v", s.dataset, err)
	}
	v := credential.Verification{
		KeyResolution: credential.KeyResolutionX5C,
		Issuer:        credential.KeyIdentity{Kind: credential.KeyIdentityKindX509Subject, Value: "CN=Issuer"},
		Algorithm:     "ES256",
		RawDigest:     r.Digest(),
		ClaimDisplay:  s.claimDisplay,
		Authorities:   s.authorities,
		Display:       []credential.Display{{Locale: "en", Name: string(s.dataset)}},
		At:            now,
	}
	p := credential.Policy{
		Formats:           []string{s.format},
		SigningAlgorithms: []string{"ES256"},
		Issuers:           []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}},
	}
	c, err := credential.Accept(r, v, nil, p, e, now)
	if err != nil {
		t.Fatalf("Accept %s: %v", s.dataset, err)
	}
	return c
}

func pidSpec(dataset credential.DatasetID) spec {
	return spec{
		dataset: dataset,
		format:  sdjwt,
		claims: credential.Claims{
			"vct":            "urn:eu:pid:1",
			"given_name":     "Erika",
			"family_name":    "Mustermann",
			"birthdate":      "1964-08-12",
			"age_over_18":    true,
			"age_in_years":   float64(62), // as encoding/json decodes it
			"address":        map[string]any{"street_address": "Heidestraße 17", "postal_code": "51147"},
			"nationalities":  []any{"DE", "FR"},
			"place_of_birth": map[string]any{"locality": map[string]any{"name": "Berlin"}},
		},
		disclosure: credential.Disclosure{
			Selectable: true,
			Items: []credential.DisclosableClaim{
				{Path: path{"given_name"}},
				{Path: path{"family_name"}},
				{Path: path{"birthdate"}},
				{Path: path{"age_over_18"}},
				{Path: path{"age_in_years"}},
				{Path: path{"address"}},
				{Path: path{"address", "street_address"}, Requires: []path{{"address"}}},
				{Path: path{"address", "postal_code"}, Requires: []path{{"address"}}},
				{Path: path{"nationalities", 0}},
				{Path: path{"nationalities", 1}},
				{Path: path{"place_of_birth"}},
				{Path: path{"place_of_birth", "locality"}, Requires: []path{{"place_of_birth"}}},
				{Path: path{"place_of_birth", "locality", "name"}, Requires: []path{{"place_of_birth", "locality"}}},
			},
			Mandatory: []path{{"vct"}},
		},
		meta:  map[string][][]string{"vct_values": {{"urn:eu:pid:1", "urn:eu:pid"}}}, // vct ∪ aka_vcts
		bound: true,
		claimDisplay: []credential.ClaimDisplay{
			{Path: path{"given_name"}, Locale: "en", Label: "Given name"},
			{Path: path{"address", "postal_code"}, Locale: "en", Label: "Postal code"},
		},
	}
}

// fixtures are the credentials every Session in these tests is offered.
type fixtures struct {
	pid, pid2, unbound, diploma, mdl credential.Credential
}

func newFixtures(t *testing.T) fixtures {
	t.Helper()
	unbound := pidSpec("pid-unbound")
	unbound.bound = false
	pid := pidSpec("pid")
	pid.authorities = map[string][]string{"aki": {"pid-aki"}}
	return fixtures{
		pid:     accept(t, pid),
		pid2:    accept(t, pidSpec("pid-2")),
		unbound: accept(t, unbound),
		diploma: accept(t, spec{
			dataset: "diploma",
			format:  jwtvc,
			claims: credential.Claims{
				"type":              []any{"VerifiableCredential", "AlumniCredential"},
				"issuer":            "https://university.example",
				"credentialSubject": map[string]any{"alumniOf": "Example University"},
			},
			meta: map[string][][]string{"type_values": {{
				"https://www.w3.org/2018/credentials#VerifiableCredential",
				"https://example.org/examples#AlumniCredential",
			}}},
		}),
		mdl: accept(t, spec{
			dataset: "mdl",
			format:  mdoc,
			claims:  credential.Claims{mdlNS: map[string]any{"family_name": "Doe", "age_over_21": true}},
			disclosure: credential.Disclosure{Selectable: true, Items: []credential.DisclosableClaim{
				{Path: path{mdlNS, "family_name"}},
				{Path: path{mdlNS, "age_over_21"}},
			}},
			meta:  map[string][][]string{"doctype_value": {{"org.iso.18013.5.1.mDL"}}},
			bound: true,
		}),
	}
}

func (f fixtures) candidates() []presentation.Candidate {
	return []presentation.Candidate{
		{Credential: f.pid},
		{Credential: f.pid2, Authorities: map[string][]string{"aki": {"pid2-aki"}}},
		{Credential: f.unbound},
		{Credential: f.diploma},
		{Credential: f.mdl},
	}
}

var policy = presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}

func redirectRequest(q presentation.Query) presentation.Request {
	return presentation.Request{
		Channel: presentation.ChannelRedirect,
		Verifier: presentation.Verifier{Authentications: []presentation.Authentication{
			{Prefix: presentation.PrefixX509Hash, ClientID: "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk", Root: "CN=Verifier Root"},
		}},
		Nonce: "n-0S6_WzA2Mj",
		Query: q,
	}
}

func claims(paths ...path) []presentation.ClaimsQuery {
	out := make([]presentation.ClaimsQuery, len(paths))
	for i, p := range paths {
		out[i] = presentation.ClaimsQuery{Path: p}
	}
	return out
}

// pidQuery asks for one PID by its aka vct with the given claims.
func pidQuery(cs ...presentation.ClaimsQuery) presentation.CredentialQuery {
	return presentation.CredentialQuery{
		ID:                "pid",
		Format:            sdjwt,
		Meta:              map[string][][]string{"vct_values": {{"urn:eu:pid"}}},
		Claims:            cs,
		RequireKeyBinding: true,
	}
}

func query(cqs ...presentation.CredentialQuery) presentation.Query {
	return presentation.Query{Credentials: cqs, AuthorityTypes: []string{"aki", "openid_federation"}}
}

const sessionID = "session-1"

func mustSession(t *testing.T, req presentation.Request, cs []presentation.Candidate) *presentation.Session {
	t.Helper()
	s, err := presentation.NewSession(sessionID, req, policy, cs, map[string][]string{"pid": {"sha-256", "sha-384"}})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	return s
}
