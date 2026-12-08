package wire

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math/big"
	"mime"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/jws"
)

func FuzzAuthorizationResponse(f *testing.F) {
	f.Add("state=state&iss=https%3A%2F%2Fissuer.example&code=code", true)
	f.Add("state=other", false)
	f.Add("", false)
	f.Fuzz(func(t *testing.T, raw string, requireIssuer bool) {
		values, err := url.ParseQuery(raw)
		if err != nil {
			return
		}
		err = VerifyAuthorizationResponse(AuthorizationExpectation{State: "state", Issuer: "https://issuer.example", RequireIssuer: requireIssuer}, values)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("unclassified authorization response error: %v", err)
			}
			return
		}
		if len(values["state"]) != 1 || values.Get("state") != "state" || (requireIssuer || len(values["iss"]) > 0) && (len(values["iss"]) != 1 || values.Get("iss") != "https://issuer.example") {
			t.Fatal("accepted mismatched authorization response")
		}
	})
}

func FuzzDPoPChallenge(f *testing.F) {
	f.Add(`DPoP error="use_dpop_nonce", error_description="nonce, please"`)
	f.Add(`Bearer realm="issuer", DPoP error="invalid_token"`)
	f.Add(`DPoP error="unterminated`)
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		params, err := ParseDPoPChallenge([]string{raw})
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("unclassified challenge error: %v", err)
			}
			return
		}
		if params == nil {
			return
		}
		fieldsByName := map[string]string{}
		for _, name := range []string{"error", "error_description"} {
			if value, ok := params[name]; ok {
				fieldsByName[name] = value
			}
		}
		encoded := mime.FormatMediaType("DPoP", fieldsByName)
		_, fields, _ := strings.Cut(encoded, ";")
		again, err := ParseDPoPChallenge([]string{"DPoP " + fields})
		if err != nil {
			t.Fatalf("DPoP challenge cannot reparse: %v", err)
		}
		for name, value := range fieldsByName {
			if actual, ok := again[name]; !ok || actual != value {
				t.Fatalf("DPoP challenge %s changed", name)
			}
		}
	})
}

func FuzzAttestation(f *testing.F) {
	private := fixture.As[ed25519.PrivateKey](fixture.Key(f, jose.EdDSA))
	sign := func(typ string, claims map[string]any) string {
		payload, err := json.Marshal(claims)
		if err != nil {
			f.Fatal(err)
		}
		token, err := jws.Sign(jose.EdDSA, map[string]any{"typ": typ}, payload, func(input []byte) ([]byte, error) { return ed25519.Sign(private, input), nil })
		if err != nil {
			f.Fatal(err)
		}
		return token
	}
	now := fixture.Now.Unix()
	f.Add(sign("key-attestation+jwt", map[string]any{"iss": "attester", "iat": now, "exp": now + 60, "attested_keys": []any{}}), false, true)
	f.Add(sign("oauth-client-attestation+jwt", map[string]any{"iss": "attester", "sub": "client", "iat": now, "cnf": map[string]any{"jwk": map[string]any{}}}), true, true)
	f.Add(sign("key-attestation+jwt", map[string]any{"iat": now, "exp": now}), false, true)
	f.Add(sign("key-attestation+jwt", map[string]any{"iat": now + 1}), false, false)
	f.Add(sign("oauth-client-attestation+jwt", map[string]any{"sub": "client"}), true, false)
	f.Fuzz(func(t *testing.T, token string, client, checkTime bool) {
		typ := "key-attestation+jwt"
		if client {
			typ = "oauth-client-attestation+jwt"
		}
		at := time.Time{}
		if checkTime {
			at = fixture.Now
		}
		message, claims, err := ParseAttestation(token, typ, at)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("unclassified attestation error: %v", err)
			}
			return
		}
		if message.Header.ExtraHeaders["typ"] != typ || claims.IssuedAt == nil || (client && claims.ExpiresAt == nil) {
			t.Fatal("accepted attestation without its type or required time claims")
		}
		for _, claim := range []struct {
			name string
			raw  []byte
		}{{"iat", claims.IssuedAt}, {"exp", claims.ExpiresAt}, {"nbf", claims.NotBefore}} {
			if claim.raw == nil {
				continue
			}
			date, ok := new(big.Rat).SetString(string(claim.raw))
			if !ok || (!client && claim.name != "nbf" && !date.IsInt()) {
				t.Fatalf("accepted invalid %s: %s", claim.name, claim.raw)
			}
			if checkTime {
				cmp := date.Cmp(big.NewRat(now, 1))
				if (claim.name == "exp" && cmp <= 0) || (claim.name != "exp" && cmp > 0) {
					t.Fatalf("accepted %s outside validity: %s", claim.name, claim.raw)
				}
			}
		}
	})
}

func TestDPoPChallengeParameters(t *testing.T) {
	for _, header := range []string{
		`DPoP error="use_dpop_nonce", error_description="Nonce, please"`,
		`Bearer realm="other", DPoP error="use_dpop_nonce", error_description="Nonce, please"`,
	} {
		params, err := ParseDPoPChallenge([]string{header})
		if err != nil || params["error"] != "use_dpop_nonce" || params["error_description"] != "Nonce, please" {
			t.Fatalf("params=%v err=%v", params, err)
		}
	}
	if _, err := ParseDPoPChallenge([]string{`DPoP error="use_dpop_nonce", error="invalid_proof"`}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("duplicate challenge parameter: %v", err)
	}
}
