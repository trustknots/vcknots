package fedchain

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

const (
	verifierID     = "https://verifier.example.test"
	anchorID       = "https://anchor.example.test"
	intermediateID = "https://intermediate.example.test"
)

type chainOptions struct {
	leafHeader                                                          header
	leafIAT, leafEXP                                                    int64
	leafMetadata, leafPolicy, leafPolicyCrit, leafConstraints, leafCrit any
	leafExtra                                                           map[string]any
	subordinateSubject                                                  string
	subordinateEXP                                                      int64
	subordinatePolicyCrit, subordinateConstraints                       any
}

// newChain builds verifier -> anchor: the verifier's configuration, the anchor's statement about it, the anchor's configuration.
func newChain(t *testing.T, o chainOptions) ([]string, TrustAnchor) {
	t.Helper()
	leafKey, anchorKey := newKey(t, "leaf-key"), newKey(t, "anchor-key")
	o.leafIAT = max(o.leafIAT, testIssuedAt)
	if o.leafEXP == 0 {
		o.leafEXP = testIssuedAt + 600
	}
	if o.leafMetadata == nil {
		o.leafMetadata = map[string]any{verifierType: map[string]any{"client_name": "Federated verifier"}}
	}
	if o.subordinateSubject == "" {
		o.subordinateSubject = verifierID
	}
	if o.subordinateEXP == 0 {
		o.subordinateEXP = testIssuedAt + 300
	}
	leaf := sign(t, statement{
		iss: verifierID, sub: verifierID, jwks: leafKey.jwks, iat: o.leafIAT, exp: o.leafEXP, metadata: o.leafMetadata,
		policy: o.leafPolicy, policyCrit: o.leafPolicyCrit, constraints: o.leafConstraints, crit: o.leafCrit, extra: o.leafExtra,
	}, leafKey, o.leafHeader)
	subordinate := sign(t, statement{
		iss: anchorID, sub: o.subordinateSubject, jwks: leafKey.jwks, iat: testIssuedAt, exp: o.subordinateEXP,
		policy:     map[string]any{verifierType: map[string]any{"client_name": map[string]any{"value": "Federated verifier"}}},
		policyCrit: o.subordinatePolicyCrit, constraints: o.subordinateConstraints,
	}, anchorKey, header{})
	anchor := sign(t, statement{iss: anchorID, sub: anchorID, jwks: anchorKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 900}, anchorKey, header{})
	return []string{leaf, subordinate, anchor}, anchorKey.anchor(t, anchorID)
}

// newIntermediateChain builds verifier -> intermediate -> anchor with constraints on the anchor's statement about the intermediate.
func newIntermediateChain(t *testing.T, intermediate string, constraints any) ([]string, TrustAnchor) {
	t.Helper()
	leafKey, midKey, anchorKey := newKey(t, "leaf-key"), newKey(t, "intermediate-key"), newKey(t, "anchor-key")
	return []string{
		sign(t, statement{iss: verifierID, sub: verifierID, jwks: leafKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 600}, leafKey, header{}),
		sign(t, statement{iss: intermediate, sub: verifierID, jwks: leafKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 400}, midKey, header{}),
		sign(t, statement{iss: anchorID, sub: intermediate, jwks: midKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 500, constraints: constraints}, anchorKey, header{}),
		sign(t, statement{iss: anchorID, sub: anchorID, jwks: anchorKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 900}, anchorKey, header{}),
	}, anchorKey.anchor(t, anchorID)
}

func TestTrustChainValidation(t *testing.T) {
	t.Run("ordered chain", func(t *testing.T) {
		statements, anchor := newChain(t, chainOptions{})
		chain, err := verifyTrustChain(statements, verifierID, []TrustAnchor{anchor}, testNow, 0)
		if err != nil {
			t.Fatal(err)
		}
		if chain.SubjectEntityID != verifierID || chain.TrustAnchorEntityID != anchorID {
			t.Fatalf("chain ends = %s, %s", chain.SubjectEntityID, chain.TrustAnchorEntityID)
		}
		if want := time.Unix(testIssuedAt+300, 0).UTC(); !chain.ExpiresAt.Equal(want) {
			t.Fatalf("ExpiresAt = %v, want the earliest exp %v", chain.ExpiresAt, want)
		}
		if got, want := pairs(chain), [][2]string{{verifierID, verifierID}, {anchorID, verifierID}, {anchorID, anchorID}}; !reflect.DeepEqual(got, want) {
			t.Fatalf("statements = %v, want %v", got, want)
		}
		if keys := chain.Statements[0].JWKS.Keys; len(keys) != 1 || !keys[0].IsPublic() {
			t.Fatalf("subject jwks = %+v, want one public key", keys)
		}
	})

	t.Run("anchor alone", func(t *testing.T) {
		key := newKey(t, "anchor-key")
		raw := sign(t, statement{iss: anchorID, sub: anchorID, jwks: key.jwks, iat: testIssuedAt, exp: testIssuedAt + 900}, key, header{})
		chain, err := verifyTrustChain([]string{raw}, anchorID, []TrustAnchor{key.anchor(t, anchorID)}, testNow, 0)
		if err != nil || len(chain.Statements) != 1 {
			t.Fatalf("chain = %+v, err = %v", chain, err)
		}
	})

	now := testNow.Unix()
	for _, tc := range []struct {
		name     string
		opts     chainOptions
		fragment string
	}{
		{"expired subordinate statement", chainOptions{subordinateEXP: now}, "has expired"},
		{"statement issued in the future", chainOptions{leafIAT: now + 1, leafEXP: now + 600}, "not active yet"},
		{"broken topology", chainOptions{subordinateSubject: "https://other.example.test"}, "topology is invalid"},
		{"missing kid", chainOptions{leafHeader: header{omitKid: true}}, "kid is required"},
		{"plain JWT typ", chainOptions{leafHeader: header{typ: "JWT"}}, "typ is invalid"},
		{"media type as typ", chainOptions{leafHeader: header{typ: statementMediaType}}, "typ is invalid"},
		{"metadata not an object", chainOptions{leafMetadata: []string{"x"}}, "metadata claim must be an object"},
		{"unsupported critical operator", chainOptions{subordinatePolicyCrit: []string{"regexp"}}, `operator "regexp" is unsupported`},
		{"empty metadata_policy_crit", chainOptions{subordinatePolicyCrit: []string{}}, "must be a non-empty string array"},
		{"standard operator in metadata_policy_crit", chainOptions{subordinatePolicyCrit: []string{"value"}}, "must not include standard metadata policy operators"},
		{"metadata_policy in a configuration", chainOptions{leafPolicy: map[string]any{}}, "metadata_policy claim is only allowed in subordinate statements"},
		{"metadata_policy_crit in a configuration", chainOptions{leafPolicyCrit: []string{"regexp"}}, "metadata_policy_crit claim is only allowed"},
		{"constraints in a configuration", chainOptions{leafConstraints: map[string]any{"max_path_length": 0}}, "constraints claim is only allowed"},
		{"excluded naming constraint", chainOptions{subordinateConstraints: map[string]any{"naming_constraints": map[string]any{"excluded": []string{".example.test"}}}}, "violates naming_constraints"},
		{"malformed allowed_entity_types", chainOptions{subordinateConstraints: map[string]any{"allowed_entity_types": []any{verifierType, 1}}}, "allowed_entity_types must be a string array"},
		{"allowed_entity_types listing federation_entity", chainOptions{subordinateConstraints: map[string]any{"allowed_entity_types": []string{federationEntityType}}}, "without federation_entity"},
		{"negative max_path_length", chainOptions{subordinateConstraints: map[string]any{"max_path_length": -1}}, "non-negative integer"},
		{"unsupported critical claim", chainOptions{leafCrit: []string{"ext"}, leafExtra: map[string]any{"ext": true}}, `critical claim "ext" is unsupported`},
		{"absent critical claim", chainOptions{leafCrit: []string{"ext"}}, `critical claim "ext" is not present`},
		{"standard claim listed as critical", chainOptions{leafCrit: []string{"jwks"}}, "must not include standard claims"},
		{"duplicate critical claims", chainOptions{leafCrit: []string{"a", "a"}, leafExtra: map[string]any{"a": 1}}, "must not contain duplicates"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statements, anchor := newChain(t, tc.opts)
			_, err := verifyTrustChain(statements, verifierID, []TrustAnchor{anchor}, testNow, 0)
			requireErr(t, err, ErrInvalidChain, tc.fragment)
		})
	}

	t.Run("untrusted anchor", func(t *testing.T) {
		statements, anchor := newChain(t, chainOptions{})
		_, err := verifyTrustChain(statements, verifierID, []TrustAnchor{newKey(t, "anchor-key").anchor(t, anchorID)}, testNow, 0)
		requireErr(t, err, ErrInvalidChain, "signature is invalid")
		other := anchor
		other.entityID = "https://other-anchor.example.test"
		_, err = verifyTrustChain(statements, verifierID, []TrustAnchor{other}, testNow, 0)
		requireErr(t, err, ErrInvalidChain, "trust anchor is not configured")
		_, err = verifyTrustChain(statements, "https://someone-else.example.test", []TrustAnchor{anchor}, testNow, 0)
		requireErr(t, err, ErrInvalidChain, "subject does not match")
		_, err = verifyTrustChain(nil, verifierID, []TrustAnchor{anchor}, testNow, 0)
		requireErr(t, err, ErrInvalidChain, "at least one statement")
		_, err = verifyTrustChain([]string{"not-a-jwt"}, verifierID, []TrustAnchor{anchor}, testNow, 0)
		requireErr(t, err, ErrInvalidChain, "not a JWT")
	})

	t.Run("subject signed by a key its superior did not publish", func(t *testing.T) {
		statements, anchor := newChain(t, chainOptions{})
		stranger := newKey(t, "leaf-key")
		statements[0] = sign(t, statement{iss: verifierID, sub: verifierID, jwks: stranger.jwks, iat: testIssuedAt, exp: testIssuedAt + 600}, stranger, header{})
		_, err := verifyTrustChain(statements, verifierID, []TrustAnchor{anchor}, testNow, 0)
		requireErr(t, err, ErrInvalidChain, "signature is invalid")
	})

	t.Run("subject configuration not signed by its own keys", func(t *testing.T) {
		statements, _ := newChain(t, chainOptions{})
		leafKey := newKey(t, "leaf-key")
		anchorKey := newKey(t, "anchor-key")
		statements[0] = sign(t, statement{iss: verifierID, sub: verifierID, jwks: newKey(t, "leaf-key").jwks, iat: testIssuedAt, exp: testIssuedAt + 600}, leafKey, header{})
		statements[1] = sign(t, statement{iss: anchorID, sub: verifierID, jwks: leafKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 300}, anchorKey, header{})
		statements[2] = sign(t, statement{iss: anchorID, sub: anchorID, jwks: anchorKey.jwks, iat: testIssuedAt, exp: testIssuedAt + 900}, anchorKey, header{})
		anchor := anchorKey.anchor(t, anchorID)
		_, err := verifyTrustChain(statements, verifierID, []TrustAnchor{anchor}, testNow, 0)
		requireErr(t, err, ErrInvalidChain, "signature is invalid")
	})

	t.Run("configuration repeated in place of its superior's statement", func(t *testing.T) {
		statements, anchor := newChain(t, chainOptions{})
		_, err := verifyTrustChain(append([]string{statements[0]}, statements...), verifierID, []TrustAnchor{anchor}, testNow, 0)
		requireErr(t, err, ErrInvalidChain, "topology is invalid")
	})

	t.Run("chain ending in a subordinate statement", func(t *testing.T) {
		statements, anchor := newChain(t, chainOptions{})
		_, err := verifyTrustChain(statements[:2], verifierID, []TrustAnchor{anchor}, testNow, 0)
		requireErr(t, err, ErrInvalidChain, "must be self-issued")
	})

	t.Run("subordinate statement with a tampered payload", func(t *testing.T) {
		statements, anchor := newChain(t, chainOptions{})
		parts := strings.Split(statements[1], ".")
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		forged := strings.Replace(string(payload), "Federated verifier", "Forged verifier!!!", 1)
		statements[1] = parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(forged)) + "." + parts[2]
		_, err = verifyTrustChain(statements, verifierID, []TrustAnchor{anchor}, testNow, 0)
		requireErr(t, err, ErrInvalidChain, "signature is invalid")
	})

	t.Run("duplicate member names", func(t *testing.T) {
		statements, anchor := newChain(t, chainOptions{})
		parts := strings.Split(statements[0], ".")
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		dup := `{"iss":"https://evil.example.test",` + string(payload[1:])
		statements[0] = parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(dup)) + "." + parts[2]
		_, err = verifyTrustChain(statements, verifierID, []TrustAnchor{anchor}, testNow, 0)
		requireErr(t, err, ErrInvalidChain, "duplicate member name")
	})

	t.Run("intermediate constraints", func(t *testing.T) {
		accept := func(statements []string, anchor TrustAnchor) error {
			_, err := verifyTrustChain(statements, verifierID, []TrustAnchor{anchor}, testNow, 0)
			return err
		}
		if err := accept(newIntermediateChain(t, intermediateID, map[string]any{"max_path_length": 1})); err != nil {
			t.Fatalf("one intermediate within max_path_length 1: %v", err)
		}
		requireErr(t, accept(newIntermediateChain(t, intermediateID, map[string]any{"max_path_length": 0})), ErrInvalidChain, "max_path_length")
		requireErr(t, accept(newIntermediateChain(t, "https://intermediate.evil.test",
			map[string]any{"naming_constraints": map[string]any{"permitted": []string{".example.test"}}})), ErrInvalidChain, "naming_constraints")
		requireErr(t, accept(newIntermediateChain(t, intermediateID,
			map[string]any{"naming_constraints": map[string]any{"excluded": []string{"verifier.example.test"}}})), ErrInvalidChain, "naming_constraints")
		if err := accept(newIntermediateChain(t, intermediateID,
			map[string]any{"naming_constraints": map[string]any{"permitted": []string{".EXAMPLE.test"}}})); err != nil {
			t.Fatalf("permitted subtree matches case-insensitively: %v", err)
		}
	})

	t.Run("name subtrees", func(t *testing.T) {
		for _, tc := range []struct {
			host, subtree string
			want          bool
		}{
			{"a.example.test", ".example.test", true},
			{"example.test", ".example.test", false},
			{"example.test", "example.test", true},
			{"a.example.test", "example.test", false},
			{"badexample.test", ".example.test", false},
		} {
			if got := isHostInSubtree(tc.host, tc.subtree); got != tc.want {
				t.Errorf("isHostInSubtree(%q, %q) = %v", tc.host, tc.subtree, got)
			}
		}
	})
}

func TestNewTrustAnchor(t *testing.T) {
	key := newKey(t, "anchor-key")
	public, err := json.Marshal(key.jwks.Keys[0])
	if err != nil {
		t.Fatal(err)
	}
	private, err := json.Marshal(jose.JSONWebKey{Key: key.private, KeyID: key.kid})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, jwks, fragment string }{
		{"point-less P-256 key", `{"keys":[` + pointlessEntry + `]}`, "missing x/y"},
		{"point off the curve", `{"keys":[` + offCurveEntry + `]}`, "not on declared curve"},
		{"X25519 key", `{"keys":[` + x25519Entry + `]}`, `crv "X25519"`},
		{"private members", `{"keys":[` + string(private) + `]}`, `private member "d"`},
		{"refused entry beside a valid one", `{"keys":[` + string(public) + `,` + pointlessEntry + `]}`, `entry "pointless-key"`},
		{"RSA modulus below MinRSABits", `{"keys":[` + mustJSON(t, weakRSAKey(t)) + `]}`, "below 2048"},
		{"key without kid", `{"keys":[` + mustJSON(t, jose.JSONWebKey{Key: key.private.Public()}) + `]}`, "unique kid"},
		{"two keys with one kid", `{"keys":[` + string(public) + `,` + mustJSON(t, newKey(t, key.kid).jwks.Keys[0]) + `]}`, "unique kid"},
		{"no keys", `{"keys":[]}`, "has no keys"},
		{"not a JWK Set", `[]`, "JWKS: json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewTrustAnchor(anchorID, json.RawMessage(tc.jwks))
			requireErr(t, err, errconfig.ErrConfig, tc.fragment)
		})
	}
	for _, entityID := range []string{"", "http://anchor.example.test", "https://anchor.example.test?a=b", "https://anchor.example.test#f", "https://user@anchor.example.test"} {
		t.Run("entity identifier "+entityID, func(t *testing.T) {
			_, err := NewTrustAnchor(entityID, json.RawMessage(`{"keys":[`+string(public)+`]}`))
			requireErr(t, err, errconfig.ErrConfig, "trust anchor entity identifier")
			if errors.Is(err, ErrFetch) {
				t.Fatalf("err = %v, want a configuration fault only", err)
			}
		})
	}
}

func TestTrustAnchorsConfigured(t *testing.T) {
	for _, tc := range []struct {
		name     string
		anchors  []TrustAnchor
		fragment string
	}{
		{"no trust anchor", nil, "no trust anchor configured"},
		{"zero TrustAnchor", []TrustAnchor{{}}, "not built by NewTrustAnchor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifyTrustChain([]string{"not-a-jwt"}, verifierID, tc.anchors, testNow, 0)
			requireErr(t, err, errconfig.ErrConfig, tc.fragment)
		})
	}
}

func mustJSON(t testing.TB, v any) string {
	t.Helper()
	encoded, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
