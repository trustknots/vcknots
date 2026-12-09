package fedchain

import (
	"testing"
	"time"
)

func scope(policy string) string { return `{"openid_credential_verifier": ` + policy + `}` }

func TestMetadataPolicyOperators(t *testing.T) {
	t.Run("apply", func(t *testing.T) {
		for _, tc := range []struct {
			name, metadata, policy, want, fragment string
		}{
			{
				name:     "every operator in order",
				metadata: `{"client_name": "Original", "contacts": ["ops@x"], "modes": ["direct_post", "fragment"], "formats": ["dc+sd-jwt", "jwt_vp_json"]}`,
				policy: `{"client_name": {"value": "Federated", "one_of": ["Federated"]},
					"logo_uri": {"default": "https://x/logo.png", "essential": true},
					"contacts": {"add": ["sec@x", "ops@x"]},
					"modes": {"subset_of": ["direct_post", "direct_post.jwt"]},
					"formats": {"superset_of": ["dc+sd-jwt"]}}`,
				want: `{"client_name": "Federated", "contacts": ["ops@x", "sec@x"], "logo_uri": "https://x/logo.png", "modes": ["direct_post"], "formats": ["dc+sd-jwt", "jwt_vp_json"]}`,
			},
			{name: "value null removes", metadata: `{"policy_uri": "https://x"}`, policy: `{"policy_uri": {"value": null}}`, want: `{}`},
			{name: "add initialises an absent parameter", metadata: `{}`, policy: `{"contacts": {"add": ["a"]}}`, want: `{"contacts": ["a"]}`},
			{name: "default fills only a missing parameter", metadata: `{"a": "kept"}`, policy: `{"a": {"default": "x"}, "b": {"default": "y"}}`, want: `{"a": "kept", "b": "y"}`},
			{name: "subset_of may empty the array", metadata: `{"m": ["a", "b"]}`, policy: `{"m": {"subset_of": ["c"]}}`, want: `{"m": []}`},
			{name: "subset_of skips an absent voluntary parameter", metadata: `{}`, policy: `{"m": {"subset_of": ["a"], "essential": false}}`, want: `{}`},
			{name: "scope is a space-separated array", metadata: `{"scope": "openid profile email"}`, policy: `{"scope": {"subset_of": ["openid", "email"]}}`, want: `{"scope": "openid email"}`},
			{name: "scope added when absent", metadata: `{}`, policy: `{"scope": {"add": ["openid"]}}`, want: `{"scope": "openid"}`},
			{name: "scope default as a string", metadata: `{}`, policy: `{"scope": {"default": "openid profile", "subset_of": ["openid"]}}`, want: `{"scope": "openid"}`},
			{name: "scope value as a string", metadata: `{"scope": "x"}`, policy: `{"scope": {"value": "openid email", "superset_of": ["openid"]}}`, want: `{"scope": "openid email"}`},
			{name: "one_of compares objects structurally", metadata: `{"f": {"b": [1, 2], "a": "x"}}`, policy: `{"f": {"one_of": [{"a": "x", "b": [1.0, 2]}]}}`, want: `{"f": {"a": "x", "b": [1, 2]}}`},
			{name: "unknown operator ignored", metadata: `{"client_name": "x"}`, policy: `{"client_name": {"regexp": "^V"}}`, want: `{"client_name": "x"}`},
			{name: "essential missing", metadata: `{}`, policy: `{"client_name": {"essential": true}}`, fragment: "essential value is missing"},
			{name: "value outside one_of", metadata: `{"client_name": "Other"}`, policy: `{"client_name": {"one_of": ["Federated"]}}`, fragment: "not allowed by one_of"},
			{name: "superset_of unmet", metadata: `{"s": ["openid"]}`, policy: `{"s": {"superset_of": ["openid", "profile"]}}`, fragment: "does not satisfy superset_of"},
			{name: "array operator on a scalar", metadata: `{"m": "direct_post"}`, policy: `{"m": {"subset_of": ["direct_post"]}}`, fragment: "must be a string array for this policy"},
			{name: "one_of with add", metadata: `{}`, policy: `{"c": {"add": ["a"], "one_of": ["a"]}}`, fragment: "cannot be combined with add"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				metadata := obj(t, tc.metadata)
				got, err := applyPolicy(metadata, obj(t, scope(tc.policy)), verifierType)
				if tc.fragment != "" {
					requireErr(t, err, ErrPolicy, tc.fragment)
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				requireJSON(t, got, tc.want)
				requireJSON(t, metadata, tc.metadata)
			})
		}
	})

	t.Run("merge", func(t *testing.T) {
		for _, tc := range []struct {
			name               string
			superior, inferior string
			want, fragment     string
		}{
			{
				name: "superior to subordinate",
				superior: `{"contacts": {"add": ["ops"]}, "modes": {"subset_of": ["a", "b"]}, "scopes": {"superset_of": ["openid"]},
					"name": {"one_of": ["F", "O"]}, "logo": {"default": "L"}, "tos": {"essential": false}}`,
				inferior: `{"contacts": {"add": ["sec", "ops"]}, "modes": {"subset_of": ["a"]}, "scopes": {"superset_of": ["profile"]},
					"name": {"one_of": ["F"]}, "logo": {"default": "L"}, "tos": {"essential": true}}`,
				want: `{"contacts": {"add": ["ops", "sec"]}, "modes": {"subset_of": ["a"]}, "scopes": {"superset_of": ["openid", "profile"]},
					"name": {"one_of": ["F"]}, "logo": {"default": "L"}, "tos": {"essential": true}}`,
			},
			{name: "unknown operators dropped", superior: `{"n": {"regexp": "^V"}, "c": {"add": ["a"], "ext": ["x"]}}`, inferior: `{}`, want: `{"c": {"add": ["a"]}}`},
			{name: "structurally equal values merge", superior: `{"v": {"value": {"a": {"n": 1}, "b": ["x"]}}}`, inferior: `{"v": {"value": {"b": ["x"], "a": {"n": 1.0}}}}`, want: `{"v": {"value": {"a": {"n": 1}, "b": ["x"]}}}`},
			{name: "conflicting values", superior: `{"n": {"value": "A"}}`, inferior: `{"n": {"value": "B"}}`, fragment: "value policy values do not match"},
			{name: "conflicting defaults", superior: `{"x": {"default": {"a": [1, 2]}}}`, inferior: `{"x": {"default": {"a": [2, 1]}}}`, fragment: "default policy values do not match"},
			{name: "disjoint one_of", superior: `{"x": {"one_of": ["a"]}}`, inferior: `{"x": {"one_of": ["b"]}}`, fragment: "one_of policy merge is empty"},
			{name: "merged value outside subset_of", superior: `{"x": {"subset_of": ["a"]}}`, inferior: `{"x": {"value": ["a", "b"]}}`, fragment: "value policy does not satisfy subset_of"},
			{name: "value null removes despite subset_of", superior: `{"x": {"subset_of": ["a"]}}`, inferior: `{"x": {"value": null}}`, want: `{"x": {"subset_of": ["a"], "value": null}}`},
			{name: "value null with default", superior: `{"x": {"value": null, "default": "a"}}`, inferior: `{}`, fragment: "value and default policies are incompatible"},
			{name: "value null with essential", superior: `{"x": {"value": null, "essential": true}}`, inferior: `{}`, fragment: "value and essential policies are incompatible"},
			{name: "non-boolean essential", superior: `{"x": {"essential": "yes"}}`, inferior: `{}`, fragment: "essential policy must be boolean"},
			{name: "null default", superior: `{"x": {"default": null}}`, inferior: `{}`, fragment: "default policy must not be null"},
			{name: "value without its add values", superior: `{"x": {"value": ["a"], "add": ["b"]}}`, inferior: `{}`, fragment: "must include add values"},
			{name: "subset_of without superset_of values", superior: `{"x": {"subset_of": ["a"], "superset_of": ["b"]}}`, inferior: `{}`, fragment: "subset_of policy does not satisfy superset_of"},
			{name: "add outside subset_of", superior: `{"x": {"add": ["b"], "subset_of": ["a"]}}`, inferior: `{}`, fragment: "add policy does not satisfy subset_of"},
			{name: "value without superset_of values", superior: `{"x": {"value": ["a"], "superset_of": ["b"]}}`, inferior: `{}`, fragment: "value policy does not satisfy superset_of"},
			{name: "value outside one_of", superior: `{"x": {"value": "b", "one_of": ["a"]}}`, inferior: `{}`, fragment: "value policy is not allowed by one_of"},
			{name: "value null refuses a later add", superior: `{"c": {"value": null}}`, inferior: `{"c": {"add": ["evil"]}}`, fragment: "must include add values"},
			{name: "value null keeps subset_of without superset_of values refused", superior: `{"c": {"value": null, "subset_of": ["a"], "superset_of": ["b"]}}`, inferior: `{}`, fragment: "subset_of policy does not satisfy superset_of"},
			{name: "value null with an empty add", superior: `{"c": {"value": null, "add": []}}`, inferior: `{}`, want: `{"c": {"value": null, "add": []}}`},
			{name: "anchor subset_of refuses an intermediate add", superior: `{"x": {"subset_of": ["a"]}}`, inferior: `{"x": {"add": ["b"]}}`, fragment: "add policy does not satisfy subset_of"},
			{
				name: "scope values merge as sets", superior: `{"scope": {"value": "openid email", "default": "a b"}}`, inferior: `{"scope": {"value": "email openid", "default": "b a"}}`,
				want: `{"scope": {"value": ["openid", "email"], "default": ["a", "b"]}}`,
			},
			{name: "subset_of of an absent parameter", superior: `{"m": {"subset_of": 5}}`, inferior: `{}`, fragment: "subset_of policy must be a string array"},
			{name: "add of strings and numbers", superior: `{}`, inferior: `{"m": {"add": ["a", 1]}}`, fragment: "add policy must be a string array"},
			{name: "superset_of as a string", superior: `{"m": {"superset_of": "a"}}`, inferior: `{}`, fragment: "superset_of policy must be a string array"},
			{name: "empty one_of", superior: `{"m": {"one_of": []}}`, inferior: `{}`, fragment: "one_of policy must be a non-empty array"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := mergePolicies([]map[string]any{obj(t, scope(tc.superior)), obj(t, scope(tc.inferior))})
				if tc.fragment != "" {
					requireErr(t, err, ErrPolicy, tc.fragment)
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				requireJSON(t, got, scope(tc.want))
			})
		}
	})
}

// derivation builds a chain whose first superior is the Immediate Superior, for EntityMetadata only.
type derivation struct {
	subject, superior string
	policies          []string
	constraints       []string
}

func (d derivation) build(t *testing.T) *TrustChain {
	count := max(len(d.policies), len(d.constraints))
	if d.superior != "" {
		count = max(count, 1)
	}
	at := time.Unix(testIssuedAt, 0).UTC()
	chain := &TrustChain{
		SubjectEntityID: verifierID, TrustAnchorEntityID: anchorID,
		Statements: []EntityStatement{{Issuer: verifierID, Subject: verifierID, IssuedAt: at, ExpiresAt: at, Metadata: obj(t, d.subject)}},
	}
	for i := range count {
		s := EntityStatement{Issuer: anchorID, Subject: verifierID}
		if i > 0 {
			s.Issuer, s.Subject = "https://superior"+string(rune('0'+i))+".example.test", anchorID
		}
		if i == 0 && d.superior != "" {
			s.Metadata = obj(t, d.superior)
		}
		if i < len(d.policies) {
			s.MetadataPolicy = obj(t, d.policies[i])
		}
		if i < len(d.constraints) {
			s.Constraints = obj(t, d.constraints[i])
		}
		chain.Statements = append(chain.Statements, s)
	}
	return chain
}

func TestEntityMetadata(t *testing.T) {
	t.Run("superior metadata overrides, then chain policies apply", func(t *testing.T) {
		d := derivation{
			subject:  scope(`{"client_name": "Self", "contacts": ["ops"], "logo_uri": "self.png"}`),
			superior: scope(`{"client_name": "Superior", "policy_uri": "p"}`),
			policies: []string{scope(`{"contacts": {"add": ["sec"]}}`), scope(`{"tos": {"default": "t"}}`)},
		}
		chain := d.build(t)
		got, err := EntityMetadata(chain, verifierType)
		if err != nil {
			t.Fatal(err)
		}
		requireJSON(t, got, `{"client_name": "Superior", "contacts": ["ops", "sec"], "logo_uri": "self.png", "policy_uri": "p", "tos": "t"}`)
		requireJSON(t, chain.Statements[0].Metadata, d.subject)
	})

	t.Run("federation_entity is never restricted", func(t *testing.T) {
		got, err := EntityMetadata(derivation{
			subject:     `{"federation_entity": {"organization_name": "E"}}`,
			constraints: []string{`{"allowed_entity_types": ["openid_credential_issuer"]}`},
		}.build(t), federationEntityType)
		if err != nil {
			t.Fatal(err)
		}
		requireJSON(t, got, `{"organization_name": "E"}`)
	})

	for _, tc := range []struct {
		name     string
		d        derivation
		sentinel error
		fragment string
	}{
		{"missing subject scope", derivation{subject: `{}`}, ErrMetadata, "subject metadata is missing"},
		{"malformed subject scope", derivation{subject: scope(`["x"]`)}, ErrMetadata, "subject metadata scope must be an object"},
		{"malformed superior scope", derivation{subject: scope(`{}`), superior: scope(`["x"]`)}, ErrMetadata, "immediate superior metadata scope must be an object"},
		{"null subject parameter", derivation{subject: scope(`{"client_name": null}`)}, ErrMetadata, "subject metadata parameters must not be null"},
		{"null superior parameter", derivation{subject: scope(`{}`), superior: scope(`{"client_name": null}`)}, ErrMetadata, "immediate superior metadata parameters must not be null"},
		{"entity type disallowed", derivation{subject: scope(`{"client_name": "x"}`), constraints: []string{`{"allowed_entity_types": ["openid_credential_issuer"]}`}}, ErrMetadata, "disallowed by constraints"},
		{"conflicting chain policies", derivation{subject: scope(`{}`), policies: []string{scope(`{"n": {"value": "A"}}`), scope(`{"n": {"value": "B"}}`)}}, ErrPolicy, "value policy values do not match"},
		{"essential parameter missing", derivation{subject: scope(`{}`), policies: []string{scope(`{"n": {"essential": true}}`)}}, ErrPolicy, "essential value is missing"},
		{"malformed operator under another entity type", derivation{subject: scope(`{}`), policies: []string{`{"openid_credential_issuer": {"n": {"add": "x"}}}`}}, ErrPolicy, "add policy must be a string array"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := EntityMetadata(tc.d.build(t), verifierType)
			requireErr(t, err, tc.sentinel, tc.fragment)
		})
	}
}
