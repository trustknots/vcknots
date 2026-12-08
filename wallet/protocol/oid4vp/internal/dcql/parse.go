package dcql

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"

	"github.com/trustknots/vcknots/wallet/internal/dcqlsyntax"
	"github.com/trustknots/vcknots/wallet/internal/jsonnumber"
	"github.com/trustknots/vcknots/wallet/presentation"
)

type wireQuery struct {
	Credentials []struct {
		ID       string                    `json:"id"`
		Format   string                    `json:"format"`
		Meta     map[string]jsontext.Value `json:"meta"`
		Multiple jsontext.Value            `json:"multiple"`
		Binding  jsontext.Value            `json:"require_cryptographic_holder_binding"`
		Claims   nonEmptyList[struct {
			ID     string           `json:"id"`
			Path   []jsontext.Value `json:"path"`
			Values jsontext.Value   `json:"values"`
		}] `json:"claims"`
		ClaimSets   nonEmptyList[jsontext.Value] `json:"claim_sets"`
		Authorities nonEmptyList[struct {
			Type   string   `json:"type"`
			Values []string `json:"values"`
		}] `json:"trusted_authorities"`
	} `json:"credentials"`
	CredentialSets nonEmptyList[struct {
		Options  [][]string     `json:"options"`
		Required jsontext.Value `json:"required"`
	}] `json:"credential_sets"`
}

// An omitted list is nil; a present list must contain at least one item.
type nonEmptyList[T any] []T

func (list *nonEmptyList[T]) UnmarshalJSON(raw []byte) error {
	var parsed []T
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return err
	}
	if len(parsed) == 0 {
		return fmt.Errorf("must be a non-empty array")
	}
	*list = parsed
	return nil
}

// Parse parses a DCQL request and validates the resulting presentation query.
func Parse(raw []byte) (presentation.Query, error) {
	q, err := parseWire(raw)
	if err == nil {
		err = dcqlsyntax.Validate(q)
	}
	if err != nil {
		return presentation.Query{}, fmt.Errorf("%w: oid4vp: dcql_query: %w", presentation.ErrMalformed, err)
	}
	return q, nil
}

func parseWire(raw []byte) (presentation.Query, error) {
	var wire wireQuery
	// DCQL §6 requires ignoring unknown properties, including extension fields inside queries.
	if err := json.Unmarshal(raw, &wire); err != nil {
		return presentation.Query{}, err
	}
	if len(wire.Credentials) == 0 {
		return presentation.Query{}, fmt.Errorf("credentials must be a non-empty array")
	}
	q := presentation.Query{AuthorityTypes: []string{"aki", "openid_federation"}}
	for _, c := range wire.Credentials {
		binding, err := optionalBool(c.Binding, true)
		if err != nil {
			return q, fmt.Errorf("require_cryptographic_holder_binding: %w", err)
		}
		multiple, err := optionalBool(c.Multiple, false)
		if err != nil {
			return q, fmt.Errorf("multiple: %w", err)
		}
		entry := presentation.CredentialQuery{ID: c.ID, Format: c.Format, RequireKeyBinding: binding, Multiple: multiple}
		for _, raw := range c.ClaimSets {
			if raw.Kind() != '[' {
				return q, fmt.Errorf("claim set must be an array")
			}
			var ids []string
			if err := json.Unmarshal(raw, &ids); err != nil {
				return q, fmt.Errorf("claim set: %w", err)
			}
			entry.ClaimSets = append(entry.ClaimSets, ids)
		}
		if c.Meta != nil {
			entry.Meta = map[string][][]string{}
		}
		for name, raw := range c.Meta {
			var alternatives [][]string
			switch name {
			case "vct_values":
				var values []string
				if err := json.Unmarshal(raw, &values); err != nil {
					return q, fmt.Errorf("meta.%s: %w", name, err)
				}
				for _, v := range values {
					alternatives = append(alternatives, []string{v})
				}
			case "type_values":
				if err := json.Unmarshal(raw, &alternatives); err != nil {
					return q, fmt.Errorf("meta.%s: %w", name, err)
				}
			case "doctype_value":
				var value string
				if err := json.Unmarshal(raw, &value); err != nil {
					return q, fmt.Errorf("meta.%s: %w", name, err)
				}
				alternatives = [][]string{{value}}
			default:
				// Unknown meta members are extensions, not additional constraints this decoder understands.
				continue
			}
			entry.Meta[name] = alternatives
		}
		if c.Claims != nil {
			entry.Claims = []presentation.ClaimsQuery{}
		}
		for _, claim := range c.Claims {
			parsed := presentation.ClaimsQuery{ID: claim.ID}
			for _, p := range claim.Path {
				var element any
				switch {
				case bytes.Equal(p, []byte("null")):
				case len(p) > 0 && p[0] == '"':
					var value string
					if err := json.Unmarshal(p, &value); err != nil {
						return q, err
					}
					element = value
				default:
					var index int
					if err := json.Unmarshal(p, &index); err != nil {
						return q, fmt.Errorf("claim path index: %w", err)
					}
					if index < 0 {
						return q, fmt.Errorf("claim path index is negative")
					}
					element = index
				}
				parsed.Path = append(parsed.Path, element)
			}
			if claim.Values != nil {
				if err := jsonnumber.Unmarshal(claim.Values, &parsed.Values); err != nil {
					return q, fmt.Errorf("claim values: %w", err)
				}
				if len(parsed.Values) == 0 {
					return q, fmt.Errorf("claim values must be a non-empty array")
				}
			}
			entry.Claims = append(entry.Claims, parsed)
		}
		if c.Authorities != nil {
			entry.TrustedAuthorities = []presentation.TrustedAuthoritiesQuery{}
		}
		for _, a := range c.Authorities {
			entry.TrustedAuthorities = append(entry.TrustedAuthorities, presentation.TrustedAuthoritiesQuery{Type: a.Type, Values: a.Values})
		}
		q.Credentials = append(q.Credentials, entry)
	}
	if wire.CredentialSets != nil {
		q.CredentialSets = []presentation.CredentialSetQuery{}
	}
	for _, s := range wire.CredentialSets {
		required, err := optionalBool(s.Required, true)
		if err != nil {
			return q, fmt.Errorf("credential set required: %w", err)
		}
		q.CredentialSets = append(q.CredentialSets, presentation.CredentialSetQuery{Options: s.Options, Required: required})
	}
	return q, nil
}

func optionalBool(raw []byte, fallback bool) (bool, error) {
	if len(raw) == 0 {
		return fallback, nil
	}
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("must be a boolean")
	}
}
