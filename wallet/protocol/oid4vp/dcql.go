package oid4vp

import (
	"bytes"
	stdjson "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"

	"github.com/trustknots/vcknots/wallet/internal/dcqlsyntax"
	"github.com/trustknots/vcknots/wallet/presentation"
)

type dcqlWire struct {
	Credentials []struct {
		ID       string                    `json:"id"`
		Format   string                    `json:"format"`
		Meta     map[string]jsontext.Value `json:"meta"`
		Multiple jsontext.Value            `json:"multiple"`
		Binding  jsontext.Value            `json:"require_cryptographic_holder_binding"`
		Claims   []struct {
			ID     string           `json:"id"`
			Path   []jsontext.Value `json:"path"`
			Values jsontext.Value   `json:"values"`
		} `json:"claims"`
		ClaimSets   [][]string `json:"claim_sets"`
		Authorities []struct {
			Type   string   `json:"type"`
			Values []string `json:"values"`
		} `json:"trusted_authorities"`
	} `json:"credentials"`
	CredentialSets []struct {
		Options  [][]string     `json:"options"`
		Required jsontext.Value `json:"required"`
	} `json:"credential_sets"`
}

func parseDCQL(raw []byte) (presentation.Query, error) {
	q, err := parseDCQLSyntax(raw)
	if err == nil {
		err = dcqlsyntax.Validate(q)
	}
	if err != nil {
		return presentation.Query{}, fmt.Errorf("%w: oid4vp: dcql_query: %w", presentation.ErrMalformed, err)
	}
	return q, nil
}

func parseDCQLSyntax(raw []byte) (presentation.Query, error) {
	var wire dcqlWire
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
		entry := presentation.CredentialQuery{ID: c.ID, Format: c.Format, RequireKeyBinding: binding, Multiple: multiple, ClaimSets: c.ClaimSets}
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
				decoder := stdjson.NewDecoder(bytes.NewReader(claim.Values))
				decoder.UseNumber()
				if err := decoder.Decode(&parsed.Values); err != nil {
					return q, fmt.Errorf("claim values: %w", err)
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
