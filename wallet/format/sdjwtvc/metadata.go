package sdjwtvc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/trustknots/vcknots/wallet/credential"
)

type claimLabel struct {
	Locale      string `json:"locale"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

type claimMetadata struct {
	path                credential.ClaimPath
	mandatory           bool
	sd                  string
	display             []claimLabel
	hasMandatory, hasSD bool
	hasDisplay          bool
}

type typeDocument struct {
	types   []string
	display []credential.Display
	claims  []claimMetadata
}

func (f *Format) fetchMetadata(ctx context.Context, uri string, integrity any, visited map[string]bool) (typeDocument, error) {
	if f.policy == MetadataPolicyRequired {
		parsed, err := url.Parse(uri)
		if err != nil {
			return typeDocument{}, fmt.Errorf("%w: sdjwtvc: type metadata URI: %w", credential.ErrRefused, err)
		}
		if parsed.Scheme != "https" {
			return typeDocument{}, fmt.Errorf("%w: sdjwtvc: required type metadata needs an HTTPS URI", credential.ErrRefused)
		}
	}
	if visited[uri] || len(visited) >= 32 {
		return typeDocument{}, fmt.Errorf("%w: sdjwtvc: cyclic or excessive metadata extension", credential.ErrRefused)
	}
	visited[uri] = true
	raw, err := f.metadata.Fetch(ctx, uri)
	if err != nil {
		return typeDocument{}, fmt.Errorf("sdjwtvc: type metadata %q: %w", uri, err)
	}
	if integrity != nil {
		if err := verifyIntegrity(raw, integrity); err != nil {
			return typeDocument{}, fmt.Errorf("%w: sdjwtvc: metadata integrity: %w", credential.ErrRefused, err)
		}
	}
	var object map[string]any
	// SD-JWT VC §5.2 requires ignoring unknown metadata properties.
	if err := json.Unmarshal(raw, &object); err != nil {
		return typeDocument{}, fmt.Errorf("%w: sdjwtvc: metadata JSON: %w", credential.ErrRefused, err)
	}
	if object == nil || object["vct"] != uri {
		return typeDocument{}, fmt.Errorf("%w: sdjwtvc: metadata vct differs from reference", credential.ErrRefused)
	}
	var claims []claimMetadata
	if _, exists := object["claims"]; exists {
		var fields struct {
			Claims jsontext.Value `json:"claims"`
		}
		// Claim paths must retain exact integer components during validation.
		if err := json.Unmarshal(raw, &fields); err != nil {
			return typeDocument{}, fmt.Errorf("%w: sdjwtvc: claims: %w", credential.ErrRefused, err)
		}
		claims, err = parseClaimMetadata(fields.Claims)
		if err != nil {
			return typeDocument{}, fmt.Errorf("%w: sdjwtvc: claim metadata: %w", credential.ErrRefused, err)
		}
	}
	result := typeDocument{}
	if parent, exists := object["extends"]; exists {
		parentURI, ok := parent.(string)
		if !ok || parentURI == "" {
			return typeDocument{}, fmt.Errorf("%w: sdjwtvc: extends must be a nonempty string", credential.ErrRefused)
		}
		if integrity, exists := object["extends#integrity"]; exists {
			if text, ok := integrity.(string); !ok || text == "" {
				return typeDocument{}, fmt.Errorf("%w: sdjwtvc: extends#integrity must be a nonempty string", credential.ErrRefused)
			}
		}
		result, err = f.fetchMetadata(ctx, parentURI, object["extends#integrity"], visited)
		if err != nil {
			return typeDocument{}, err
		}
	}
	result.types = append([]string{uri}, result.types...)
	if display, exists := object["display"]; exists {
		result.display = credentialDisplay(display)
	}
	for _, child := range claims {
		index := slices.IndexFunc(result.claims, func(parent claimMetadata) bool { return child.path.Equal(parent.path) })
		if index < 0 {
			result.claims = append(result.claims, child)
			continue
		}
		parent := &result.claims[index]
		if child.hasMandatory {
			if parent.mandatory && !child.mandatory {
				return typeDocument{}, fmt.Errorf("%w: sdjwtvc: extends weakens mandatory", credential.ErrRefused)
			}
			parent.mandatory = child.mandatory
		}
		if child.hasSD {
			if parent.sd != "" && parent.sd != "allowed" && parent.sd != child.sd {
				return typeDocument{}, fmt.Errorf("%w: sdjwtvc: extends changes fixed sd", credential.ErrRefused)
			}
			parent.sd = child.sd
		}
		if child.hasDisplay {
			parent.display = child.display
		}
	}

	return result, nil
}

func verifyIntegrity(raw []byte, value any) error {
	metadata, ok := value.(string)
	if !ok || metadata == "" {
		return errors.New("integrity must be a nonempty string")
	}
	strongest := 0
	expressions := strings.FieldsFunc(metadata, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\f' })
	ranks := map[string]int{"sha256": 256, "sha384": 384, "sha512": 512}
	for _, expression := range expressions {
		if strings.IndexFunc(expression, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
			return errors.New("invalid integrity expression")
		}
		algorithm, _, ok := splitIntegrity(expression)
		if ok {
			strongest = max(strongest, ranks[algorithm])
		}
	}
	matched := false
	for _, expression := range expressions {
		algorithm, encoded, ok := splitIntegrity(expression)
		if !ok || strongest == 0 || ranks[algorithm] != strongest {
			continue
		}
		encoding := base64.RawStdEncoding
		if strings.HasSuffix(encoded, "=") {
			encoding = base64.StdEncoding
		}
		expected, err := encoding.DecodeString(encoded)
		if err != nil {
			return fmt.Errorf("integrity digest: %w", err)
		}
		actual, err := digest(raw, fmt.Sprintf("sha-%d", strongest))
		if err != nil {
			return err
		}
		actualBytes, err := base64.RawURLEncoding.DecodeString(actual)
		if err != nil {
			return err
		}
		matched = matched || bytes.Equal(expected, actualBytes)
	}
	if strongest == 0 || !matched {
		return errors.New("integrity digest mismatch or unsupported algorithm")
	}
	return nil
}

func parseClaimMetadata(raw []byte) ([]claimMetadata, error) {
	var list []map[string]jsontext.Value
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("claims must be an array of objects: %w", err)
	}
	if string(raw) == "null" {
		return nil, errors.New("claims must be an array")
	}
	var claims []claimMetadata
	for _, object := range list {
		var path []jsontext.Value
		if err := json.Unmarshal(object["path"], &path); err != nil {
			return nil, fmt.Errorf("claim path: %w", err)
		}
		if len(path) == 0 {
			return nil, errors.New("claim path must be a nonempty array")
		}
		claim := claimMetadata{}
		for _, component := range path {
			switch component[0] {
			case '"':
				var name string
				if err := json.Unmarshal(component, &name); err != nil {
					return nil, fmt.Errorf("claim path string: %w", err)
				}
				claim.path = append(claim.path, name)
			case 'n':
				claim.path = append(claim.path, nil)
			default:
				var index int
				if err := json.Unmarshal(component, &index); err != nil {
					return nil, fmt.Errorf("claim path index: %w", err)
				}
				if index < 0 {
					return nil, errors.New("invalid claim path index")
				}
				claim.path = append(claim.path, index)
			}
		}
		if value, exists := object["mandatory"]; exists {
			var mandatory *bool
			if err := json.Unmarshal(value, &mandatory); err != nil {
				return nil, fmt.Errorf("mandatory must be boolean: %w", err)
			}
			if mandatory == nil {
				return nil, errors.New("mandatory must be boolean")
			}
			claim.mandatory, claim.hasMandatory = *mandatory, true
		}
		if value, exists := object["sd"]; exists {
			if err := json.Unmarshal(value, &claim.sd); err != nil {
				return nil, fmt.Errorf("sd must be a string: %w", err)
			}
			if !slices.Contains([]string{"always", "allowed", "never"}, claim.sd) {
				return nil, errors.New("invalid sd metadata")
			}
			claim.hasSD = true
		}
		if display, exists := object["display"]; exists {
			claim.hasDisplay = true
			// Display defects do not invalidate claim metadata (SD-JWT VC §5.6).
			if err := json.Unmarshal(display, &claim.display); err != nil {
				claim.display = nil
			}
		}
		claims = append(claims, claim)
	}
	return claims, nil
}

func credentialDisplay(raw any) []credential.Display {
	list, ok := raw.([]any)
	if !ok {
		return nil
	}
	text := func(object map[string]any, name string) string {
		if s, ok := object[name].(string); ok {
			return s
		}
		return ""
	}
	var result []credential.Display
	for _, value := range list {
		object, ok := value.(map[string]any)
		if !ok {
			continue
		}
		d := credential.Display{Locale: text(object, "locale"), Name: text(object, "name"), Description: text(object, "description")}
		if rendering, ok := object["rendering"].(map[string]any); ok {
			if simple, ok := rendering["simple"].(map[string]any); ok {
				d.BackgroundColor = text(simple, "background_color")
				d.TextColor = text(simple, "text_color")
				if logo, ok := simple["logo"].(map[string]any); ok {
					d.LogoURI = text(logo, "uri")
					d.LogoAltText = text(logo, "alt_text")
				}
			}
		}
		result = append(result, d)
	}
	return result
}

type selectedClaim struct {
	value any
	path  credential.ClaimPath
}

func (p *token) validateClaims(claims []claimMetadata) error {
	for _, claim := range claims {
		// Claim paths address decoded claims; issuer-chosen decoys do not occupy indices.
		selection := []selectedClaim{{value: map[string]any(p.fields.Claims)}}
		for _, component := range claim.path {
			var next []selectedClaim
			for _, selected := range selection {
				switch part := component.(type) {
				case string:
					object, ok := selected.value.(map[string]any)
					if !ok {
						return errors.New("claim path string applied to non-object")
					}
					value, exists := object[part]
					if !exists && claim.mandatory {
						return errors.New("mandatory claim is missing")
					}
					if exists {
						next = append(next, selectedClaim{value, append(slices.Clone(selected.path), part)})
					}
				case int, nil:
					array, ok := selected.value.([]any)
					if !ok {
						return errors.New("claim path index applied to non-array")
					}
					if part == nil {
						for i, value := range array {
							next = append(next, selectedClaim{value, append(slices.Clone(selected.path), i)})
						}
					} else if i, ok := part.(int); ok && i < len(array) {
						next = append(next, selectedClaim{array[i], append(slices.Clone(selected.path), i)})
					} else if claim.mandatory {
						return errors.New("mandatory claim index is missing")
					}
				}
			}
			selection = next
		}
		for _, selected := range selection {
			selective := p.selective[pathKey(selected.path)]
			if claim.sd == "always" && !selective || claim.sd == "never" && selective {
				return fmt.Errorf("claim %v violates sd=%s", selected.path, claim.sd)
			}
		}
	}
	return nil
}

func splitIntegrity(expression string) (string, string, bool) {
	algorithm, encoded, ok := strings.Cut(expression, "-")
	encoded, _, _ = strings.Cut(encoded, "?")
	return strings.ToLower(algorithm), encoded, ok
}
