// Package vcdm decodes VC Data Model string values and identifiers.
package vcdm

import (
	"errors"
	"net/url"
	"slices"
)

// Strings returns the distinct nonempty strings in a JSON string or array.
func Strings(value any) ([]string, error) {
	values, ok := value.([]any)
	if text, single := value.(string); single {
		values, ok = []any{text}, true
	}
	if !ok || len(values) == 0 {
		return nil, errors.New("vcdm: expected a nonempty string or string array")
	}
	var types []string
	for _, value := range values {
		text, ok := value.(string)
		if !ok || text == "" {
			return nil, errors.New("vcdm: expected nonempty strings")
		}
		if !slices.Contains(types, text) {
			types = append(types, text)
		}
	}
	return types, nil
}

// IsAbsoluteURI reports whether text is absolute, requiring a host for HTTP URLs.
func IsAbsoluteURI(text string) bool {
	u, err := url.Parse(text)
	return err == nil && u.IsAbs() && (u.Scheme != "https" && u.Scheme != "http" || u.Host != "")
}
