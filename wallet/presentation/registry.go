package presentation

import (
	"cmp"
	"maps"
	"slices"

	"github.com/trustknots/vcknots/wallet/credential"
)

// RegistryEntry describes a Dataset for platform credential registration without claim values.
type RegistryEntry struct {
	ID      credential.DatasetID
	Format  string
	Meta    map[string][][]string
	Claims  []credential.ClaimDisplay
	Display []credential.Display
}

// RegistryEntries lists one platform registration per Dataset. It keeps neutral
// and requested locales, or all locales when locales is empty.
func RegistryEntries(credentials []credential.Credential, locales []string) []RegistryEntry {
	stored := slices.Clone(credentials)
	slices.SortFunc(stored, func(a, b credential.Credential) int {
		return cmp.Compare(a.ID(), b.ID())
	})
	seen := make(map[credential.DatasetID]bool)
	entries := make([]RegistryEntry, 0)
	for _, instance := range stored {
		if seen[instance.Dataset()] {
			continue
		}
		seen[instance.Dataset()] = true
		labels := instance.Verification().ClaimDisplay
		if len(labels) == 0 {
			labels = instance.Issuance().ClaimDisplay
		}
		entry := RegistryEntry{ID: instance.Dataset(), Format: instance.ParsedCredential().Format, Meta: instance.Meta()}
		for _, label := range labels {
			if label.Locale == "" || len(locales) == 0 || slices.Contains(locales, label.Locale) {
				entry.Claims = append(entry.Claims, label)
			}
		}
		for _, path := range registryClaimPaths(map[string]any(instance.ParsedCredential().Claims), nil) {
			if !slices.ContainsFunc(entry.Claims, func(label credential.ClaimDisplay) bool { return label.Path.Equal(path) }) {
				entry.Claims = append(entry.Claims, credential.ClaimDisplay{Path: path})
			}
		}
		for _, display := range instance.Display() {
			if display.Locale == "" || len(locales) == 0 || slices.Contains(locales, display.Locale) {
				entry.Display = append(entry.Display, display)
			}
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a, b RegistryEntry) int {
		return cmp.Compare(a.ID, b.ID)
	})
	return entries
}

func registryClaimPaths(value any, path credential.ClaimPath) []credential.ClaimPath {
	var paths []credential.ClaimPath
	switch value := value.(type) {
	case map[string]any:
		for _, name := range slices.Sorted(maps.Keys(value)) {
			paths = append(paths, registryClaimPaths(value[name], append(slices.Clone(path), name))...)
		}
	case []any:
		for n, item := range value {
			paths = append(paths, registryClaimPaths(item, append(slices.Clone(path), n))...)
		}
	}
	if len(paths) == 0 && len(path) > 0 {
		paths = append(paths, path)
	}
	return paths
}
