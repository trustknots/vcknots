package credential

// RegistryEntry describes a Dataset for platform credential registration without claim values.
type RegistryEntry struct {
	ID           DatasetID
	Format       string
	Meta         map[string][][]string
	ClaimDisplay []ClaimDisplay `json:"Claims"`
	Display      []Display
}
