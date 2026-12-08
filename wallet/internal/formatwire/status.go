package formatwire

import (
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
)

// NewParsedCredential checks host output with the reference validator selected by the adapter.
func NewParsedCredential(raw []byte, fields credential.ParsedCredential, validateReference func(credential.StatusReference) error) (credential.ParsedCredential, error) {
	parsed, err := credential.NewParsedCredential(raw, fields)
	if err != nil {
		return credential.ParsedCredential{}, err
	}
	for i, ref := range parsed.StatusReferences {
		if err := validateReference(ref); err != nil {
			return credential.ParsedCredential{}, fmt.Errorf("%w: %w: status reference %d: %w", credential.ErrRefused, credential.ErrMalformed, i, err)
		}
	}
	return parsed, nil
}
