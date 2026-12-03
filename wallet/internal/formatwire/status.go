package formatwire

import (
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/bslentry"
)

// NewParsedCredential validates a format host's output, including its status entry contract.
func NewParsedCredential(raw []byte, fields credential.ParsedCredential) (credential.ParsedCredential, error) {
	for i, ref := range fields.Status {
		var err error
		switch ref.Mechanism {
		case credential.StatusMechanismTokenStatusList:
			err = ref.Validate()
		case credential.StatusMechanismBitstringStatusList:
			err = bslentry.ValidateReference(ref)
		default:
			err = fmt.Errorf("unknown status mechanism %q", ref.Mechanism)
		}
		if err != nil {
			return credential.ParsedCredential{}, fmt.Errorf("%w: %w: status reference %d: %w", credential.ErrRefused, credential.ErrMalformed, i, err)
		}
	}
	return credential.NewParsedCredential(raw, fields)
}
