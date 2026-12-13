package credentialproof

import (
	"fmt"
	"strings"

	"github.com/trustknots/vcknots/wallet/credential"
)

// ValidateHolderCandidates validates the identity supplied by the configured authentication resolver.
func ValidateHolderCandidates(id string, resolved credential.ResolvedKeys) error {
	base, fragment, explicit := strings.Cut(id, "#")
	if !strings.HasPrefix(base, "did:") || explicit && fragment == "" || resolved.KeyResolution != credential.KeyResolutionDID || resolved.Identity.Kind != credential.KeyIdentityKindDID || resolved.Identity.Value != base || len(resolved.Candidates) == 0 || len(resolved.CandidateIDs) != len(resolved.Candidates) {
		return fmt.Errorf("%w: %w: incomplete holder method identities", credential.ErrRefused, credential.ErrKeyBinding)
	}
	seen := make(map[string]string)
	for i, method := range resolved.CandidateIDs {
		controller, name, ok := strings.Cut(method, "#")
		if !ok || name == "" || strings.Contains(name, "#") || controller != base || explicit && method != id {
			return fmt.Errorf("%w: %w: holder method differs from subject", credential.ErrRefused, credential.ErrKeyBinding)
		}
		thumb, err := resolved.Candidates[i].Thumbprint()
		if err != nil {
			return fmt.Errorf("%w: %w: %w", credential.ErrRefused, credential.ErrKeyBinding, err)
		}
		if old, exists := seen[method]; exists && old != thumb {
			return fmt.Errorf("%w: %w: ambiguous holder method", credential.ErrRefused, credential.ErrKeyBinding)
		}
		seen[method] = thumb
	}
	return nil
}
