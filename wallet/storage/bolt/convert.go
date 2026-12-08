//go:build !wasip1

package bolt

import "github.com/trustknots/vcknots/wallet/storage/internal/boltimage"

// ConversionOptions names a retained schema-3/4 source and a new schema-5 target.
type ConversionOptions struct{ Source, Target string }

// WriteConversion publishes a validated offline schema-5 copy without replacing either path.
// Deployment writer exclusion and installation remain the operator's responsibility.
func WriteConversion(options ConversionOptions) error {
	return boltimage.ConvertLegacy(options.Source, options.Target)
}
