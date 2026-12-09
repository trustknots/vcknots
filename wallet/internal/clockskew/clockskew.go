package clockskew

import (
	"fmt"
	"time"

	"github.com/trustknots/vcknots/wallet/internal/errconfig"
)

// Validate returns errconfig.ErrConfig for a negative clock skew.
func Validate(skew time.Duration) error {
	if skew < 0 {
		return fmt.Errorf("%w: negative clock skew", errconfig.ErrConfig)
	}
	return nil
}
